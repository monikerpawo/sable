'use strict';

// "Personal Microsoft" is a separate phishlet, not a marker on the work one:
// its own hosts, its own consumer landing, and a `personal` flag that pins the
// authority to `consumers` for every visit (not just replays). These tests keep
// it from silently sharing hosts or folding back to `common`.

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

const { loadFile } = require('../src/main/phishlets/loader');
const { compilePhishlet, authorityMode } = require('../src/main/proxy/server');
const { mapHost, buildTextReplacer } = require('../src/main/proxy/rewrite');
const { indicatorsFor } = require('../src/main/session-indicators');

const dir = path.join(__dirname, '..', 'phishlets');
const personal = compilePhishlet(loadFile(path.join(dir, 'microsoft-personal.yaml')), { baseDomain: 'cloudacmportal.com' });
const work = compilePhishlet(loadFile(path.join(dir, 'microsoft.yaml')), { baseDomain: 'cloudacmportal.com' });

test('the personal phishlet carries the flag and a consumers landing', () => {
  assert.strictEqual(personal.personal, true);
  assert.strictEqual(work.personal, false);
  assert.match(personal.hosts[0].landing, /^\/consumers\/oauth2\/v2\.0\/authorize\?/);
  assert.match(work.hosts[0].landing, /^\/common\/oauth2\/v2\.0\/authorize\?/);
});

test('our host lists are disjoint so a host cannot resolve to both', () => {
  const w = new Set(work.hosts.map((h) => h.phish_sub).filter(Boolean));
  const shared = personal.hosts.filter((h) => h.phish_sub && w.has(h.phish_sub)).map((h) => h.phish_sub);
  assert.deepStrictEqual(shared, []);
  assert.strictEqual(personal.apexOwner, false);
  assert.strictEqual(personal.hostMap.entries.find((e) => e.orig === 'login.microsoftonline.com').phish, 'loginp.cloudacmportal.com');
});

test('a personal phishlet is consumer even when a work cookie is present', () => {
  assert.strictEqual(authorityMode(personal, true, false), 'consumer');
  assert.strictEqual(authorityMode(personal, true, true), 'consumer');
  assert.strictEqual(authorityMode(work, true, false), 'work');
  assert.strictEqual(authorityMode(work, false, true), 'consumer');
  assert.strictEqual(authorityMode(work, false, false), 'common');
});

test('indicators still resolve for the clone', () => {
  assert.ok(indicatorsFor('microsoft-personal'));
  assert.ok(indicatorsFor('microsoft'));
  assert.strictEqual(indicatorsFor('nope'), null);
});

// The fluent bundles call `ms-sso.copilot.com` for buildinfo - a different
// registrable parent from the declared `ms-sso.copilot.microsoft.com`. Both
// phishlets must own it, or the request leaves the phish domain for the real
// Microsoft host (BUGS #6n).
test('ms-sso.copilot.com is mapped on both phishlets, not leaked', () => {
  for (const p of [personal, work]) {
    const host = mapHost('ms-sso.copilot.com', p.hostMap);
    assert.ok(host && host.endsWith('.cloudacmportal.com'), `unmapped on ${p.name}`);
    assert.strictEqual(host.split('.')[0].length > 0, true);
  }
  assert.strictEqual(mapHost('ms-sso.copilot.com', personal.hostMap), 'msssocopp.cloudacmportal.com');
  assert.strictEqual(mapHost('ms-sso.copilot.com', work.hostMap), 'msssoc.cloudacmportal.com');
  // The textual rewriter (inline JS/JSON) resolves the same host.
  const out = personal.hostMap.entries.length && buildTextReplacer(personal.hostMap)(
    'https://ms-sso.copilot.com/common/buildinfo');
  assert.match(out, /msssocopp\.cloudacmportal\.com/);
});

test('both phishlets own the CSP report host', () => {
  assert.strictEqual(mapHost('cspv2.core.microsoft', work.hostMap), 'cspv2.cloudacmportal.com');
  assert.strictEqual(mapHost('cspv2.core.microsoft', personal.hostMap), 'cspv2p.cloudacmportal.com');
  // The OWA asset CDN stays unmapped on purpose: a flat phish host breaks the
  // app's `*.public.onecdn.<base>` TrustedTypes wildcard and the code redemption
  // stalls. It needs a deep phish_sub + cert reissue.
  assert.strictEqual(mapHost('res.public.onecdn.static.microsoft', personal.hostMap), null);
});

test('both phishlets skip the SAS "keep your account secure" nudge', () => {
  for (const p of [personal, work]) {
    assert.match(p.injectJs, /keep your account secure/i, `no SAS nudge on ${p.name}`);
    assert.match(p.injectJs, /skip for now|not now/i);
  }
});

test('the KMSI clicker also matches the plain MSA Yes button', () => {
  // MSA's KMSI view has no `#idSIButton9`; it is a bare <button>Yes</button>.
  for (const p of [personal, work]) {
    assert.match(p.injectJs, /\(yes\|ja\|sí\|si\|oui\|sim\)/, `no text fallback on ${p.name}`);
  }
});

test("both phishlets take the picker's \"different account\" link", () => {
  for (const p of [personal, work]) {
    assert.match(p.injectJs, /sign in with a different \(microsoft \)\?account/, `no picker fallback on ${p.name}`);
  }
});

test('only the personal phishlet bounces a consumer contextID error', () => {
  // The password POST minted by the AAD compose answers `contextID ... matching
  // cookie`; the POST settles the session, so a second authorize silent-auths.
  assert.match(personal.injectJs, /__sableLand/);
  assert.match(personal.injectJs, /did not have a matching cookie/);
  assert.ok(!/__sableLand/.test(work.injectJs), 'the work flow is untouched');
});

test('the personal auth_urls cover the consumer SAS / proof hosts', () => {
  // MSA serves these WITHOUT the `/common` prefix. Unmatched, the whole MFA leg
  // is not recognised as the login step (capture + retries key off auth_urls).
  const hits = (u) => personal.authUrls.some((p) => new RegExp(p).test(u));
  assert.ok(hits('/SAS/ProcessAuth?ctx=1'), 'SAS interrupt');
  assert.ok(hits('/proofs/Add?activity=Abuse'), 'proof page on account.live.com');
  assert.ok(hits('/identity/confirm'), 'identity confirm');
  assert.ok(hits('/ppsecure/post.srf?contextid=1'), 'MFA chooser');
  // and the work-only prefixed forms still work there
  assert.ok(work.authUrls.some((p) => new RegExp(p).test('/common/SAS/ProcessAuth')));
});
