'use strict';

// Consumer (MSA) replays and work/school replays need different authority
// handling. A work jar holds a captured AAD `ESTSAUTH`, so its `consumers`
// authorize is folded onto `common` (where that cookie silent-auths) and the
// MSA resource scope becomes the AAD `.default`. A consumer jar has no
// ESTSAUTH: it needs the opposite - `common` pinned to `consumers` so AAD does
// not make the absolute raw hop, no account re-picker, and the live.com
// redirect_uri the consumer front canonicalises to. These tests pin the split.

const test = require('node:test');
const assert = require('node:assert');
const { isWorkJar } = require('../src/main/proxy/cookies');
const { rewriteAuthorityPath, rewriteConsumerRedirect, ProxyServer } = require('../src/main/proxy/server');
const { buildHostMap } = require('../src/main/proxy/rewrite');

const jarOf = (...names) => ({ snapshot: () => names.map((name) => ({ name, value: 'x' })) });

// The shape the map actually has for the Outlook origins.
const MAP = { entries: [
  { orig: 'outlook.live.com', phish: 'outlooklive.cloudacmportal.com' },
  { orig: 'outlook.cloud.microsoft', phish: 'outlookcloud.cloudacmportal.com' },
  { orig: 'outlook.office.com', phish: 'outlook.cloudacmportal.com' }
] };
const PHISH_REDIRECT = 'https%3A%2F%2Foutlookcloud.cloudacmportal.com%2Fmail%2F';
const ORIG_REDIRECT = 'https%3A%2F%2Foutlook.cloud.microsoft%2Fmail%2F';
const MSA_QUERY = 'scope=https%3A%2F%2Foutlook.office.com%2F.default%20service%3A%3Aoutlook.office.com%3A%3AMBI_SSL';

test('an ESTSAUTH cookie marks a work jar, including the persistent variant', () => {
  assert.strictEqual(isWorkJar(jarOf('ESTSAUTH')), true);
  assert.strictEqual(isWorkJar(jarOf('ESTSAUTHPERSISTENT', 'fpc')), true);
  assert.strictEqual(isWorkJar(jarOf('ESTSAUTH-FRT', 'ESTSAUTHESTSAUTH')), true);
});

test('a consumer jar is not a work jar', () => {
  assert.strictEqual(isWorkJar(jarOf('__Host-MSAAUTHP', 'MSPAuth', 'MSPOK', 'OIDC')), false);
  assert.strictEqual(isWorkJar(jarOf()), false);
  assert.strictEqual(isWorkJar(null), false);
  assert.strictEqual(isWorkJar({} ), false);
  // A jar whose snapshot throws must not break the request.
  assert.strictEqual(isWorkJar({ snapshot() { throw new Error('closed'); } }), false);
});

test('a work jar folds the authority to common and the scope to AAD', () => {
  const out = rewriteAuthorityPath(`/consumers/oauth2/v2.0/authorize?${MSA_QUERY}&prompt=select_account`, true, MAP);
  assert.match(out, /^\/common\/oauth2\/v2\.0\/authorize/);
  assert.match(out, /https%3A%2F%2Foutlook\.office\.com%2F\.default/);
  assert.doesNotMatch(out, /MBI_SSL/);
  // Work drops the re-picker too: ESTSAUTH names the account, and a reused
  // operator profile would otherwise sit on "Pick an account".
  assert.doesNotMatch(out, /prompt=select_account/);
});

test('a consumer jar pins common to consumers instead of letting AAD hop raw', () => {
  const out = rewriteAuthorityPath(`/common/oauth2/v2.0/authorize?${MSA_QUERY}&redirect_uri=${PHISH_REDIRECT}&prompt=select_account`, false, MAP);
  assert.match(out, /^\/consumers\/oauth2\/v2\.0\/authorize/);
  // MSA scope is kept, not replaced by the AAD `.default`.
  assert.match(out, /service%3A%3Aoutlook\.office\.com%3A%3AMBI_SSL/);
});

test('a consumer jar drops the account re-picker prompt', () => {
  const base = `/common/oauth2/v2.0/authorize?redirect_uri=${PHISH_REDIRECT}`;
  assert.strictEqual(rewriteAuthorityPath(`${base}&prompt=select_account`, false, MAP),
    '/consumers/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Foutlook.cloud.microsoft%2Fmail%2F');
  // A mixed prompt keeps the other modes.
  assert.match(rewriteAuthorityPath(`${base}&prompt=login%20select_account`, false, MAP), /prompt=login(:|$|&)/);
  assert.match(rewriteAuthorityPath(`${base}&prompt=login+select_account`, false, MAP), /prompt=login(:|$|&)/);
});

test('the consumer redirect_uri moves to the app-origin canonical, encoded or raw', () => {
  for (const v of [PHISH_REDIRECT, ORIG_REDIRECT, 'https%3A%2F%2Foutlook.cloud.microsoft%2F', 'https://outlook.cloud.microsoft/']) {
    const out = rewriteConsumerRedirect(`/x?redirect_uri=${v}`, MAP);
    assert.match(out, /redirect_uri=https(%3A%2F%2F|:\/\/)outlook\.cloud\.microsoft/);
    assert.doesNotMatch(out, /outlook\.live\.com|outlookcloud/);
  }
});

test('a replay is judged by its seeded snapshot, not just the live jar', () => {
  const s = Object.create(ProxyServer.prototype);
  s.db = { latestCookies: () => ({ cookies: [{ name: 'ESTSAUTH', value: 'x' }] }) };
  assert.strictEqual(s.isWorkSession('sid', { snapshot: () => [] }), true);
  s.db = { latestCookies: () => ({ cookies: [{ name: 'MSPAuth', value: 'x' }] }) };
  assert.strictEqual(s.isWorkSession('sid', { snapshot: () => [] }), false);
  // The live jar alone still classifies when there is no db (victim flow).
  const bare = Object.create(ProxyServer.prototype);
  assert.strictEqual(bare.isWorkSession('sid', { snapshot: () => [{ name: 'ESTSAUTH' }] }), true);
});

test('a truncated upstream body retries once, a complete one does not', () => {
  const self = { log() {}, shellCache: new Map([['k', {}]]) };
  const ctx = { path: '/x.js', shellKey: 'k' };
  let calls = 0;
  ctx.retryUpstream = () => { calls++; };
  const at = (u, c) => ProxyServer.prototype.maybeRetryTruncated.call(self, u, c);
  assert.strictEqual(at({ complete: false }, ctx), true);
  assert.strictEqual(calls, 1);
  assert.strictEqual(self.shellCache.has('k'), false, 'poisoned shell is dropped');
  assert.strictEqual(at({ complete: false }, ctx), false, 'only one retry');
  assert.strictEqual(calls, 1);
  // h2 shims have no `complete`; treat as complete.
  assert.strictEqual(at({}, { path: '/y.js' }), false);
  assert.strictEqual(at({ complete: true }, { path: '/y.js' }), false);
});

test('savestate stays a consumers endpoint for both jar types', () => {
  assert.strictEqual(rewriteAuthorityPath('/consumers/savestate', true, MAP), '/consumers/savestate');
  assert.strictEqual(rewriteAuthorityPath('/consumers/savestate', false, MAP), '/consumers/savestate');
});

test('only the OWA shell document is cacheable, never a subresource or a POST', () => {
  const key = (method, host, path, phishlet) => ProxyServer.prototype.shellCacheKey.call({}, { method }, host, path, phishlet);
  assert.strictEqual(key('GET', 'outlook.cloud.microsoft', '/mail/', { name: 'microsoft' }), 'microsoft|outlook.cloud.microsoft|/mail/');
  assert.strictEqual(key('GET', 'outlook.cloud.microsoft', '/mail/?bO=4&msalAuthRedirect=true', { name: 'microsoft' }), 'microsoft|outlook.cloud.microsoft|/mail/');
  assert.strictEqual(key('GET', 'outlook.cloud.microsoft', '/mail/sw.js', { name: 'microsoft' }), '');
  assert.strictEqual(key('GET', 'outlook.cloud.microsoft', '/mail/favicon.ico', { name: 'microsoft' }), '');
  assert.strictEqual(key('POST', 'outlook.cloud.microsoft', '/mail/', { name: 'microsoft' }), '');
  assert.strictEqual(key('GET', 'login.microsoftonline.com', '/mail/', { name: 'microsoft' }), '');
});

// The work and personal phishlets share `outlook.cloud.microsoft` but not the map
// that rewrites it. A shared shell entry handed a personal visit the work copy,
// whose `login.<base>` authority booted the app on the wrong phishlet and looped
// on the AAD account picker (proved live).
test('the OWA shell entry is per phishlet, so work and personal never share it', () => {
  const key = (phishlet) => ProxyServer.prototype.shellCacheKey.call({}, { method: 'GET' }, 'outlook.cloud.microsoft', '/mail/', { name: phishlet });
  assert.notStrictEqual(key('microsoft'), key('microsoft-personal'));
});

test('a code redirect on the live front lands on the app origin, not the live host', () => {
  const phishlet = { hostMap: buildHostMap([
    { orig_sub: 'outlook', phish_sub: 'outlooklive', domain: 'live.com' },
    { orig_sub: 'outlook', phish_sub: 'outlookcloud', domain: 'cloud.microsoft' },
    { orig_sub: 'login', phish_sub: 'live', domain: 'live.com' }
  ], 'cloudacmportal.com') };
  const at = (v) => ProxyServer.prototype.rewriteLocation.call({}, v, phishlet, 'login.live.com');
  // The OAuth code must reach the origin MSAL booted on (sessionStorage PKCE)
  // and be redeemed by the helper before the app boot clears the hash.
  assert.strictEqual(at('https://outlook.live.com/mail/#code=abc'), 'https://outlookcloud.cloudacmportal.com/mail/oauthRedirect.html#code=abc');
  assert.strictEqual(at('https://outlook.live.com/mail/?x=1#code=abc'), 'https://outlookcloud.cloudacmportal.com/mail/?x=1#code=abc');
  // A plain mailbox hop stays on /mail/.
  assert.strictEqual(at('https://outlook.live.com/mail/'), 'https://outlookcloud.cloudacmportal.com/mail/');
  // Other live-front paths still follow the plain map (outlooklive).
  assert.strictEqual(at('https://outlook.live.com/owa/'), 'https://outlooklive.cloudacmportal.com/owa/');
  assert.strictEqual(at('/mail/'), '/mail/');
});

