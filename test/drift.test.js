'use strict';

// Regression: IdP drift produced double-prefixed hosts
// (`aadcdn.logincdn.<base>`), which the browser cannot resolve, so Microsoft's
// "Redirecting" interstitial never hydrated. Also: resolveUpstream referenced
// an undeclared `first` in its apex fallback.

const test = require('node:test');
const assert = require('node:assert');

const { buildHostMap, mapHost, rewriteUrl } = require('../src/main/proxy/rewrite');
const { resolveUpstream, lureRoute, compilePhishlet } = require('../src/main/proxy/server');

const MS_HOSTS = [
  { phish_sub: 'login', orig_sub: 'login', domain: 'microsoftonline.com', landing: '/common/login' },
  { phish_sub: 'aadcdn', orig_sub: 'aadcdn', domain: 'msftauth.net', landing: '/' },
  { phish_sub: 'logincdn', orig_sub: 'logincdn', domain: 'msauth.net', landing: '/' }
];

const MAP = buildHostMap(MS_HOSTS, 'bobelocks.com');

test('drift maps onto the BASE domain, never doubles a phish_sub', () => {
  // aadcdn.msauth.net is a real Microsoft host this page referenced; it is a
  // sub of the logincdn entry's parent, and must NOT become
  // aadcdn.logincdn.bobelocks.com.
  const mapped = mapHost('aadcdn.msauth.net', MAP);
  assert.strictEqual(mapped, 'aadcdn.bobelocks.com', mapped);
  assert.ok(!/logincdn/.test(mapped), 'no phish_sub glued on: ' + mapped);
});

test('drift keeps the incoming sub for other parents too', () => {
  assert.strictEqual(mapHost('newthing.msauth.net', MAP), 'newthing.bobelocks.com');
  assert.strictEqual(mapHost('brandnew.msftauth.net', MAP), 'brandnew.bobelocks.com');
});

test('exact entries still win over drift', () => {
  assert.strictEqual(mapHost('aadcdn.msftauth.net', MAP), 'aadcdn.bobelocks.com');
  assert.strictEqual(mapHost('logincdn.msauth.net', MAP), 'logincdn.bobelocks.com');
  assert.strictEqual(mapHost('login.microsoftonline.com', MAP), 'login.bobelocks.com');
});

test('drift of a deeper sub keeps its own labels', () => {
  assert.strictEqual(mapHost('a.b.msauth.net', MAP), 'a.b.bobelocks.com');
});

test('a URL containing a drifted host rewrites to a resolvable name', () => {
  const out = rewriteUrl('https://aadcdn.msauth.net/shared/1.0/css/x.css', MAP);
  assert.strictEqual(out, 'https://aadcdn.bobelocks.com/shared/1.0/css/x.css');
});

test('the drifted host must be servable: upstream resolves by label', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'aadcdn.bobelocks.com', '/x');
  assert.ok(r, 'drift host must not 404');
  assert.strictEqual(r.origHost, 'aadcdn.msftauth.net', 'label aadcdn -> the aadcdn entry');
});

test('unknown label under our base falls back to the first host, not null', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'anythingelse.bobelocks.com', '/x');
  assert.ok(r, 'unknown drift must not 404');
  assert.strictEqual(r.origHost, 'login.microsoftonline.com');
});

test('the apex still resolves to the first host (and does not crash)', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'bobelocks.com', '/');
  assert.ok(r, 'apex must resolve');
  assert.strictEqual(r.origHost, 'login.microsoftonline.com');
});

test('a bare registrable domain maps to its entry, not the apex', () => {
  // `microsoftonline.com` has SOA/NS but no A record (proved with DoH): only
  // `login.microsoftonline.com` answers. Mapping the bare name onto the apex
  // pinned upstream to the dead name and every apex hit 502'd.
  assert.strictEqual(mapHost('microsoftonline.com', MAP), 'login.bobelocks.com');
  const out = rewriteUrl('https://microsoftonline.com/common/login', MAP);
  assert.strictEqual(out, 'https://login.bobelocks.com/common/login');
});

test('the bare-domain drift remembers the resolvable upstream', () => {
  const local = buildHostMap(MS_HOSTS, 'bobelocks.com');
  assert.strictEqual(mapHost('microsoftonline.com', local), 'login.bobelocks.com');
  assert.strictEqual(local.drift.get('login.bobelocks.com'), 'login.microsoftonline.com');

  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  p.hostMap = local;
  assert.strictEqual(resolveUpstream(p, 'login.bobelocks.com', '/common/login').origHost,
    'login.microsoftonline.com');
});

test('a bare-domain drift recorded before the fix still resolves with the sub', () => {
  // Older maps stored the bare name as the learned upstream.
  const local = buildHostMap(MS_HOSTS, 'bobelocks.com');
  local.drift.set('login.bobelocks.com', 'microsoftonline.com');
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  p.hostMap = local;
  assert.strictEqual(resolveUpstream(p, 'login.bobelocks.com', '/').origHost,
    'login.microsoftonline.com');
});

test('a lure on the apex lands on the primary sign-in, not the marketing page', () => {
  const hosts = MS_HOSTS.concat([{ phish_sub: '', domain: 'www.microsoft.com', landing: '/' }]);
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: hosts });
  const route = lureRoute(p, resolveUpstream(p, 'bobelocks.com', '/?l=tok'), '/?l=tok');
  assert.strictEqual(route.origHost, 'login.microsoftonline.com');
  assert.match(route.landing, /^\/common\//);

  // A deep apex path keeps the marketing origin and its own `/` landing.
  const deep = resolveUpstream(p, 'bobelocks.com', '/en-us/');
  assert.strictEqual(deep.origHost, 'www.microsoft.com');
  assert.strictEqual(lureRoute(p, deep, '/en-us/'), deep);
});

test('drift hosts route instead of decoying, and foreign hosts still decoy', () => {
  // phishletForHost used to only match exact phish hosts, so a drift name the
  // page referenced 404'd ("Page not found") before CORS even mattered.
  const path = require('node:path');
  const { ProxyServer } = require('../src/main/proxy/server');
  const { loadFile } = require('../src/main/phishlets/loader');
  const docs = ['microsoft', 'google', 'yahoo']
    .map((n) => compilePhishlet(loadFile(path.resolve(__dirname, '..', 'phishlets', `${n}.yaml`)), {
      baseDomain: 'bobelocks.com', httpsPort: 8443
    }));
  const server = new ProxyServer({ phishlets: docs, certDir: require('node:os').tmpdir() });

  // Declared drift hosts must route to their exact upstream.
  assert.strictEqual(server.phishletForHost('browsereventsdata.bobelocks.com').name, 'microsoft');
  assert.strictEqual(server.phishletForHost('portal.bobelocks.com').name, 'microsoft');
  assert.strictEqual(resolveUpstream(server.phishletForHost('portal.bobelocks.com'), 'portal.bobelocks.com', '/').origHost,
    'portal.microsoft.com');

  // Unknown drift still resolves (to the primary target) rather than decoying.
  assert.ok(server.phishletForHost('something.new.bobelocks.com'));

  // A host outside every base domain is still a decoy.
  assert.strictEqual(server.phishletForHost('nope.example.com'), null);
});

test('the microsoft phishlet declares the drift hosts the live page needs', () => {
  const path = require('node:path');
  const { loadFile } = require('../src/main/phishlets/loader');
  const p = compilePhishlet(loadFile(path.resolve(__dirname, '..', 'phishlets', 'microsoft.yaml')));
  const origs = p.hosts.map((h) => (h.orig_sub ? `${h.orig_sub}.${h.domain}` : h.domain));
  for (const need of ['portal.microsoft.com', 'browser.events.data.microsoft.com', 'passwordreset.microsoftonline.com', 'fpt.microsoft.com']) {
    assert.ok(origs.includes(need), `missing ${need}`);
  }
});

test('a host outside every base domain still returns null', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  assert.strictEqual(resolveUpstream(p, 'unrelated.example', '/x'), null);
});

test('undeclared drift round-trips to its real upstream, not the apex', () => {
  // Real repro: the apex is owned (`www.microsoft.com`), so every `*.` suffix
  // matched it and an undeclared `passwordreset.<base>` became the NXDOMAIN
  // `passwordreset.www.microsoft.com`. The rewriter records where a drift host
  // really came from; resolveUpstream must use that, and an unseen label must
  // not fall onto the apex origin either.
  const p = compilePhishlet({
    name: 'ms',
    base_domain: 'bobelocks.com',
    proxy_hosts: [...MS_HOSTS, { phish_sub: '', domain: 'www.microsoft.com', landing: '/' }]
  });
  const mapped = mapHost('passwordreset.microsoftonline.com', p.hostMap);
  assert.strictEqual(mapped, 'passwordreset.bobelocks.com');
  assert.strictEqual(resolveUpstream(p, mapped, '/?ru=x').origHost, 'passwordreset.microsoftonline.com');
  // Never-seen label: first host, not `never-seen.www.microsoft.com`.
  assert.strictEqual(resolveUpstream(p, 'never-seen.bobelocks.com', '/x').origHost, 'login.microsoftonline.com');
  // The bare apex still gets the apex origin.
  assert.strictEqual(resolveUpstream(p, 'bobelocks.com', '/').origHost, 'www.microsoft.com');
});

// A phish_sub flattened to one label must still reverse-map to its exact,
// multi-label upstream host - otherwise the wrong origin gets the request (or a
// redirect loop starts). The phish host is deliberately single-label so the free
// `*.apex` edge/origin wildcard covers it.
test('a flattened phish host resolves to the matching multi-label upstream host', () => {
  const path = require('node:path');
  const { loadFile } = require('../src/main/phishlets/loader');
  const p = compilePhishlet(loadFile(path.resolve(__dirname, '..', 'phishlets', 'microsoft.yaml')), {
    baseDomain: 'bobelocks.com', httpsPort: 8443
  });
  assert.strictEqual(resolveUpstream(p, 'copilotcloud.bobelocks.com', '/home').origHost, 'copilot.cloud.microsoft');
  assert.strictEqual(resolveUpstream(p, 'outlookcloud.bobelocks.com', '/mail/').origHost, 'outlook.cloud.microsoft');
  assert.strictEqual(resolveUpstream(p, 'm365.bobelocks.com', '/login').origHost, 'm365.cloud.microsoft');
  // An exact (non-drift) match is unchanged.
  assert.strictEqual(resolveUpstream(p, 'login.bobelocks.com', '/').origHost, 'login.microsoftonline.com');
});
