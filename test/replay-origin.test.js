'use strict';

// Origin replay: planting a captured jar into a real Chromium pointed at the
// real site instead of at our own rewritten copy of it.
//
// The failure this guards is silent: if a cookie goes back on the wrong scope
// the browser accepts it, the page just renders logged-out. So the placement
// rule is asserted per branch, and the context builder is asserted to refuse a
// jar that has no original scope left rather than replaying nothing.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');

const { originPlacement, placementHost } = require('../src/main/proxy/cookies');
const { Engine } = require('../src/main/engine');

const BASE = 'cloudacmportal.com';
const OPTS = { baseDomain: BASE };

test('a domain cookie is planted on its captured Domain, not on the apex', () => {
  const p = originPlacement(
    { name: 'ESTSAUTH', value: 'v', path: '/', secure: true, origHost: 'login.microsoftonline.com', origDomain: 'login.microsoftonline.com', domain: BASE },
    OPTS
  );
  assert.strictEqual(p.domain, '.login.microsoftonline.com');
  assert.strictEqual(p.url, undefined);
  assert.strictEqual(p.secure, true);
  assert.strictEqual(placementHost(p), 'login.microsoftonline.com');
});

test('a flattened domain cookie falls back to the host that set it, host-only', () => {
  // `origDomain` was clobbered to the apex by an old keepalive re-store, so the
  // only faithful scope left is the recording host.
  const p = originPlacement(
    { name: 'uaid', value: 'v', path: '/', origHost: 'login.live.com', origDomain: BASE, domain: BASE },
    OPTS
  );
  assert.strictEqual(p.domain, undefined);
  assert.strictEqual(p.url, 'https://login.live.com/');
  assert.strictEqual(placementHost(p), 'login.live.com');
});

test('__Host- never carries a Domain and is pinned to Path=/', () => {
  const p = originPlacement(
    { name: '__Host-MSAAUTHP', value: 'v', path: '/mail', origHost: 'login.live.com', origDomain: 'live.com' },
    OPTS
  );
  assert.strictEqual(p.domain, undefined);
  assert.strictEqual(p.path, '/');
  assert.strictEqual(p.url, 'https://login.live.com/');
});

test('__Secure- keeps its Domain', () => {
  const p = originPlacement(
    { name: '__Secure-X', value: 'v', path: '/', origHost: 'login.live.com', origDomain: 'live.com' },
    OPTS
  );
  assert.strictEqual(p.domain, '.live.com');
});

test('the path survives a host-only placement', () => {
  const p = originPlacement({ name: 'c', value: 'v', path: '/mail/inbox', origHost: 'outlook.cloud.microsoft' }, OPTS);
  assert.strictEqual(p.url, 'https://outlook.cloud.microsoft/mail/inbox');
  assert.strictEqual(p.path, '/mail/inbox');
});

test('SameSite is normalised and None forces Secure', () => {
  const p = originPlacement({ name: 'c', value: 'v', origHost: 'x.microsoft.com', sameSite: 'none' }, OPTS);
  assert.strictEqual(p.sameSite, 'None');
  assert.strictEqual(p.secure, true);
  assert.strictEqual(originPlacement({ name: 'c', value: 'v', origHost: 'x', sameSite: 'lax' }, OPTS).sameSite, 'Lax');
  assert.strictEqual(originPlacement({ name: 'c', value: 'v', origHost: 'x', sameSite: 'weird' }, OPTS).sameSite, undefined);
});

test('a cookie with no scope left is refused', () => {
  assert.strictEqual(originPlacement({ name: 'orphan', value: 'v', domain: BASE }, OPTS), null);
  assert.strictEqual(originPlacement({ value: 'no name' }, OPTS), null);
});

// ---------------------------------------------------------------------------

function portPair() {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const httpPort = srv.address().port;
      srv.close(() => {
        const s2 = net.createServer();
        s2.listen(0, '127.0.0.1', () => {
          const httpsPort = s2.address().port;
          s2.close(() => resolve({ httpPort, httpsPort }));
        });
      });
    });
  });
}

const ROOT = path.join(__dirname, '..');

async function booted(cookies, ua = 'Mozilla/5.0 (Test) Chrome/140', phishlet = 'microsoft') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-origin-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  const { httpPort, httpsPort } = await portPair();
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: BASE, httpPort, httpsPort
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  const at = Date.now();
  const sid = 's-origin';
  engine.db.ensureSession({ sessionId: sid, phishlet, host: `login.${BASE}`, at, ip: '1.2.3.4', ua, referer: '' });
  engine.db.addSnapshot({ sessionId: sid, at, reason: 'credential', cookies });
  engine.db.markCaptured(sid, at);
  return { engine, sid };
}

test('origin context targets the real app host and drops our own cookies', async () => {
  const { engine, sid } = await booted([
    { name: 'ESTSAUTH', value: 'v', domain: BASE, origDomain: 'login.microsoftonline.com', origHost: 'login.microsoftonline.com', path: '/', secure: true, httpOnly: true, sameSite: 'None' },
    { name: 'OIDC', value: '1', domain: BASE, origDomain: 'outlook.cloud.microsoft', origHost: 'outlook.cloud.microsoft', path: '/', secure: true, sameSite: 'none' },
    { name: '__sable_sid_microsoft', value: 'own-row', domain: BASE, origHost: '', path: '/', secure: true }
  ]);
  try {
    const ctx = engine.buildOriginContext(sid);
    assert.strictEqual(ctx.url, 'https://outlook.cloud.microsoft/mail/');
    assert.strictEqual(ctx.host, 'outlook.cloud.microsoft');
    assert.ok(!ctx.cookies.some((c) => /^__sable_/.test(c.name)), 'our sid means nothing to Microsoft');
    const auth = ctx.cookies.find((c) => c.name === 'ESTSAUTH');
    assert.strictEqual(auth.domain, '.login.microsoftonline.com');
    assert.strictEqual(ctx.onTarget, 2, 'only the app-origin cookies reach the first page (OIDC + OWAAppIdType)');
    assert.strictEqual(ctx.userAgent, 'Mozilla/5.0 (Test) Chrome/140', 'the captured UA rides along');
  } finally { await engine.stop(); }
});

test('a consumer jar origin-replays via the MSA authorize, not the work app', async () => {
  // Opening outlook.cloud.microsoft cold makes the app compose its own
  // authorize on the work-only `organizations` tenant, so a personal account
  // gets a work-account picker. The MSA front's own authorize is the hop the
  // app makes after a real login and silent-auths with the planted MSPAuth.
  const { engine, sid } = await booted([
    { name: 'MSPAuth', value: 'v', domain: BASE, origDomain: 'live.com', origHost: 'login.live.com', path: '/', secure: true, httpOnly: true, sameSite: 'None' },
    { name: '__Host-MSAAUTHP', value: 'v', domain: '', origDomain: 'login.live.com', origHost: 'login.live.com', path: '/', secure: true, httpOnly: true, sameSite: 'None' },
    { name: 'OIDC', value: '1', domain: BASE, origDomain: 'outlook.cloud.microsoft', origHost: 'outlook.cloud.microsoft', path: '/', secure: true }
  ], 'Mozilla/5.0 (Test) Firefox/146', 'microsoft-personal');
  try {
    const ctx = engine.buildOriginContext(sid);
    const u = new URL(ctx.url);
    assert.strictEqual(u.host, 'login.live.com', 'the MSA front, not the app');
    assert.strictEqual(u.pathname, '/oauth20_authorize.srf');
    assert.strictEqual(u.searchParams.get('client_id'), '9199bf20-a13f-4107-85dc-02114787ef48');
    assert.strictEqual(ctx.host, 'login.live.com');
    assert.ok(ctx.onAppDomain >= 1, 'the app-origin cookies are still reported');
    assert.ok(!/\/organizations\//.test(ctx.url));
    const host = ctx.cookies.find((c) => c.name === '__Host-MSAAUTHP');
    assert.strictEqual(host.domain, undefined, '__Host- cannot carry a Domain');
    assert.strictEqual(host.url, 'https://login.live.com/');
  } finally { await engine.stop(); }
});

test('origin context refuses a jar with no original scope', async () => {
  // A name the phishlet's replay_hosts does not know, with no recording host:
  // there is nothing truthful to aim at.
  const { engine, sid } = await booted([
    { name: 'weird_thing', value: 'v', domain: BASE, path: '/', secure: true }
  ], undefined, 'yahoo');
  try {
    // A jar captured before `origDomain`/`origHost` (only our apex on every
    // record) plants nothing on a real host, so it says so instead of opening a
    // logged-out browser.
    assert.throws(() => engine.buildOriginContext(sid), /no original scope/);
  } finally { await engine.stop(); }
});

test('a keepalive re-store keeps origDomain instead of collapsing it to the apex', async () => {
  const { engine, sid } = await booted([
    { name: 'ESTSAUTH', value: 'v', domain: BASE, origDomain: 'login.microsoftonline.com', origHost: 'login.microsoftonline.com', path: '/', secure: true, httpOnly: true }
  ]);
  try {
    await engine.refreshSession(sid);
    const jar = engine.proxy.jars.get(sid);
    const rec = [...jar.cookies.values()].find((c) => c.name === 'ESTSAUTH');
    assert.strictEqual(rec.origDomain, 'login.microsoftonline.com', 'a keepalive must not destroy the real scope');
  } finally { await engine.stop(); }
});
