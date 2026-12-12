'use strict';

// Keepalive: a ready session is walked through the proxy on a timer so Microsoft
// re-issues ESTSAUTH/ESTSAUTHPERSISTENT and the jar stops dying on its own clock.
// The transport is injected here, so these tests never touch the network.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

function portPair(offset = 0) {
  const base = 22000 + ((process.pid % 1200) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-keep-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  return root;
}

async function booted(fetchImpl) {
  const root = workspace();
  const { httpPort, httpsPort } = portPair();
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'newzone.example', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {},
    refreshFetch: fetchImpl
  });
  await engine.start();
  const at = Date.now();
  const sid = 's-keepalive';
  engine.db.ensureSession({ sessionId: sid, phishlet: 'microsoft', host: 'login.newzone.example', at, ip: '1.2.3.4', ua: 'x', referer: '' });
  engine.db.addSnapshot({ sessionId: sid, at, reason: 'credential', cookies: [
    { name: 'ESTSAUTH', value: 'old', domain: 'newzone.example', path: '/', secure: true, httpOnly: true }
  ] });
  engine.db.markCaptured(sid, at);
  return { engine, sid };
}

test('keepalive walks the app with the jar and carries upstream cookies forward', async () => {
  const calls = [];
  const { engine, sid } = await booted(async (url, { cookie, headers }) => {
    calls.push({ url, cookie, headers });
    if (calls.length === 1) {
      return { status: 302, headers: { location: '/authorize' }, setCookie: ['ESTSAUTH=fresh; Path=/; Secure; HttpOnly'] };
    }
    return { status: 200, headers: {}, setCookie: [] };
  });
  try {
    const r = await engine.refreshSession(sid);
    assert.strictEqual(r.ok, true, 'a 2xx on the chain is a success');
    assert.strictEqual(calls.length, 2, 'the redirect is followed once');
    // The proxy finds the session by this cookie; a capture does not always carry it.
    assert.match(calls[0].cookie, /__sable_sid_microsoft=s-keepalive/);
    // Marked on EVERY hop: sessionFrom must not rotate a keepalive walk (that
    // minted a new session per refresh and refreshed nothing).
    assert.strictEqual(calls[0].headers['x-sable-keepalive'], '1');
    assert.strictEqual(calls[1].headers['x-sable-keepalive'], '1');
    assert.match(calls[0].cookie, /ESTSAUTH=old/);
    // The renewed value from the first hop is what the second hop sends.
    assert.match(calls[1].cookie, /ESTSAUTH=fresh/);
    assert.doesNotMatch(calls[1].cookie, /ESTSAUTH=old/);
    assert.match(calls[1].url, /\/authorize$/);
  } finally {
    await engine.stop();
  }
});

test('keepalive drops a cookie the upstream expires', async () => {
  const seen = [];
  const { engine, sid } = await booted(async (url, { cookie }) => {
    seen.push(cookie);
    if (seen.length === 1) {
      return { status: 302, headers: { location: '/' }, setCookie: ['ESTSAUTH=; Max-Age=0; Path=/'] };
    }
    return { status: 200, headers: {}, setCookie: [] };
  });
  try {
    await engine.refreshSession(sid);
    assert.match(seen[0], /ESTSAUTH=old/);
    assert.doesNotMatch(seen[1], /ESTSAUTH=/, 'the expired cookie is not sent again');
  } finally {
    await engine.stop();
  }
});

test('a revoked live lure is replaced, not reused', async () => {
  const { engine, sid } = await booted(async () => ({ status: 200, headers: {}, setCookie: [] }));
  try {
    const first = await engine.mintLiveLink(sid);
    const token = /[?&]l=([A-Za-z0-9_-]+)/.exec(first.target);
    assert.ok(token, 'the replay target carries a lure');
    engine.revokeLure(token[1]);
    const second = await engine.mintLiveLink(sid);
    const again = /[?&]l=([A-Za-z0-9_-]+)/.exec(second.target);
    assert.ok(again, 'a fresh lure is planted');
    assert.notStrictEqual(again[1], token[1], 'the dead token is not reused');
  } finally {
    await engine.stop();
  }
});

test('gateway tokens are pruned but operator lures are kept', async () => {
  const { engine } = await booted(async () => ({ status: 200, headers: {}, setCookie: [] }));
  try {
    engine.createLure({ phishlet: 'microsoft', label: 'campaign' });
    const gw = engine.createGateway({ name: 'g', host: 'go.other.test' });
    for (let i = 0; i < 12; i++) engine.gatewayPage(gw);
    const n = engine.pruneGatewayLures(5);
    assert.ok(n >= 6, 'older gateway tokens go');
    const left = engine.lures.list();
    assert.strictEqual(left.filter((l) => l.label === 'campaign').length, 1, 'operator lure survives');
    assert.ok(left.filter((l) => String(l.label).startsWith('gw:')).length <= 5);
  } finally {
    await engine.stop();
  }
});

test('clearing all lures revokes every token but gateways keep minting', async () => {
  const { engine } = await booted(async () => ({ status: 200, headers: {}, setCookie: [] }));
  try {
    engine.createLure({ phishlet: 'microsoft', label: 'a' });
    engine.createLure({ phishlet: 'microsoft', label: 'b' });
    const gw = engine.createGateway({ name: 'g', host: 'go.other.test' });
    assert.ok(engine.lures.list().length >= 2);
    const r = engine.clearLures();
    assert.ok(r.revoked >= 2);
    assert.strictEqual(engine.lures.list().length, 0);
    // A gateway visit still hands off, because it mints after the clear.
    const page = engine.gatewayPage(gw);
    assert.match(page.dest, /\?l=[A-Za-z0-9_-]+/);
  } finally {
    await engine.stop();
  }
});

test('clearing cookies empties the jar but keeps the session and creds', async () => {
  const { engine, sid } = await booted(async () => ({ status: 200, headers: {}, setCookie: [] }));
  try {
    engine.db.addCapture({ sessionId: sid, at: Date.now(), kind: 'credential', name: 'password', value: 'pw', source: 'form', method: 'POST', phishlet: 'microsoft' });
    assert.ok(engine.db.latestCookies(sid), 'a snapshot exists to start with');
    const r = await engine.clearSessionCookies(sid);
    assert.strictEqual(r.snapshots, 1);
    assert.strictEqual(engine.db.latestCookies(sid), null, 'no snapshot survives');
    assert.ok(engine.db.getSession(sid), 'the session row stays');
    assert.deepStrictEqual(Object.keys(engine.sessionDetail(sid).credentials), ['password'], 'credentials stay');
    assert.strictEqual(engine.proxy.jars.get(sid).size(), 0, 'the in-memory jar is dropped');
  } finally {
    await engine.stop();
  }
});

test('clearing all cookies hits every session', async () => {
  const { engine, sid } = await booted(async () => ({ status: 200, headers: {}, setCookie: [] }));
  try {
    const r = await engine.clearAllCookies();
    assert.ok(r.sessions >= 1);
    assert.strictEqual(engine.db.latestCookies(sid), null);
  } finally {
    await engine.stop();
  }
});

test('keepalive reports a rejected session', async () => {  const { engine, sid } = await booted(async () => ({ status: 401, headers: {}, setCookie: [] }));
  try {
    const r = await engine.refreshSession(sid);
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.status, 401);
  } finally {
    await engine.stop();
  }
});
