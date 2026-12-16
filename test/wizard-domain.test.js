'use strict';

// The first-run wizard's base domain is authoritative over the shipped YAML
// default, and lure URLs carry the real port. Both were sources of a real
// mismatch: the header showed the wizard's domain while phish hosts still
// answered on the YAML default, so a lure carried a hostname nothing served.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { compilePhishlet } = require('../src/main/proxy/server');
const { loadFile } = require('../src/main/phishlets/loader');
const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

// Unique-per-run ports: node --test may run files concurrently, and the real
// app often holds 8443/8080. Derive from the PID so parallel runs never clash.
function portPair(offset = 0) {
  const base = 21000 + ((process.pid % 1500) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-wiz-'));
  for (const d of ['data', 'certs']) fs.mkdirSync(path.join(root, d), { recursive: true });
  // Phishlet seeds with the SHIPPED default, exactly as the packaged app does.
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  const bundled = path.join(ROOT, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(root, 'phishlets', f));
  }
  return root;
}

test('compilePhishlet lets the option override the YAML base_domain', () => {
  const doc = loadFile(path.join(ROOT, 'phishlets', 'microsoft.yaml'));
  assert.strictEqual(doc.base_domain, 'microsoft-login-verify.online', 'shipped default');
  const p = compilePhishlet(doc, { baseDomain: 'bobelocks.com' });
  assert.strictEqual(p.baseDomain, 'bobelocks.com');
  const { mapHost } = require('../src/main/proxy/rewrite');
  assert.strictEqual(mapHost('login.microsoftonline.com', p.hostMap), 'login.bobelocks.com');
});

test('a bare compile keeps the YAML default (documents the precedence)', () => {
  const doc = loadFile(path.join(ROOT, 'phishlets', 'microsoft.yaml'));
  assert.strictEqual(compilePhishlet(doc).baseDomain, 'microsoft-login-verify.online');
});

test('engine: the wizard domain renames phish hosts, lure URLs carry the port', async () => {
  const root = workspace();
  // The operator completed the wizard with their own domain, on non-443 ports.
  const { httpPort, httpsPort } = portPair(0);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
  }));

  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  const status = await engine.start();
  try {
    assert.strictEqual(status.baseDomain, 'bobelocks.com');

    const lure = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.match(lure.url, new RegExp(`^https://login\\.bobelocks\\.com:${httpsPort}/\\?l=`), lure.url);

    // Every microsoft host renamed too.
    const info = engine.listPhishlets().loaded.find((p) => p.name === 'microsoft');
    assert.ok(info.hosts.some((h) => h.phish === 'login.bobelocks.com'));
    assert.ok(!JSON.stringify(info.hosts).includes('sable.test'), 'no stale default remains');
  } finally {
    await engine.stop();
  }
});

test('on 443 the lure URL has no port suffix', async () => {
  const root = workspace();
  const { httpPort } = portPair(1);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort: 443
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  // The real app (or another test) may already hold 443, in which case the
  // proxy cannot bind. The URL formatting is what this test checks, and that
  // does not need a live listener.
  try { await engine.start(); } catch (err) { /* 443 busy */ }
  try {
    const lure = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.match(lure.url, /^https:\/\/login\.bobelocks\.com\/\?l=/, lure.url);
    assert.ok(!lure.url.includes(':443'), '443 must be implicit');
  } finally {
    await engine.stop();
  }
});

test('listLures returns the full openable URL with the real port', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(4);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  await engine.start();
  try {
    engine.createLure({ phishlet: 'microsoft', path: '/', label: 'list' });
    const listed = engine.listLures();
    assert.strictEqual(listed.length, 1);
    // Must be openable as-is: full host, real port, token attached.
    assert.match(listed[0].url, new RegExp(`^https://login\\.bobelocks\\.com:${httpsPort}/\\?l=[A-Za-z0-9_-]+$`), listed[0].url);
    // And consistent with createLure's output.
    const fresh = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.match(fresh.url, new RegExp(`^https://login\\.bobelocks\\.com:${httpsPort}/\\?l=`));
  } finally {
    await engine.stop();
  }
});

test('completing the wizard with a NEW domain renames live hosts', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(2);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'sable.test', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  await engine.start();
  try {
    const before = engine.listPhishlets().loaded.find((p) => p.name === 'microsoft');
    assert.ok(before.hosts.some((h) => h.phish === 'login.sable.test'));

    const done = await engine.completeSetup({ baseDomain: 'bobelocks.com' });
    assert.strictEqual(done.ok, true, JSON.stringify(done));

    const after = engine.listPhishlets().loaded.find((p) => p.name === 'microsoft');
    assert.ok(after.hosts.some((h) => h.phish === 'login.bobelocks.com'),
      JSON.stringify(after.hosts));

    const lure = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.match(lure.url, new RegExp(`^https://login\\.bobelocks\\.com:${httpsPort}/`), lure.url);
  } finally {
    await engine.stop();
  }
});

test('a consumer replay keeps the MSA session and drops the stale context', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(8);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'newzone.example', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  await engine.start();
  try {
    const at = Date.now();
    const sid = 's-msa';
    engine.db.ensureSession({ sessionId: sid, phishlet: 'microsoft-personal', host: 'login.newzone.example', at, ip: '1.2.3.4', ua: 'x', referer: '' });
    engine.db.addSnapshot({ sessionId: sid, at, reason: 'credential', cookies: [
      { name: '__Host-MSAAUTHP', value: 'sess', domain: '', path: '/', secure: true, httpOnly: true },
      { name: 'MSPCID', value: 'cid', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'MUID', value: 'mid', domain: 'oldzone.test', path: '/', secure: false, httpOnly: false },
      { name: 'NAP', value: 'ctx', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'ANON', value: 'a', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'MSPAuth', value: 'Disabled', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'esctx-abc', value: 'e', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'fpc', value: 'f', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true }
    ] });
    engine.db.markCaptured(sid, at);
    engine.db.addCapture({ sessionId: sid, at, kind: 'credential', name: 'username', value: 'jade@outlook.com' });
    // A fresh capture keeps the session, drops only the flow context, and starts
    // on the MSA front's authorize (silent code, no password page).
    await engine.openLiveSession(sid);
    let entry = [...engine.live.tokens.values()].pop();
    let names = new Set(entry.cookies.map((c) => c.name));
    for (const n of ['__Host-MSAAUTHP', 'MSPCID', 'MUID', 'MSPAuth']) assert.ok(names.has(n), n + ' kept');
    for (const n of ['NAP', 'ANON', 'esctx-abc', 'fpc']) assert.strictEqual(names.has(n), false, n + ' dropped');
    assert.match(entry.targetUrl, /^https:\/\/livep\.newzone\.example(?::\d+)?\/oauth20_authorize\.srf\?/,
      'consumer replay targets the MSA front authorize, not the AAD compose');
    assert.match(entry.targetUrl, /login_hint=jade%40outlook\.com/);
    // `__Host-` is host-only, so the injector must serve from the MSA front or the
    // browser stores it on the AAD host and the front never sees a session.
    assert.strictEqual(entry.cookieHost, 'livep.newzone.example');

    // Once stale, the dead session is dropped too and the identity is kept so the
    // sign-in fallback can be prefilled.
    const old = Date.now() - 3 * 3600 * 1000;
    const sid2 = 's-msa2';
    engine.db.ensureSession({ sessionId: sid2, phishlet: 'microsoft-personal', host: 'login.newzone.example', at: old, ip: '1.2.3.4', ua: 'x', referer: '' });
    engine.db.addSnapshot({ sessionId: sid2, at: old, reason: 'credential', cookies: [
      { name: '__Host-MSAAUTHP', value: 'sess', domain: '', path: '/', secure: true, httpOnly: true },
      { name: 'MSPAuth', value: 'dead', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'MSPCID', value: 'cid', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true }
    ] });
    engine.db.addCapture({ sessionId: sid2, at: old, kind: 'credential', name: 'username', value: 'jade@outlook.com' });
    await engine.openLiveSession(sid2);
    entry = [...engine.live.tokens.values()].pop();
    names = new Set(entry.cookies.map((c) => c.name));
    assert.strictEqual(names.has('__Host-MSAAUTHP'), false, 'stale session dropped');
    assert.strictEqual(names.has('MSPAuth'), false, 'stale session dropped');
    assert.ok(names.has('MSPCID'), 'identity still kept');
    assert.match(entry.targetUrl, /\/oauth20_authorize\.srf\?/, 'stale replay targets the live front');
  } finally {
    await engine.stop();
  }
});

test('open live session re-scopes captured cookies onto the current apex', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(6);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'newzone.example', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  await engine.start();
  try {
    const at = Date.now();
    const sid = 's-rescope';
    engine.db.ensureSession({ sessionId: sid, phishlet: 'microsoft', host: 'login.newzone.example', at, ip: '1.2.3.4', ua: 'x', referer: '' });
    engine.db.addSnapshot({ sessionId: sid, at, reason: 'credential', cookies: [
      { name: 'ESTSAUTH', value: 'v', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: 'MSPAuth', value: 'm', domain: 'oldzone.test', path: '/', secure: true, httpOnly: true },
      { name: '__Host-GAPS', value: 'g', domain: '', path: '/', secure: true, httpOnly: true }
    ] });
    engine.db.markCaptured(sid, at);
    await engine.openLiveSession(sid);
    const entry = [...engine.live.tokens.values()].pop();
    const byName = new Map(entry.cookies.map((c) => [c.name, c]));
    // The stale apex is replaced so the browser will actually store the cookie.
    assert.strictEqual(byName.get('ESTSAUTH').domain, 'newzone.example');
    // __Host- must stay host-only (no Domain) or the browser rejects it.
    assert.strictEqual(byName.get('__Host-GAPS').domain, '');
    // A work (AAD) jar drops MSA leftovers so OWA does not take the cascade path.
    assert.strictEqual(byName.has('MSPAuth'), false);
    // The live target is the app's FINAL origin so reset + cookie expiry share it.
    assert.match(entry.targetUrl, /^https:\/\/outlookcloud\.newzone\.example(?::\d+)?\//);
  } finally {
    await engine.stop();
  }
});

test('pause holds visitors, survives a restart and resumes', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(9);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'newzone.example', httpPort, httpsPort
  }));
  const make = () => new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  let engine = make();
  await engine.start();
  assert.strictEqual(engine.pauseReport().paused, false);
  engine.pause('lunch');
  assert.strictEqual(engine.pauseReport().paused, true);
  await engine.stop();

  // The flag is meta-persisted: a restart must still be paused.
  engine = make();
  await engine.start();
  try {
    assert.strictEqual(engine.pauseReport().paused, true, 'still paused after restart');
    assert.strictEqual(engine.pauseReport().note, 'lunch');
    engine.resume();
    assert.strictEqual(engine.pauseReport().paused, false);
    await engine.stop();
    engine = make();
    await engine.start();
    assert.strictEqual(engine.pauseReport().paused, false, 'resume also persists');
  } finally {
    await engine.stop();
  }
});

test('copy live link mints without opening and outlives the click-through window', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(7);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'newzone.example', httpPort, httpsPort
  }));
  let opened = 0;
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => { opened++; }
  });
  await engine.start();
  try {
    const at = Date.now();
    const sid = 's-copy-link';
    engine.db.ensureSession({ sessionId: sid, phishlet: 'microsoft', host: 'login.newzone.example', at, ip: '1.2.3.4', ua: 'x', referer: '' });
    engine.db.addSnapshot({ sessionId: sid, at, reason: 'credential', cookies: [
      { name: 'ESTSAUTH', value: 'v', domain: 'newzone.example', path: '/', secure: true, httpOnly: true }
    ] });
    engine.db.markCaptured(sid, at);

    const res = await engine.mintLiveLink(sid);
    assert.strictEqual(opened, 0, 'copying must not open a browser');
    assert.match(res.url, /\/open\//);
    assert.strictEqual(res.expiresInMs, Engine.COPY_LINK_TTL_MS);
    assert.ok(Engine.COPY_LINK_TTL_MS > engine.live.ttlMs, 'longer than the click-through window');
    assert.strictEqual([...engine.live.tokens.values()].pop().ttlMs, Engine.COPY_LINK_TTL_MS);

    await engine.openLiveSession(sid);
    assert.strictEqual(opened, 1, 'open still opens');
  } finally {
    await engine.stop();
  }
});





