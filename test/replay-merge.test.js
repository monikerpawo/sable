'use strict';

// A replay row's own cookie jar degrades: its upstream traffic re-sets only a
// subset and Yahoo/AAD delete cookies they do not recognise, so after a couple
// of attempts the row carries a handful of app cookies while the victim row it
// was seeded from still holds the sign-in jar. Planting the thin copy parked the
// operator on a sign-in page; the next attempt planted an even thinner one.
// `buildLiveContext` must merge the family: own values win, missing names come
// back from the capture.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

function portPair(offset = 0) {
  const base = 24000 + ((process.pid % 900) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-merge-'));
  for (const d of ['data', 'certs']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  const bundled = path.join(ROOT, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(root, 'phishlets', f));
  }
  return root;
}

const auth = (name, value) => ({ name, value, domain: '.yahoo.com', path: '/', secure: true });

test('a replay row inherits the cookies its own jar lost from its source', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(0);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'example.test', httpPort, httpsPort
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
    const now = Date.now();
    const victim = 'victim-row-aaaaaaaaaa';
    const replay = 'replay-row-bbbbbbbbbb';
    engine.db.ensureSession({ sessionId: victim, phishlet: 'yahoo', host: 'mail.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    // The victim capture: the full sign-in jar.
    engine.db.addSnapshot({
      sessionId: victim,
      at: now,
      reason: 'response-cookies',
      cookies: [auth('A1', 'secret-a1'), auth('A3', 'secret-a3'), auth('Y', 'secret-y'), auth('T', 'secret-t'), auth('GUCS', 'g')]
    });
    engine.db.ensureSession({ sessionId: replay, phishlet: 'yahoo', host: 'mail.example.test', at: now + 1, ip: '1.2.3.4', ua: 'ua' });
    engine.db.setMeta('replay:' + replay, 1);
    engine.db.setMeta('replaySrc:' + replay, victim);
    // The replay's own jar has lost everything but A1 (and rotated A1).
    engine.db.addSnapshot({
      sessionId: replay,
      at: now + 2,
      reason: 'response-cookies',
      cookies: [auth('A1', 'rotated-a1'), auth('IDSYNC', 'x')]
    });

    const ctx = engine.buildLiveContext(replay);
    const names = ctx.cookies.map((c) => c.name);
    assert.ok(names.includes('A3'), 'lost auth cookie is restored from the capture');
    assert.ok(names.includes('Y'));
    assert.ok(names.includes('T'));
    assert.ok(names.includes('IDSYNC'), 'the row keeps its own cookie too');
    const a1 = ctx.cookies.find((c) => c.name === 'A1');
    assert.strictEqual(a1.value, 'rotated-a1', 'the row\'s fresher value wins');
    // One entry per (name, domain, path).
    const dupes = names.filter((n, i) => names.indexOf(n) !== i);
    assert.deepStrictEqual(dupes, [], 'no duplicate cookie names');
  } finally {
    await engine.stop();
  }
});

test('the freshest snapshot wins, even when it belongs to the source', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(4);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'example.test', httpPort, httpsPort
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
    const now = Date.now();
    const victim = 'fresh-victim-111111';
    const replay = 'stale-replay-222222';
    engine.db.ensureSession({ sessionId: victim, phishlet: 'yahoo', host: 'mail.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    engine.db.addSnapshot({ sessionId: victim, at: now, reason: 'response-cookies', cookies: [auth('A1', 'stale')] });
    engine.db.ensureSession({ sessionId: replay, phishlet: 'yahoo', host: 'mail.example.test', at: now + 1, ip: '1.2.3.4', ua: 'ua' });
    engine.db.setMeta('replaySrc:' + replay, victim);
    engine.db.addSnapshot({ sessionId: replay, at: now + 1, reason: 'response-cookies', cookies: [auth('A1', 'stale'), auth('IDSYNC', 'x')] });
    // A keepalive walk on the capture rotates A1 after the row's copy was taken.
    engine.db.addSnapshot({ sessionId: victim, at: now + 60000, reason: 'keepalive', cookies: [auth('A1', 'fresh'), auth('Y', 'y')] });

    const ctx = engine.buildLiveContext(replay);
    assert.strictEqual(ctx.cookies.find((c) => c.name === 'A1').value, 'fresh', 'the rotated capture value is not overwritten by the stale row copy');
    assert.ok(ctx.cookies.some((c) => c.name === 'IDSYNC'), 'the row keeps its own non-conflicting cookie');
  } finally {
    await engine.stop();
  }
});

test('a chain of replays still finds the original capture', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(2);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'example.test', httpPort, httpsPort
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
    const now = Date.now();
    const ids = ['chain-victim-111111', 'chain-replay-222222', 'chain-replay-333333'];
    engine.db.ensureSession({ sessionId: ids[0], phishlet: 'yahoo', host: 'mail.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    engine.db.addSnapshot({ sessionId: ids[0], at: now, reason: 'response-cookies', cookies: [auth('A1', 'v1'), auth('Y', 'y1')] });
    engine.db.ensureSession({ sessionId: ids[1], phishlet: 'yahoo', host: 'mail.example.test', at: now + 1, ip: '1.2.3.4', ua: 'ua' });
    engine.db.setMeta('replaySrc:' + ids[1], ids[0]);
    engine.db.addSnapshot({ sessionId: ids[1], at: now + 1, reason: 'response-cookies', cookies: [auth('A1', 'v2')] });
    engine.db.ensureSession({ sessionId: ids[2], phishlet: 'yahoo', host: 'mail.example.test', at: now + 2, ip: '1.2.3.4', ua: 'ua' });
    engine.db.setMeta('replaySrc:' + ids[2], ids[1]);
    engine.db.addSnapshot({ sessionId: ids[2], at: now + 2, reason: 'response-cookies', cookies: [auth('A1', 'v3')] });

    const ctx = engine.buildLiveContext(ids[2]);
    assert.strictEqual(ctx.cookies.find((c) => c.name === 'A1').value, 'v3');
    assert.ok(ctx.cookies.some((c) => c.name === 'Y'), 'Y comes from the original victim two hops back');
    // The chain walk must not loop on itself.
    engine.db.setMeta('replaySrc:' + ids[0], ids[2]);
    const looped = engine.buildLiveContext(ids[2]);
    assert.ok(looped.cookies.some((c) => c.name === 'Y'));
  } finally {
    await engine.stop();
  }
});

// A consumer capture's MSA session pair is what makes a replay silent-auth into
// the mailbox. The old rule dropped it after 30 minutes, so almost every replay
// fell back to a bare sign-in page even though the jar was still good.
const msa = (name, value, expires = null) => ({ name, value, domain: 'example.test', path: '/', secure: true, expires });

async function personalEngine() {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(3);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'example.test', httpPort, httpsPort
  }));
  const engine = new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
  await engine.start();
  return engine;
}

test('a consumer replay keeps its MSA session for a full day, then drops only the pair', async () => {
  const engine = await personalEngine();
  try {
    const now = Date.now();
    const freshRow = 'personal-row-cccccccccc';
    const deadRow = 'personal-row-eeeeeeeeee';
    engine.db.ensureSession({ sessionId: freshRow, phishlet: 'microsoft-personal', host: 'livep.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    engine.db.addSnapshot({
      sessionId: freshRow,
      at: now - 12 * 3600e3,
      reason: 'response-cookies',
      cookies: [msa('__Host-MSAAUTH', 'sess'), msa('MSPAuth', 'auth'), msa('MSPCID', 'cid'), msa('JSH', 'j')]
    });
    const fresh = engine.buildLiveContext(freshRow).cookies.map((c) => c.name);
    assert.ok(fresh.includes('__Host-MSAAUTH'), 'a 12h capture still replays silently');
    assert.ok(fresh.includes('MSPAuth'));

    engine.db.ensureSession({ sessionId: deadRow, phishlet: 'microsoft-personal', host: 'livep.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    engine.db.addSnapshot({
      sessionId: deadRow,
      at: now - 30 * 3600e3,
      reason: 'response-cookies',
      cookies: [msa('__Host-MSAAUTH', 'old'), msa('MSPAuth', 'old'), msa('MSPCID', 'cid'), msa('JSH', 'j')]
    });
    const dead = engine.buildLiveContext(deadRow).cookies.map((c) => c.name);
    assert.ok(!dead.includes('__Host-MSAAUTH'), 'past the MSA lifetime the pair goes');
    assert.ok(!dead.includes('MSPAuth'));
    assert.ok(dead.includes('MSPCID'), 'the identity stays so the account can be prefilled');
    assert.ok(dead.includes('JSH'));
  } finally {
    await engine.stop();
  }
});

test('a consumer session cookie that carries a passed expiry is dropped even when fresh', async () => {
  const engine = await personalEngine();
  try {
    const now = Date.now();
    const id = 'personal-row-dddddddddd';
    engine.db.ensureSession({ sessionId: id, phishlet: 'microsoft-personal', host: 'livep.example.test', at: now, ip: '1.2.3.4', ua: 'ua' });
    engine.db.addSnapshot({
      sessionId: id,
      at: now,
      reason: 'response-cookies',
      cookies: [msa('__Host-MSAAUTH', 'gone', now - 1000), msa('MSPAuth', 'gone', now - 1000), msa('MSPCID', 'cid')]
    });
    const names = engine.buildLiveContext(id).cookies.map((c) => c.name);
    assert.ok(!names.includes('MSPAuth'));
    assert.ok(names.includes('MSPCID'));
  } finally {
    await engine.stop();
  }
});
