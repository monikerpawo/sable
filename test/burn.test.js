'use strict';

// Burn/rotate control (BUGS #4). Burning must (a) revoke every open lure, (b)
// persist so the state survives a restart, (c) report a drain window plus what
// is still in flight vs ready, and (d) make the proxy decoy only sessions first
// seen AFTER the burn so in-flight logins finish and new victims bounce.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Engine } = require('../src/main/engine');
const { isReady, readyNames, READY_NAMES } = require('../src/main/session-ready');

const ROOT = path.resolve(__dirname, '..');

function portPair(offset = 0) {
  const base = 24000 + ((process.pid % 1500) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-burn-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  const bundled = path.join(ROOT, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(root, 'phishlets', f));
  }
  return root;
}

function makeEngine(root, ports) {
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'burn.test', httpPort: ports.httpPort, httpsPort: ports.httpsPort, livePort: 0
  }));
  return new Engine({
    root,
    dataDir: path.join(root, 'data'),
    certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'),
    openExternal: async () => {}
  });
}

test('isReady matches the target SSO cookies, per phishlet', () => {
  assert.equal(isReady([{ name: 'ESTSAUTH', value: 'x' }], 'microsoft'), true);
  assert.equal(isReady([{ name: 'A1', value: 'x' }], 'microsoft'), false);
  // Yahoo's A1 is a pre-auth device cookie; only a captured password makes the
  // jar replayable.
  assert.equal(isReady([{ name: 'A1', value: 'x' }], 'yahoo'), false);
  assert.equal(isReady([{ name: 'A1', value: 'x' }], 'yahoo', true), true);
  assert.equal(isReady([], 'google'), false);
  assert.deepEqual(readyNames('nope'), READY_NAMES.microsoft);
});

test('burn revokes all lures, persists, and clears on endBurn', async () => {
  const root = workspace();
  const engine = makeEngine(root, portPair(0));
  await engine.start();
  try {
    engine.createLure({ phishlet: 'microsoft', label: 'a' });
    engine.createLure({ phishlet: 'microsoft', label: 'b' });
    assert.equal(engine.listLures().length, 2);

    const report = engine.burn({ drainMs: 60000 });
    assert.equal(report.active, true);
    assert.equal(report.revoked, 2, 'both open lures revoked');
    assert.equal(report.secondsLeft > 0, true, 'drain countdown is running');
    assert.equal(engine.listLures().length, 0, 'lures are gone');
    assert.equal(engine.burnMeta().active, true);

    const again = engine.endBurn();
    assert.equal(again.active, false);
    assert.equal(engine.burnMeta(), null);
  } finally {
    await engine.stop();
  }
});

test('a burn survives an engine restart (persisted meta)', async () => {
  const root = workspace();
  const ports = portPair(10);
  let engine = makeEngine(root, ports);
  await engine.start();
  engine.burn({ drainMs: 120000 });
  await engine.stop();

  engine = makeEngine(root, ports);
  await engine.start();
  try {
    const meta = engine.burnMeta();
    assert.ok(meta && meta.active, 'burn state reloaded from the DB');
    assert.ok(meta.since <= Date.now());
    engine.endBurn();
  } finally {
    await engine.stop();
  }
});

test('the proxy decoys only sessions first seen after the burn', async () => {
  const root = workspace();
  const engine = makeEngine(root, portPair(20));
  await engine.start();
  try {
    const proxy = engine.proxy;
    assert.equal(proxy.isBurnDecoy({}, 'fresh'), false, 'no burn -> never decoyed');

    engine.burn({ drainMs: 60000 });
    const since = engine.burnMeta().since;

    proxy.sessionFirstSeen.clear();
    assert.equal(proxy.isBurnDecoy({}, 'newcomer'), true, 'a brand-new session is decoyed');

    proxy.sessionFirstSeen.set('inflight', since - 5000);
    assert.equal(proxy.isBurnDecoy({}, 'inflight'), false, 'a session seen before the burn passes');

    proxy.sessionFirstSeen.set('late', since + 5000);
    assert.equal(proxy.isBurnDecoy({}, 'late'), true, 'a session first seen after the burn is decoyed');
  } finally {
    await engine.stop();
  }
});
