'use strict';

// Lure prefill: an operator can attach an address to a lure and it must ride the
// copyable URL in a form mail clients will not mangle (base64url, no + / =).
// The gate side decodes it - see prefill.test.js and prefill-flow.test.js.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

function portPair(offset = 0) {
  const base = 23500 + ((process.pid % 900) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-pf-lure-'));
  for (const d of ['data', 'certs']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  return root;
}

test('an address on a lure rides the URL as base64url and survives a reload', async () => {
  const root = workspace();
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
  await engine.start();
  try {
    const lure = engine.createLure({ phishlet: 'microsoft', path: '/', email: 'ada@example.com' });
    assert.match(lure.url, /[?&]l=[^&]+&login_hint=/, lure.url);
    const encoded = new URL(lure.url).searchParams.get('login_hint');
    assert.doesNotMatch(encoded, /[+/=]/, 'base64url, no characters a mail client rewrites');
    assert.strictEqual(Buffer.from(encoded, 'base64url').toString(), 'ada@example.com');

    // listLures rebuilds the URL, so the hint must come back with it.
    const listed = engine.listLures().find((l) => l.token === lure.token);
    assert.strictEqual(new URL(listed.url).searchParams.get('login_hint'), encoded);
    assert.strictEqual(listed.email, 'ada@example.com');
  } finally {
    await engine.stop();
  }
});

test('a lure without an address stays clean', async () => {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(4);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  try {
    const lure = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.doesNotMatch(lure.url, /login_hint/);
  } finally {
    await engine.stop();
  }
});
