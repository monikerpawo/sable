'use strict';

// Post-auth document viewer (prototype): with SABLE_DOC_VIEWER=1 a gateway adds
// its id to the hand-off and the landing sends a visitor to the document. A
// replay is left on the app. Off by default.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');

const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-doc-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  return root;
}

async function booted() {
  const root = workspace();
  const base = 29000 + ((process.pid % 700) * 4);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'sable.test', httpPort: base, httpsPort: base + 1
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  return engine;
}

function get(port, host, pathname, headers) {
  return new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port, path: pathname, rejectUnauthorized: false, headers: { host, ...(headers || {}) } }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

async function withViewer(fn) {
  const before = process.env.SABLE_DOC_VIEWER;
  process.env.SABLE_DOC_VIEWER = '1';
  try { await fn(); } finally {
    if (before == null) delete process.env.SABLE_DOC_VIEWER;
    else process.env.SABLE_DOC_VIEWER = before;
  }
}

test('the viewer is off by default', async () => {
  delete process.env.SABLE_DOC_VIEWER;
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'off', host: 'go.other.test' });
    assert.ok(!engine.gatewayPage(gw).dest.includes('doc='));
    assert.strictEqual(engine.gatewayDocument(gw.id), null);
  } finally {
    await engine.stop();
  }
});

test('with the viewer on the hand-off carries the gateway', async () => {
  await withViewer(async () => {
    const engine = await booted();
    try {
      const gw = engine.createGateway({ name: 'on', host: 'go.other.test' });
      const page = engine.gatewayPage(gw);
      assert.match(page.dest, /[?&]doc=/);
      assert.ok(page.dest.endsWith(`doc=${gw.id}`));
    } finally {
      await engine.stop();
    }
  });
});

test('the document route serves the invoice for the right gateway only', async () => {
  await withViewer(async () => {
    const engine = await booted();
    try {
      const gw = engine.createGateway({ name: 'inv', host: 'go.other.test' });
      const ok = await get(engine.httpsPort, 'go.other.test', `/.sable/doc?gw=${gw.id}`);
      assert.strictEqual(ok.status, 200);
      assert.match(ok.body, /__docbar/);
      assert.match(ok.body, /\.paper-blur\{filter:none/);
      // The alias works too.
      const alias = await get(engine.httpsPort, 'go.other.test', `/.aitm/doc?gw=${gw.id}`);
      assert.strictEqual(alias.status, 200);
      // An unknown id falls back to the host's own gateway.
      const own = await get(engine.httpsPort, 'go.other.test', '/.sable/doc');
      assert.strictEqual(own.status, 200);
    } finally {
      await engine.stop();
    }
  });
});

test('landing mode serves the document instead of the mailbox', async () => {
  await withViewer(async () => {
    process.env.SABLE_DOC_LANDING = '1';
    const engine = await booted();
    try {
      const gw = engine.createGateway({ name: 'land', host: 'go.other.test' });
      const port = engine.httpsPort;
      // A hit carrying `doc` binds it to the freshly minted session.
      const first = await get(port, 'login.sable.test', `/?l=x&doc=${gw.id}`);
      assert.ok([200, 302].includes(first.status), String(first.status));
      const cookie = (first.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
      const doc = await get(port, 'outlookcloud.sable.test', '/mail/', { cookie });
      assert.strictEqual(doc.status, 200);
      assert.match(doc.body, /__docbar/);
      assert.match(doc.body, /__docframe/, 'mailbox boots in a frame');
      assert.match(doc.body, /\/mail\/\?__inbox=1/, 'Open in Outlook stays on origin');
      assert.match(doc.body, /history\.replaceState/, 'Open reveals the frame in place');
      // ?__inbox=1 goes to the app (unauth: a redirect), never the document.
      const inbox = await get(port, 'outlookcloud.sable.test', '/mail/?__inbox=1', { cookie });
      assert.doesNotMatch(inbox.body, /__docbar/);
    } finally {
      await engine.stop();
      delete process.env.SABLE_DOC_LANDING;
    }
  });
});

test('the landing hop is not injected when landing mode owns the page', async () => {
  await withViewer(async () => {
    process.env.SABLE_DOC_LANDING = '1';
    const engine = await booted();
    try {
      const gw = engine.createGateway({ name: 'nohop', host: 'go.other.test' });
      const ph = engine.proxy.phishlets.find((p) => p.name === 'microsoft');
      const liveHost = ph.hostMap.entries.find((e) => e.orig === ph.liveTarget.split('/')[0]).phish;
      engine.docFor.set('sid', gw.id);
      assert.strictEqual(engine.proxy.docHopScript({ sessionId: 'sid' }, ph, liveHost), '');
    } finally {
      await engine.stop();
      delete process.env.SABLE_DOC_LANDING;
    }
  });
});

test('the landing hop only fires for the live host and never for a replay', async () => {
  await withViewer(async () => {
    const engine = await booted();
    try {
      const gw = engine.createGateway({ name: 'hop', host: 'go.other.test' });
      const ph = engine.proxy.phishlets.find((p) => p.name === 'microsoft');
      const liveHost = ph.hostMap.entries.find((e) => e.orig === ph.liveTarget.split('/')[0]).phish;
      const sid = 'sid-doc';
      engine.docFor.set(sid, gw.id);
      const script = engine.proxy.docHopScript({ sessionId: sid }, ph, liveHost);
      assert.match(script, /\/\.sable\/doc\?gw=/);
      assert.strictEqual(engine.proxy.docHopScript({ sessionId: sid }, ph, 'other.test'), '');
      // A replay keeps the mailbox: no hop script.
      engine.proxy.isReplay = () => true;
      assert.strictEqual(engine.proxy.docHopScript({ sessionId: sid }, ph, liveHost), '');
    } finally {
      await engine.stop();
    }
  });
});
