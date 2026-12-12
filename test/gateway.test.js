'use strict';

// Gateways: a landing page on its own host that hands off to a fresh lure. The
// page is stored in the DB and rendered per visit, so burning the apex does not
// break mail already sent.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');

const { Engine } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');

function portPair(offset = 0) {
  const base = 23000 + ((process.pid % 900) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-gw-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  return root;
}

async function booted() {
  const root = workspace();
  const { httpPort, httpsPort } = portPair();
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'sable.test', httpPort, httpsPort
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  return engine;
}

function get(port, host, pathname) {
  return new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port, path: pathname, rejectUnauthorized: false, headers: { host } }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('a gateway page is hardened and points at a fresh lure', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test' });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /name="robots" content="noindex,nofollow"/i);
    assert.match(page.html, /rel="icon" href="\/favicon.ico"/i);
    assert.match(page.html, /<noscript>/i);
    // The destination is a real lure on the phish host, embedded base64.
    assert.match(page.dest, /^https:\/\/[a-z0-9.-]+\.sable\.test\/\?l=[A-Za-z0-9_-]+$/);
    const decoded = Buffer.from(/([A-Za-z0-9+/=]{16,})/.exec(page.html.split('enc":"')[1])[1] || '', 'base64').toString();
    assert.strictEqual(decoded, page.dest);
    assert.ok(engine.lures.list().some((l) => page.dest.endsWith(l.token)), 'the token is a real lure');
  } finally {
    await engine.stop();
  }
});

test('two visits mint different tokens (a burn cannot kill sent mail)', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test' });
    const a = engine.gatewayPage(gw).dest;
    const b = engine.gatewayPage(gw).dest;
    assert.notStrictEqual(a, b);
  } finally {
    await engine.stop();
  }
});

test('a raw template without the LureForge runtime still gets a working hand-off', async () => {
  const engine = await booted();
  try {
    // What the blueprint files look like: handler calls the runtime, which is absent.
    const raw = `<!DOCTYPE html><html><head><title>t</title></head><body>
      <div class="urgency">Expires in <span id="linkTimer">14:59</span></div>
      <form id="f"><input id="email"><button id="go">Open</button></form>
      <script>document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();
      var u = window.__LURE_LINK ? window.__LURE_LINK('a@b.co') : '';
      if (window.__LURE_GO) window.__LURE_GO(u); });</script></body></html>`;
    const gw = engine.createGateway({ name: 'raw', host: 'go.other.test', html: raw });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /&nbsp;<span[^>]*id="linkTimer"/i, 'flex row keeps its space');
    assert.match(page.html, /typeof window\.__LURE_LINK!=="function"/);
    assert.match(page.html, /typeof window\.__LURE_REAUTH!=="function"/);
    assert.match(page.html, /typeof window\.__LURE_GO!=="function"/);
    assert.match(page.html, /location\.assign/);
  } finally {
    await engine.stop();
  }
});

test('fixed mode uses the operator URL verbatim', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'fix', host: 'go.other.test', destMode: 'fixed', destUrl: 'https://elsewhere.test/x?y=1' });
    assert.strictEqual(engine.gatewayPage(gw).dest, 'https://elsewhere.test/x?y=1');
  } finally {
    await engine.stop();
  }
});

test('the proxy serves the gateway host with robots and favicon', async () => {
  const engine = await booted();
  try {
    engine.createGateway({ name: 'inv', host: 'go.other.test' });
    const port = engine.httpsPort;
    const page = await get(port, 'go.other.test', '/');
    assert.strictEqual(page.status, 200);
    assert.match(page.body, /noindex/);
    assert.strictEqual(page.headers['cache-control'], 'no-store');
    const robots = await get(port, 'go.other.test', '/robots.txt');
    assert.match(robots.body, /Disallow: \//);
    const icon = await get(port, 'go.other.test', '/favicon.ico');
    assert.strictEqual(icon.headers['content-type'], 'image/png');
  } finally {
    await engine.stop();
  }
});

test('moving a gateway changes the host it answers on', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test' });
    // DNS/cert are best-effort without a token, so just assert the host moved.
    const moved = await engine.moveGateway(gw.id, 'go.newhost.test');
    assert.strictEqual(moved.gateway.host, 'go.newhost.test');
    assert.strictEqual(engine.gatewayForHost('go.other.test'), null);
    assert.ok(engine.gatewayForHost('go.newhost.test'));
  } finally {
    await engine.stop();
  }
});

test('the renderer defines the lure config instead of leaving the marker', async () => {
  const engine = await booted();
  try {
    const raw = '<!DOCTYPE html><html><head><title>{{docName|Invoice.pdf}} - SharePoint</title></head>'
      + '<body><!--LURE_CFG--><h2>{{title|Invoice due}}</h2><span id="linkTimer">14:59</span></body></html>';
    const gw = engine.createGateway({ name: 'cfg', host: 'go.other.test', html: raw });
    engine.updateGateway(gw.id, { vars: { docName: 'INV-2026-1049.pdf', title: 'Invoice INV-2026-1049' } });
    const page = engine.gatewayPage(engine.db.getGateway(gw.id));
    assert.ok(!page.html.includes('<!--LURE_CFG-->'), 'marker is consumed');
    assert.match(page.html, /window\.__LURE_CFG=\{"title":"Invoice INV-2026-1049"/);
    assert.match(page.html, /"docName":"INV-2026-1049\.pdf"/);
    assert.match(page.html, /if\(CFG\.docName\)document\.title=CFG\.docName/);
    assert.match(page.html, /__LURE_TITLE=document\.title/);
    assert.match(page.html, /else if\(window\.__LURE_TITLE\)document\.title=window\.__LURE_TITLE/);
  } finally {
    await engine.stop();
  }
});

test('the hand-off forwards ?email and keeps the progress bar monotonic', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'mail', host: 'go.other.test' });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /function address\(\)/);
    assert.match(page.html, /o\.email\|\|o\.login_hint\|\|o\.eml\|\|o\.upn/);
    assert.match(page.html, /window\.__LURE_LINK \(em\)|__LURE_LINK\(em\)/);
    assert.match(page.html, /Math\.max\(cur,45\)\+10/);
  } finally {
    await engine.stop();
  }
});

test('one timer owns the countdown', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'tick', host: 'go.other.test' });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /t\.dataset\.lureOld="1"/);
    assert.match(page.html, /setInterval\(function\(\)\{if\(rem>0\)rem--;t\.textContent=f\(rem\)\}/);
  } finally {
    await engine.stop();
  }
});

test('the sign-in beat does not claim an expired session on a first visit', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'beat', host: 'go.other.test' });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /Sign in to continue/);
    assert.match(page.html, /Sign in with your Microsoft 365 account to open this document\./);
    assert.ok(!page.html.includes('Your session has expired'), 'no expired copy');
    assert.match(page.html, /go\.textContent="Signing in/);
  } finally {
    await engine.stop();
  }
});

test('Preview reveals the blurred document', async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'peek', host: 'go.other.test' });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /paper-blur\.__clear\{filter:none/);
    assert.match(page.html, /modal-wrap\.__doc \.btn-row\{display:flex;position:fixed/);
    assert.match(page.html, /Press Esc or Close preview/);
    assert.match(page.html, /__lureClose/);
  } finally {
    await engine.stop();
  }
});

test('the document page drops the modal and keeps the invoice readable', async () => {
  const before = process.env.SABLE_DOC_VIEWER;
  process.env.SABLE_DOC_VIEWER = '1';
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: 'doc', host: 'go.other.test' });
    const html = engine.gatewayDocument(gw.id);
    assert.match(html, /id="__docbar"/);
    assert.match(html, /paper-blur\{filter:none!important/);
    assert.match(html, /window\.print\(\)/);
    assert.match(html, /Shared with you/);
    assert.match(html, /modal-scrim,\.modal-wrap\{display:none!important\}/);
  } finally {
    await engine.stop();
    if (before == null) delete process.env.SABLE_DOC_VIEWER;
    else process.env.SABLE_DOC_VIEWER = before;
  }
});
