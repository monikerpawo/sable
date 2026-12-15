'use strict';

// Gateways: a landing page on its own host that hands off to a fresh lure. The
// page is stored in the DB and rendered per visit, so burning the apex does not
// break mail already sent.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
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
  fs.cpSync(path.join(ROOT, 'lureforge'), path.join(root, 'lureforge'), { recursive: true });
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
    assert.match(page.dest, /^https:\/\/[a-z0-9.-]+\.sable\.test(?::\d+)?\/\?l=[A-Za-z0-9_-]+$/);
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

// ---------------------------------------------------------------- lure set --
// The gateway lure set: one self-contained page per M365 container. These are
// rendered by the same engine as any pasted template, so every rule the runtime
// depends on is asserted on the raw file as well as on the rendered page.

const LUREFORGE = path.join(ROOT, 'lureforge');
const TEMPLATES = ['sp-library-generic', 'onedrive-shared', 'teams-channel-file',
  'outlook-attachment', 'loop-workspace'];

function lureFile(id) { return path.join(LUREFORGE, 'templates', id + '.html'); }
function lureHtml(id) { return fs.readFileSync(lureFile(id), 'utf8'); }

function metaOf(id) {
  const m = /^<!--LURE\s+(\{[\s\S]*?\})\s*-->/.exec(lureHtml(id));
  assert.ok(m, `${id} has a leading LURE meta`);
  return JSON.parse(m[1]);
}

// A DOM small enough for the template runtime: elements are stubs with the few
// properties the page touches; listeners are recorded so a click can be sent.
function runLure(id, contract = {}) {
  const html = lureHtml(id);
  const script = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(script, `${id} ships its own runtime`);
  const assigned = [];
  const intervals = [];
  const listeners = {};
  const cls = new Set();
  const el = () => {
    const own = {};
    return {
      dataset: {}, textContent: "", disabled: false, hidden: false,
      addEventListener: (n, fn) => { (own[n] = own[n] || []).push(fn); },
      fire: (n) => (own[n] || []).forEach((fn) => fn({ preventDefault() {} })),
      focus: () => { ctx.document.activeElement = stub; },
      querySelectorAll: () => [],
      lastChild: { textContent: "Download" }
    };
  };
  const dl = el(), pv = el(), close = el(), title = el(), timer = el();
  const stub = dl;
  const modal = {
    querySelectorAll: () => [dl, pv],
    addEventListener: () => {}
  };
  const document = {
    body: { classList: { toggle: (c, on) => on ? cls.add(c) : cls.delete(c), add: (c) => cls.add(c), remove: (c) => cls.delete(c) } },
    title: "",
    activeElement: null,
    addEventListener: (n, fn) => { (listeners[n] = listeners[n] || []).push(fn); },
    getElementById: (x) => ({ lureTitle: title, linkTimer: timer, btnDownload: dl, btnPreview: pv, closePreview: close })[x] || null,
    querySelector: (sel) => sel === "[data-lure-modal]" ? modal : (sel === ".subject" ? el() : null)
  };
  const ctx = {
    document, console,
    location: { assign: (u) => assigned.push(u) },
    setInterval: (fn) => { intervals.push(fn); return intervals.length; },
    setTimeout: () => 1
  };
  ctx.window = ctx;
  ctx.__LURE_CFG = { title: "A title", docName: "A name.pdf" };
  ctx.__LURE_DEST = "https://dest.test/?l=t";
  for (const [k, v] of Object.entries(contract)) ctx[k] = v;
  vm.runInNewContext(script[1], ctx);
  return { ctx, dl, pv, close, timer, assigned, intervals, cls, listeners, dispatch: (n, e) => (listeners[n] || []).forEach((fn) => fn(e)) };
}

for (const id of TEMPLATES) {
  test(`${id}: the file follows the template convention`, () => {
    const meta = metaOf(id);
    assert.strictEqual(meta.id, id);
    for (const key of ["name", "tag", "desc", "accent", "doc"]) assert.ok(meta[key], `${id} has ${key}`);
    assert.ok(Array.isArray(meta.fields) && meta.fields.includes("title"));
    assert.ok(fs.existsSync(path.join(LUREFORGE, "doc", meta.doc)), `${id} doc artifact exists`);
    const html = lureHtml(id);
    assert.ok(!/https?:\/\//i.test(html.replace(/<!--LURE[\s\S]*?-->/, "")), "no external hosts");
    assert.ok(!/<(?:script|link)[^>]+(?:src|href)=["']https?:/i.test(html), "no CDN asset");
    assert.match(html, /role="dialog"/);
    assert.match(html, /aria-modal="true"/);
    assert.match(html, /max-height:60vh/);
    assert.match(html, /data-lure-modal/);
  });

  test(`${id}: one timer writer and the escalation path`, () => {
    const r = runLure(id);
    assert.strictEqual(r.intervals.length, 1, "one countdown writer");
    assert.strictEqual(r.timer.dataset.lure, "1", "the span is claimed");
    r.dl.fire("click");
    assert.strictEqual(r.dl.disabled, true, "Download is disabled at the click");
    assert.deepStrictEqual(r.assigned, ["https://dest.test/?l=t"], "no runtime still hands off");
  });

  test(`${id}: Preview is partial and Esc restores the modal`, () => {
    const r = runLure(id);
    r.pv.fire("click");
    assert.ok(r.cls.has("is-preview"), "preview class on");
    r.dispatch("keydown", { key: "Escape", preventDefault() {} });
    assert.ok(!r.cls.has("is-preview"), "Esc closes the preview");
    r.dispatch("keydown", { key: "Escape", preventDefault() {} });
    assert.ok(r.cls.has("is-preview"), "Esc works on the modal too");
    r.close.fire("click");
    assert.ok(!r.cls.has("is-preview"), "Close preview restores the modal");
  });

  test(`${id}: the contract functions all degrade`, () => {
    const noWait = runLure(id, { __LURE_REAUTH: (cb) => { noWait.cb = cb; }, __LURE_GO: () => { noWait.gone = true; } });
    noWait.dl.fire("click");
    assert.ok(typeof noWait.cb === "function", "reauth still runs without WAIT");
    noWait.cb();
    assert.strictEqual(noWait.gone, true, "GO still runs");

    const noReauth = runLure(id, { __LURE_WAIT: (txt, cb) => { noReauth.txt = txt; } });
    noReauth.dl.fire("click");
    assert.strictEqual(noReauth.txt, "Preparing your document\u2026");
    noReauth.dl.fire("click");
    assert.strictEqual(noReauth.dl.disabled, true, "a second click does not re-run");
  });
}

test("the lure set has unique ids and document names", () => {
  const docs = new Set();
  for (const id of TEMPLATES) {
    const meta = metaOf(id);
    assert.ok(!docs.has(meta.doc), `${meta.doc} is used once`);
    docs.add(meta.doc);
  }
  assert.strictEqual(docs.size, TEMPLATES.length);
});

test("the doc route serves each template's own artifact", async () => {
  const before = process.env.SABLE_DOC_VIEWER;
  process.env.SABLE_DOC_VIEWER = "1";
  const engine = await booted();
  try {
    for (const id of TEMPLATES) {
      const meta = metaOf(id);
      const gw = engine.createGateway({ name: id, host: id + ".other.test", html: lureHtml(id) });
      engine.updateGateway(gw.id, { vars: { docName: "A name.pdf", title: "A title" } });
      const doc = engine.gatewayDocument(gw.id);
      assert.ok(doc && doc.length > 0, `${id} has a document`);
      assert.match(doc, /__docbar/);
      assert.match(doc, /modal-scrim,\.modal-wrap\{display:none!important\}/);
      assert.ok(!doc.includes("data-lure-modal"), "the gate modal is dropped");
      assert.ok(doc.includes("A name.pdf"), "the rendered name is carried into the artifact");
    }
  } finally {
    await engine.stop();
    if (before == null) delete process.env.SABLE_DOC_VIEWER;
    else process.env.SABLE_DOC_VIEWER = before;
  }
});

test("a lure with data-lure keeps the engine's writer out of the way", async () => {
  const engine = await booted();
  try {
    const gw = engine.createGateway({ name: "own", host: "own.other.test", html: lureHtml("teams-channel-file") });
    const page = engine.gatewayPage(gw);
    assert.match(page.html, /if\(t&&!t\.dataset\.lure\)/);
    assert.match(page.html, /t\.dataset\.lure = "1"/);
  } finally {
    await engine.stop();
  }
});

test("built-ins import once with stable ids", async () => {
  const engine = await booted();
  try {
    const builtins = engine.builtinTemplates();
    assert.strictEqual(builtins.length, TEMPLATES.length);
    assert.ok(builtins.every((b) => !b.imported && b.name));
    const first = engine.importBuiltins(["teams-channel-file"]);
    assert.deepStrictEqual(first.imported, ["teams-channel-file"]);
    const again = engine.importBuiltins(["teams-channel-file"]);
    assert.deepStrictEqual(again.imported, []);
    assert.deepStrictEqual(again.skipped, ["teams-channel-file"]);
    const stored = engine.getTemplate("builtin:teams-channel-file");
    assert.ok(stored && /data-lure-modal/.test(stored.html));
    assert.ok(engine.builtinTemplates().find((b) => b.id === "teams-channel-file").imported);
    // A gateway can be seeded from it, and deleting it is a normal delete.
    const gw = engine.createGateway({ name: "builtin", host: "builtin.other.test", templateId: stored.id });
    assert.match(engine.gatewayPage(gw).html, /January 2027 rota/);
    engine.deleteTemplate(stored.id);
    assert.strictEqual(engine.getTemplate(stored.id), null);
    assert.ok(!engine.builtinTemplates().find((b) => b.id === "teams-channel-file").imported);
  } finally {
    await engine.stop();
  }
});

test("importing the whole built-in set is idempotent", async () => {
  const engine = await booted();
  try {
    assert.strictEqual(engine.importBuiltins().imported.length, TEMPLATES.length);
    const second = engine.importBuiltins();
    assert.strictEqual(second.imported.length, 0);
    assert.strictEqual(second.skipped.length, TEMPLATES.length);
  } finally {
    await engine.stop();
  }
});

test("a template preview uses a placeholder destination and mints nothing", async () => {
  const engine = await booted();
  try {
    const before = engine.lures.list().length;
    const page = engine.previewTemplate(lureHtml("outlook-attachment"));
    assert.strictEqual(page.dest, "https://login.example/?l=preview");
    assert.match(page.html, /Policy acknowledgement/);
    assert.match(page.html, /role="dialog"/);
    assert.strictEqual(engine.lures.list().length, before, "no lure minted");
    const blank = engine.previewTemplate("");
    assert.match(blank.html, /A document has been shared with you/);
  } finally {
    await engine.stop();
  }
});
