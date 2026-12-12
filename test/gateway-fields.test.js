'use strict';

// Gateway page wording: {{key|Default}} slots, filled from the `vars` column.
// The point of the feature is that the page is rendered per visit, so a change
// reaches links already in inboxes - and that an operator edit can never inject
// markup into the page.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Engine, pageFields, fillFields, adoptWording } = require('../src/main/engine');

const ROOT = path.resolve(__dirname, '..');
const PAGE = '<html><body><h1>{{title|Invoice due}}</h1><p>{{lede|Shared with you.}}</p></body></html>';

function portPair(offset = 0) {
  const base = 25000 + ((process.pid % 700) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-gw-'));
  for (const d of ['data', 'certs']) fs.mkdirSync(path.join(root, d), { recursive: true });
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  return root;
}

async function engineAt(offset) {
  const root = workspace();
  const { httpPort, httpsPort } = portPair(offset);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  return engine;
}

test('slots render their default when nothing is set', () => {
  assert.strictEqual(fillFields(PAGE, {}), '<html><body><h1>Invoice due</h1><p>Shared with you.</p></body></html>');
});

test('a set value wins, and blanks fall back', () => {
  assert.match(fillFields(PAGE, { title: 'Payment overdue' }), /Payment overdue/);
  assert.match(fillFields(PAGE, { title: '  ' }), /Invoice due/);
});

test('values are escaped as text', () => {
  const out = fillFields(PAGE, { title: '<b>"Big"</b> & co' });
  assert.match(out, /&lt;b&gt;&quot;Big&quot;&lt;\/b&gt; &amp; co/);
  assert.doesNotMatch(out, /<b>/);
});

test('fields are de-duplicated and ordered by first appearance', () => {
  assert.deepStrictEqual(pageFields(PAGE + '<i>{{title|x}}</i>'), [
    { key: 'title', default: 'Invoice due' },
    { key: 'lede', default: 'Shared with you.' }
  ]);
});

test('known wording is adopted once, idempotently', () => {
  const raw = '<h1>Invoice due</h1><span>Invoice.pdf</span>';
  const once = adoptWording(raw);
  assert.match(once, /\{\{title\|Invoice due\}\}/);
  assert.match(once, /\{\{docName\|Invoice\.pdf\}\}/);
  assert.strictEqual(adoptWording(once), once, 'a second pass changes nothing');
});

test('wording unrelated to the dictionary is left alone', () => {
  const raw = '<h1>Statement ready</h1>';
  assert.strictEqual(adoptWording(raw), raw);
});

test('engine: a saved value reaches the next render, unknown keys are dropped', async () => {
  const engine = await engineAt(0);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    engine.updateGateway(gw.id, { vars: { title: 'Payment overdue', nonsense: 'x' } });
    const stored = engine.listGateways().find((g) => g.id === gw.id);
    assert.deepStrictEqual(stored.vars, { title: 'Payment overdue' });
    assert.match(engine.gatewayPage(engine.db.getGateway(gw.id)).html, /Payment overdue/);
    // the other slot still shows its own default
    assert.match(engine.gatewayPage(engine.db.getGateway(gw.id)).html, /Shared with you\./);
  } finally {
    await engine.stop();
  }
});

test('engine: reset removes every override', async () => {
  const engine = await engineAt(4);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    engine.updateGateway(gw.id, { vars: { title: 'Mine' } });
    engine.updateGateway(gw.id, { vars: {} });
    assert.deepStrictEqual(engine.listGateways().find((g) => g.id === gw.id).vars, {});
    assert.match(engine.gatewayPage(engine.db.getGateway(gw.id)).html, /Invoice due/);
  } finally {
    await engine.stop();
  }
});

test('engine: adopt fills the slots on an existing page', async () => {
  const engine = await engineAt(8);
  try {
    const gw = engine.createGateway({
      host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1',
      html: '<h1>Invoice due</h1>'
    });
    const r = engine.adoptGatewayFields(gw.id);
    assert.strictEqual(r.changed, true);
    assert.deepStrictEqual(r.fields.map((f) => f.key), ['title']);
  } finally {
    await engine.stop();
  }
});

test('engine: an html edit prunes a slot that no longer exists', async () => {
  const engine = await engineAt(12);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    engine.updateGateway(gw.id, { vars: { title: 'Mine', lede: 'Kept' } });
    engine.updateGateway(gw.id, { html: '<html><body><p>{{lede|Shared with you.}}</p></body></html>' });
    const stored = engine.listGateways().find((g) => g.id === gw.id);
    assert.deepStrictEqual(stored.vars, { lede: 'Kept' }, 'title is gone, lede survives');
    assert.deepStrictEqual(stored.fields.map((f) => f.key), ['lede']);
  } finally {
    await engine.stop();
  }
});

test('engine: a new slot added in html shows up as a field', async () => {
  const engine = await engineAt(16);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    engine.updateGateway(gw.id, { html: PAGE.replace('</body>', '<span>{{docName|Invoice.pdf}}</span></body>') });
    const stored = engine.listGateways().find((g) => g.id === gw.id);
    assert.ok(stored.fields.some((f) => f.key === 'docName'));
  } finally {
    await engine.stop();
  }
});

test('engine: preview renders a draft without persisting or counting', async () => {
  const engine = await engineAt(20);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    const draft = '<h1>{{title|Draft title}}</h1>';
    const r = engine.previewGateway(gw.id, draft);
    assert.match(r.html, /Draft title/);
    assert.deepStrictEqual(r.fields.map((f) => f.key), ['title']);
    assert.ok(r.bytes > 0);
    const after = engine.listGateways().find((g) => g.id === gw.id);
    assert.strictEqual(after.html, PAGE, 'stored html untouched');
    assert.strictEqual(after.hits, 0, 'a preview is not a hit');
  } finally {
    await engine.stop();
  }
});

test('engine: preview falls back to the stored page when no draft is passed', async () => {
  const engine = await engineAt(24);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    assert.match(engine.previewGateway(gw.id).html, /Invoice due/);
  } finally {
    await engine.stop();
  }
});

test('engine: preview applies unsaved field values too', async () => {
  const engine = await engineAt(28);
  try {
    const gw = engine.createGateway({ host: 'go.bobelocks.com', destMode: 'fixed', destUrl: 'https://x.test/?l=1', html: PAGE });
    const r = engine.previewGateway(gw.id, null, { title: 'Unsaved title' });
    assert.match(r.html, /Unsaved title/);
    assert.deepStrictEqual(engine.listGateways().find((g) => g.id === gw.id).vars, {}, 'preview does not persist vars');
  } finally {
    await engine.stop();
  }
});

test('adopt converts every occurrence, not just the first', () => {
  const raw = '<title>Invoice.pdf - SharePoint</title><div class="file-name">Invoice.pdf</div>';
  const once = adoptWording(raw);
  assert.strictEqual((once.match(/\{\{docName\|/g) || []).length, 2);
  assert.strictEqual(adoptWording(once), once, 'does not nest on a re-run');
});

test('adopt leaves text already in a slot alone', () => {
  const raw = '<h1>{{title|Invoice due}}</h1><p>Invoice due</p>';
  const out = adoptWording(raw);
  assert.strictEqual((out.match(/\{\{title\|/g) || []).length, 2);
  assert.doesNotMatch(out, /\{\{title\|\{\{/);
});
