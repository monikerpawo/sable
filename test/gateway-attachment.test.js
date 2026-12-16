'use strict';

// The mail-side copy of a lure. An HTML attachment is opened off the file
// system, where the hosted runtime cannot help: the CTA has to become a real
// link and every script has to go, or the page both scores as spam and does
// nothing when clicked.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');

const { Engine } = require('../src/main/engine');
const { phishHosts } = require('../src/main/certs/phish-hosts');

const ROOT = path.resolve(__dirname, '..');
const PAGE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Inv</title>
<script>window.__x=1</script></head>
<body onload="boot()"><h1>Invoice</h1><p>For ##NAME## &lt;##EMAIL##&gt; (##B64EMAIL##)</p>
<button onclick="go()">Open document</button><script>function go(){}</script></body></html>`;

function portPair() {
  const base = 26000 + ((process.pid % 700) * 4);
  return { httpPort: base, httpsPort: base + 1 };
}

async function booted() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-att-'));
  for (const d of ['data', 'certs', 'phishlets']) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const f of fs.readdirSync(path.join(ROOT, 'phishlets')).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(ROOT, 'phishlets', f), path.join(root, 'phishlets', f));
  }
  const { httpPort, httpsPort } = portPair();
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'sable.test', httpPort, httpsPort
  }));
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  return { engine, root };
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

test('an attachment carries no script and hands off through a real link', async () => {
  const { engine, root } = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test', html: PAGE });
    const att = engine.gatewayAttachment(gw.id);
    assert.ok(att);
    assert.doesNotMatch(att.html, /<script/i);
    assert.doesNotMatch(att.html, /\son(load|click)=/i);
    assert.match(att.html, /<a href="https:\/\/[^"]+\?l=/);
    assert.match(att.html, /Open document<\/a>/);
    assert.match(att.dest, /^https:\/\/[a-z0-9.-]+\.sable\.test/);
    assert.ok(!fs.existsSync(path.join(root, 'nope')));
  } finally {
    await engine.stop();
  }
});

test('merge tags fill from the recipient, and the file name does too', async () => {
  const { engine } = await booted();
  try {
    const gw = engine.createGateway({
      name: 'inv', host: 'go.other.test', html: PAGE, filename: 'INV-##NAME##.html'
    });
    const att = engine.gatewayAttachment(gw.id, { email: 'jane.doe3@contoso.com' });
    assert.match(att.html, /For Jane Doe &lt;jane\.doe3@contoso\.com&gt; \(amFuZS5kb2UzQGNvbnRvc28uY29t\)/);
    assert.strictEqual(att.filename, 'INV-Jane-Doe.html');
  } finally {
    await engine.stop();
  }
});

test('with no recipient the tags collapse to empty, not to "undefined"', async () => {
  const { engine } = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test', html: PAGE });
    const att = engine.gatewayAttachment(gw.id);
    assert.doesNotMatch(att.html, /##/);
    assert.doesNotMatch(att.html, /undefined|NaN/);
  } finally {
    await engine.stop();
  }
});

test('the file name is slugged so it cannot break the header', async () => {
  const { engine } = await booted();
  try {
    const gw = engine.createGateway({ name: 'a b/c', host: 'go.other.test', html: PAGE, filename: 'we"ird name 2' });
    const att = engine.gatewayAttachment(gw.id);
    assert.strictEqual(att.filename, 'we-ird-name-2.html');
  } finally {
    await engine.stop();
  }
});

test('the attachment route serves it as a download', async () => {
  const { engine } = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test', html: PAGE, filename: 'invoice.html' });
    const res = await get(engine.httpsPort, 'go.other.test', '/.sable/att?e=sam%40contoso.com');
    assert.strictEqual(res.status, 200);
    assert.match(res.headers['content-disposition'], /^attachment; filename="invoice\.html"/);
    assert.match(res.body, /Sam/);
    assert.doesNotMatch(res.body, /<script/i);
  } finally {
    await engine.stop();
  }
});

test('a consumer address routes to the consumer phishlet, a work one stays', async () => {
  const { engine } = await booted();
  try {
    const gw = engine.createGateway({ name: 'inv', host: 'go.other.test', html: PAGE });
    const gmail = engine.gatewayPage(gw, { email: 'x@gmail.com' });
    const work = engine.gatewayPage(gw, { email: 'x@contoso.com' });
    assert.match(gmail.dest, new RegExp(`^https://${engine.primaryHost('google').replace(/\./g, '\\.')}`));
    assert.match(work.dest, new RegExp(`^https://${engine.primaryHost('microsoft').replace(/\./g, '\\.')}`));
    // The lure carries the address so the sign-in field can be prefilled.
    const lure = engine.lures.list().find((l) => work.dest.endsWith(l.token));
    assert.strictEqual(lure.email, 'x@contoso.com');
  } finally {
    await engine.stop();
  }
});

test('a gateway host is listed for DNS/cert provisioning', async () => {
  const { engine, root } = await booted();
  try {
    engine.createGateway({ name: 'bp', host: 'go.stable.test', html: PAGE });
    const hosts = phishHosts({
      phishletDir: path.join(root, 'phishlets'),
      certDir: path.join(root, 'certs'),
      baseDomain: 'sable.test',
      dataDir: path.join(root, 'data')
    });
    assert.ok(hosts.includes('go.stable.test'));
  } finally {
    await engine.stop();
  }
});
