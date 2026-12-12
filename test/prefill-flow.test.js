'use strict';

// The capture half of prefill, over a real socket: a hint on the lure URL must
// be remembered for the session and re-applied to the *landing* the request is
// proxied to. The upstream hop is real (login.microsoftonline.com); the hint is
// asserted on the outbound URL, not on Microsoft's reply.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server');
const { Cloak } = require('../src/main/proxy/cloak');

const LANDING = '/common/oauth2/v2.0/authorize?client_id=abc&response_mode=fragment';
const doc = {
  name: 'microsoft',
  base_domain: 'sable.test',
  proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: LANDING }],
  cloak: { enabled: false }
};

function get(port, p) {
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: p, headers: { host: 'login.sable.test', 'user-agent': 'Mozilla/5.0 Chrome/140.0.0.0' } }, (res) => {
      let b = '';
      res.on('data', (c) => { b += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: b }));
    });
    req.on('error', (e) => resolve({ status: 0, error: e.message, body: '' }));
    req.end();
  });
}

async function hit(query) {
  const seen = [];
  const srv = new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-pf-')),
    phishlets: [compilePhishlet(doc)],
    cloak: new Cloak({ secret: 's', cover: { enabled: true } }),
    timeout: 5000,
    onResponse: (r) => { if (r.upstream) seen.push(r.upstream); }
  });
  const socket = http.createServer((req, res) => srv.handle(req, res, true));
  await new Promise((r) => socket.listen(0, '127.0.0.1', r));
  try {
    await get(socket.address().port, query);
  } finally {
    await new Promise((r) => socket.close(r));
  }
  return { kept: [...srv.prefill.values()], upstream: seen[0] || '' };
}

const b64 = (s) => Buffer.from(s).toString('base64');

test('a base64 hint on a lure link reaches the landing as login_hint', async () => {
  const { kept, upstream } = await hit(`/?l=tok&login_hint=${encodeURIComponent(b64('ada@example.com'))}`);
  assert.deepStrictEqual(kept, ['ada@example.com']);
  assert.match(upstream, /\/common\/oauth2\/v2\.0\/authorize\?/);
  assert.match(upstream, /login_hint=ada%40example\.com/);
  // the landing's own query survives the merge
  assert.match(upstream, /client_id=abc/);
});

test('a reversed hint is accepted too', async () => {
  const hint = b64('ada@example.com').split('').reverse().join('');
  const { kept } = await hit(`/?l=tok&login_hint=${encodeURIComponent(hint)}`);
  assert.deepStrictEqual(kept, ['ada@example.com']);
});

test('junk on the hint param is ignored', async () => {
  const { kept } = await hit('/?l=tok&login_hint=zyluquog');
  assert.deepStrictEqual(kept, []);
});
