'use strict';

// The failure path: what a visitor sees when a gate says no. Order is
// interstitial -> external bounce -> cover, and the interstitial must not
// re-appear once a pass cookie is held.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');

const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server');
const { Cloak } = require('../src/main/proxy/cloak');

const doc = {
  name: 'microsoft',
  base_domain: 'sable.test',
  proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login' }],
  cloak: { enabled: false }
};

function server(turnstile, cover) {
  return new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-gate-')),
    phishlets: [compilePhishlet(doc)],
    cloak: new Cloak({ secret: 's', turnstile, cover })
  });
}

function mkReq(cookie, method) {
  const req = new EventEmitter();
  req.headers = Object.assign({ host: 'login.sable.test' }, cookie ? { cookie } : {});
  req.method = method || 'GET';
  req.socket = { remoteAddress: '1.2.3.4' };
  return req;
}

function mkRes() {
  const out = { status: 0, headers: {}, body: '' };
  out.writeHead = (status, headers) => { out.status = status; Object.assign(out.headers, headers || {}); };
  out.end = (body) => { if (body) out.body = String(body); };
  out.getHeader = (k) => out.headers[String(k).toLowerCase()];
  out.setHeader = (k, v) => { out.headers[String(k).toLowerCase()] = v; };
  return out;
}

const GATE = { siteKey: '0x4AAAAAAAsitekey', secret: 'cf-secret', mode: 'gate' };

test('gate mode serves the interstitial and mints a browser id', () => {
  const s = server(GATE);
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/', 'sid', {});
  assert.strictEqual(res.status, 200);
  assert.match(res.body, /0x4AAAAAAAsitekey/);
  assert.match([].concat(res.headers['set-cookie']).join('\n'), /__sable_tid=[a-f0-9]{18}/);
});

test('a held pass skips the interstitial and shows the cover', () => {
  const s = server(GATE);
  const tid = 'a'.repeat(18);
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/', 'sid', {
    __sable_tid: tid,
    __sable_ts: s.cloak.issueGatePass(tid)
  });
  assert.strictEqual(res.status, 200);
  assert.doesNotMatch(res.body, /turnstile\/v0\/api\.js/);
  assert.match(res.body, /Sign in|Continue|Open Microsoft/);
});

test('a pass for another browser does not count', () => {
  const s = server(GATE);
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/', 'sid', {
    __sable_tid: 'a'.repeat(18),
    __sable_ts: s.cloak.issueGatePass('b'.repeat(18))
  });
  assert.match(res.body, /turnstile\/v0\/api\.js/);
});

test('a bare host serves the cover when the bounce is disabled', () => {
  const s = server({ siteKey: '', secret: '' }, { bare_redirect: '' });
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/', 'sid', {});
  assert.strictEqual(res.status, 200);
  assert.match(res.body, /<form/);
});

test('a bare host bounces externally when configured to', () => {
  const s = server({ siteKey: '', secret: '' }, { bare_redirect: 'https://example.org/' });
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/', 'sid', {});
  assert.strictEqual(res.status, 302);
  assert.strictEqual(res.headers.location, 'https://example.org/');
});

test('a lure hit keeps the cover instead of bouncing', () => {
  const s = server({ siteKey: '', secret: '' });
  const res = mkRes();
  s.fallbackPage(mkReq(), res, {}, 'login.sable.test', '/?l=tok', 'sid', {});
  assert.strictEqual(res.status, 200);
  assert.match(res.body, /<form/);
});

test('a good submit sets a pass and returns to the original URL', async () => {
  const s = server(GATE);
  s.verifyTurnstile = async () => true;
  const req = mkReq('', 'POST');
  const res = mkRes();
  s.handleGateForm(req, res, 'login.sable.test', '/.sable/ts');
  req.emit('data', Buffer.from('rt=%2F%3Fl%3Dtok&tid=' + 'c'.repeat(18) + '&cf-turnstile-response=ghost'));
  req.emit('end');
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(res.status, 302);
  assert.strictEqual(res.headers.location, '/?l=tok');
  assert.match(res.headers['set-cookie'], /__sable_ts=/);
});

test('a failed submit re-renders with an error and a 403', async () => {
  const s = server(GATE);
  s.verifyTurnstile = async () => false;
  const req = mkReq('', 'POST');
  const res = mkRes();
  s.handleGateForm(req, res, 'login.sable.test', '/.sable/ts');
  req.emit('data', Buffer.from('rt=%2F&tid=' + 'd'.repeat(18) + '&cf-turnstile-response=bad'));
  req.emit('end');
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(res.status, 403);
  assert.match(res.body, /Verification failed/);
});

test('the cover form does not double-verify in gate mode', async () => {
  const s = server(GATE);
  let calls = 0;
  s.verifyTurnstile = async () => { calls++; return false; };
  const req = mkReq('', 'POST');
  const res = mkRes();
  s.handleCoverForm(req, res, 'login.sable.test', '/.sable/cover?next=tok');
  req.emit('data', Buffer.from(''));
  req.emit('end');
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(calls, 0);
  assert.strictEqual(res.status, 302);
  assert.match(res.headers.location, /^\/\?l=/);
});
