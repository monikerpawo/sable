'use strict';

// A password-only row stopped by Conditional Access used to be indistinguishable
// from one still in progress. noteAuthSignal records the policy code, and marks a
// silent-SSO completion (code landing, no password) so the operator can tell.

const test = require('node:test');
const assert = require('node:assert');

const { ProxyServer } = require('../src/main/proxy/server');

function server(db) {
  const s = new ProxyServer({});
  s.db = db || null;
  s.hits = [];
  s.persistHits = (hits, meta) => s.hits.push({ hits, meta });
  s.isReplay = () => false;
  return s;
}

const phishlet = { name: 'microsoft', baseDomain: 'sable.test' };

test('a Conditional Access block is recorded with its code', () => {
  const s = server();
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, { url: '/x' }, 'https://login.sable.test/common?error=AADSTS53003');
  assert.strictEqual(s.hits.length, 1);
  assert.deepStrictEqual(s.hits[0].hits, [{ name: 'ca', kind: 'meta', value: 'AADSTS53003: blocked by conditional access' }]);
  assert.strictEqual(s.hits[0].meta.sessionId, 's1');
});

test('a compliant-device page is recognised without a code', () => {
  const s = server();
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, 'You need a compliant device to access this resource');
  assert.strictEqual(s.hits[0].hits[0].name, 'ca');
});

test('an ordinary page and an unknown code record nothing', () => {
  const s = server();
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, '<html>Sign in to your account</html>');
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, 'AADSTS99999');
  assert.strictEqual(s.hits.length, 0);
});

test('a code landing with no password is a silent-SSO signal', () => {
  const s = server({ getSession: () => ({ id: 's1', creds_count: 0 }) });
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, 'https://outlookcloud.sable.test/mail/#code=abc');
  assert.strictEqual(s.hits[0].hits[0].name, 'sso');
});

test('a code landing after a password is not SSO', () => {
  const s = server({ getSession: () => ({ id: 's1', creds_count: 2 }) });
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, 'https://outlookcloud.sable.test/mail/#code=abc');
  assert.strictEqual(s.hits.length, 0);
});

test('a replay is never called silent SSO', () => {
  const s = server({ getSession: () => ({ id: 's1', creds_count: 0 }) });
  s.isReplay = () => true;
  s.noteAuthSignal(phishlet, { sessionId: 's1' }, {}, 'https://outlookcloud.sable.test/mail/#code=abc');
  assert.strictEqual(s.hits.length, 0);
});

test('no session id records nothing', () => {
  const s = server();
  s.noteAuthSignal(phishlet, {}, {}, 'AADSTS53003');
  assert.strictEqual(s.hits.length, 0);
});

test('a cached shell carries the per-visit document hop, a replay does not', () => {
  const s = new ProxyServer({});
  s.docViewer = true;
  s.docFor = new Map([['s1', 'gw1']]);
  s.docScript = () => '<script>location.assign("/.sable/doc?gw=gw1")</script>';
  s.isReplay = () => false;
  s.onRequest = () => {};
  s.db = { getGateway: () => ({ id: 'gw1', host: 'go.sable.test' }) };
  const entry = { body: Buffer.from('<!doctype html><html><body>mail</body></html>'), type: 'text/html' };
  const ctx = { sessionId: 's1', origHost: 'outlook.cloud.microsoft', path: '/mail/', phishlet };
  const res = { setHeader() {}, end(b) { this.body = String(b); } };
  s.serveShell(res, { host: 'outlookcloud.sable.test' }, ctx, entry);
  assert.match(res.body, /\.sable\/doc\?gw=gw1/);
  assert.match(res.body, /<\/body>/);

  const res2 = { setHeader() {}, end(b) { this.body = String(b); } };
  s.isReplay = () => true;
  s.serveShell(res2, { host: 'outlookcloud.sable.test' }, ctx, entry);
  assert.doesNotMatch(res2.body, /\.sable\/doc/);
});
