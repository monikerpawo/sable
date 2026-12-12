'use strict';

// The session cookie is scoped to the phishlet (name suffix), so a returning
// visitor who signs into a DIFFERENT phishlet gets a fresh session row instead
// of attaching to the previous phishlet's row (whose label/host are fixed).

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { ProxyServer, compilePhishlet, isOwnCookie } = require('../src/main/proxy/server');

const docs = [
  { name: 'microsoft', base_domain: 'sable.test', proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login' }], cloak: { enabled: false } },
  { name: 'yahoo', base_domain: 'sable.test', proxy_hosts: [{ orig_sub: 'login', domain: 'yahoo.com', phish_sub: 'ylogin' }], cloak: { enabled: false } }
];

function server() {
  return new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-sid-')),
    phishlets: docs.map((d) => compilePhishlet(d))
  });
}
function mkRes() { const h = {}; return { getHeader: (k) => h[String(k).toLowerCase()], setHeader: (k, v) => { h[String(k).toLowerCase()] = v; } }; }
function mkReq(cookie, extra) { return { headers: Object.assign({}, cookie ? { cookie } : {}, extra || {}), socket: { remoteAddress: '1.2.3.4' } }; }
const ID = 'abcdefghij1234567890'; // 20 chars, valid
// A db that says this session already completed a login (ready + ESTSAUTH).
const completedDb = () => ({
  latestCookies: () => ({ cookies: [{ name: 'ESTSAUTH', value: 'x' }] }),
  sessionRow: () => ({ status: 'ready' })
});

test('the session cookie name is per-phishlet', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const yh = s.phishlets.find((p) => p.name === 'yahoo');
  assert.strictEqual(s.sessionCookieName(ms), '__sable_sid_microsoft');
  assert.strictEqual(s.sessionCookieName(yh), '__sable_sid_yahoo');
});

test('a request that names its session refreshes the client pointer', () => {
  // MSAL's token POST can arrive without the sid cookie. The authorize that
  // precedes it names the session, so the pointer must follow it or the POST
  // lands on a stale row and misses the replay-only authority/redirect rules.
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  assert.strictEqual(s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), mkRes(), 'login.sable.test', ms), ID);
  assert.strictEqual(s.sessionFrom(mkReq(null), mkRes(), 'login.sable.test', ms), ID);
});

test('a microsoft session cookie is reused for microsoft but not for yahoo', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const yh = s.phishlets.find((p) => p.name === 'yahoo');

  const res1 = mkRes();
  assert.strictEqual(s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), res1, 'login.sable.test', ms), ID);
  assert.strictEqual(res1.getHeader('set-cookie'), undefined, 'an existing cookie is not re-set');

  // same client, but yahoo: the microsoft cookie must NOT be reused
  const res2 = mkRes();
  const yid = s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), res2, 'ylogin.sable.test', yh);
  assert.notStrictEqual(yid, ID);
  const set = [].concat(res2.getHeader('set-cookie') || []);
  assert.ok(set.some((c) => c.startsWith(`__sable_sid_yahoo=${yid}`)), 'sets the yahoo-named cookie');
});

test('a keepalive walk reuses the session on a root landing (no rotation)', () => {
  const s = new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-sid-')),
    phishlets: docs.map((d) => compilePhishlet(d)),
    db: completedDb()
  });
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const cookie = `__sable_sid_microsoft=${ID}`;

  // A real second login rotates onto a fresh id...
  const rotated = s.sessionFrom(mkReq(cookie), mkRes(), 'login.sable.test', ms, { newLogin: true });
  assert.notStrictEqual(rotated, ID);

  // ...but a keepalive walk (same root landing) reuses the id it was given.
  const kept = s.sessionFrom(mkReq(cookie, { 'x-sable-keepalive': '1' }), mkRes(), 'login.sable.test', ms, { newLogin: true });
  assert.strictEqual(kept, ID);
});

test('a rotated login records the previous session as its parent', () => {
  const s = new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-sid-')),
    phishlets: docs.map((d) => compilePhishlet(d)),
    db: completedDb()
  });
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const rotated = s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), mkRes(), 'login.sable.test', ms, { newLogin: true });
  assert.notStrictEqual(rotated, ID);
  assert.strictEqual(s.sessionParent.get(rotated), ID, 'the new login points at the old row');
});

test('a later row without a cookie chains to the client session as its child', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const first = s.sessionFrom(mkReq(), mkRes(), 'login.sable.test', ms);
  // let even the long silent-auth reuse window lapse
  for (const v of s.recentByClient.values()) v.at = Date.now() - 13 * 3600 * 1000;
  const second = s.sessionFrom(mkReq(), mkRes(), 'login.sable.test', ms);
  assert.notStrictEqual(second, first);
  assert.strictEqual(s.sessionParent.get(second), first);
});

test('a silent request minutes later reuses the session (no new row)', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const first = s.sessionFrom(mkReq(), mkRes(), 'login.sable.test', ms);
  for (const v of s.recentByClient.values()) v.at = Date.now() - 6 * 60 * 1000;
  const again = s.sessionFrom(mkReq(), mkRes(), 'login.sable.test', ms, { newLogin: false });
  assert.strictEqual(again, first, 'a token refresh joins the capture, it does not mint');
});

test('after a restart a silent request adopts the session from the db', () => {
  const s = new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-sid-')),
    phishlets: docs.map((d) => compilePhishlet(d)),
    db: Object.assign(completedDb(), { sessionForClient: () => ({ id: 'dbsession1234567890' }) })
  });
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const id = s.sessionFrom(mkReq(), mkRes(), 'login.sable.test', ms, { newLogin: false });
  assert.strictEqual(id, 'dbsession1234567890');
  // A real landing still rotates instead of adopting.
  const fresh = s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), mkRes(), 'login.sable.test', ms, { newLogin: true });
  assert.notStrictEqual(fresh, ID);
});

test('isOwnCookie recognises the proxy namespace and ignores upstream deletes of it', () => {
  assert.strictEqual(isOwnCookie('__sable_sid_microsoft=DELETE; Max-Age=0; Domain=x'), true);
  assert.strictEqual(isOwnCookie('__sable_chal=zzz; Path=/'), true);
  assert.strictEqual(isOwnCookie('__sable_fp='), true);
  assert.strictEqual(isOwnCookie('A1=xx; path=/'), false);
  assert.strictEqual(isOwnCookie('ESTSAUTH=abc'), false);
  assert.strictEqual(isOwnCookie('__Host-Foo=1'), false);
});

test('the minted cookie carries the phishlet name and the base-domain scope', () => {
  const s = server();
  const yh = s.phishlets.find((p) => p.name === 'yahoo');
  const res = mkRes();
  const id = s.sessionFrom(mkReq(), res, 'ylogin.sable.test', yh);
  const set = [].concat(res.getHeader('set-cookie') || []);
  assert.ok(set.some((c) => c.startsWith(`__sable_sid_yahoo=${id}`) && /Domain=sable\.test/i.test(c)));
});
