'use strict';

// Replay jar resync: a replayed tab must be topped up from the current jar
// before its ESTSAUTH lapses, without the operator re-copying the link.

const test = require('node:test');
const assert = require('node:assert');

const { ProxyServer } = require('../src/main/proxy/server');
const { Engine } = require('../src/main/engine');

function fakeRes() {
  return {
    code: null,
    headers: null,
    writeHead(code, headers) { this.code = code; this.headers = headers; },
    end() { this.ended = true; }
  };
}

function engineCtx(overrides = {}) {
  const now = Date.now();
  const cookies = overrides.cookies || [
    { name: 'ESTSAUTH', value: 'auth', domain: 'base.test', path: '/', secure: true, httpOnly: true, sameSite: 'None', phishHost: 'login.base.test' },
    { name: 'fpc', value: 'hostonly', domain: '', path: '/', secure: true, httpOnly: true, phishHost: 'login.base.test' },
    { name: 'other', value: 'x', domain: 'base.test', path: '/', phishHost: 'outlook.base.test' }
  ];
  return {
    baseDomain: 'base.test',
    db: {
      latestCookies: () => ({ at: now, cookies }),
      getSession: () => ({ id: 's1', phishlet: 'ms' })
    },
    proxy: {
      phishlets: [{ name: 'ms', hostCookieScope: false }],
      persistCookie: (s) => s
    },
    live: { expiryMs: () => now + 5 * 60e3 }
  };
}

test('resyncCookies scopes host-only cookies to their own host', () => {
  const ctx = engineCtx();
  const onLogin = Engine.prototype.resyncCookies.call(ctx, 's1', 'login.base.test');
  const names = onLogin.map((s) => s.split('=')[0]);
  assert.deepStrictEqual(names, ['ESTSAUTH', 'fpc', 'other'], 'domain + matching host-only');
  assert.ok(onLogin[0].includes('Domain=base.test'));
  assert.ok(!onLogin[1].includes('Domain='), 'host-only stays host-only');

  const onApp = Engine.prototype.resyncCookies.call(ctx, 's1', 'outlook.base.test');
  const appNames = onApp.map((s) => s.split('=')[0]);
  assert.deepStrictEqual(appNames, ['ESTSAUTH', 'other'], 'login host-only is not sent to the app');
});

test('resyncCookies always sends __Host- cookies host-only, with an expiry', () => {
  const ctx = engineCtx({ cookies: [
    { name: '__Host-ESTSAUTH', value: 'v', domain: 'base.test', path: '/', secure: true, phishHost: 'login.base.test' }
  ] });
  const out = Engine.prototype.resyncCookies.call(ctx, 's1', 'login.base.test');
  assert.ok(!out[0].includes('Domain='));
  assert.match(out[0], /Expires=/);
  assert.deepStrictEqual(Engine.prototype.resyncCookies.call(ctx, 's1', 'outlook.base.test'), []);
});

test('handleResync 204s with the current jar for a replay and walks at most once', async () => {
  let refreshes = 0;
  const fake = {
    resyncRefreshMs: 60e3,
    resyncRefreshAt: new Map(),
    resyncAt: new Map(),
    isReplay: () => true,
    refreshSession: async () => { refreshes++; },
    resyncCookies: () => ['ESTSAUTH=new; Path=/; Secure']
  };
  const res1 = fakeRes();
  await ProxyServer.prototype.handleResync.call(fake, {}, res1, {}, {}, 's1', 'login.base.test');
  assert.strictEqual(res1.code, 204);
  assert.deepStrictEqual(res1.headers['set-cookie'], ['ESTSAUTH=new; Path=/; Secure']);
  await ProxyServer.prototype.handleResync.call(fake, {}, fakeRes(), {}, {}, 's1', 'login.base.test');
  assert.strictEqual(refreshes, 1, 'second call inside the window must not walk upstream');
});

test('handleResync leaves non-replay sessions alone', async () => {
  const fake = {
    resyncRefreshMs: 60e3, resyncRefreshAt: new Map(), resyncAt: new Map(),
    isReplay: () => false, refreshSession: async () => { throw new Error('should not walk'); },
    resyncCookies: () => ['NOPE=1']
  };
  const res = fakeRes();
  await ProxyServer.prototype.handleResync.call(fake, {}, res, {}, {}, 's1', 'login.base.test');
  assert.strictEqual(res.code, 204);
  assert.strictEqual(res.headers['set-cookie'], undefined);
});

test('markReplaySession seeds the replay row from its source exactly once', () => {
  const metas = new Map();
  const snaps = new Map();
  let added = 0;
  const fake = {
    replaySessions: new Set(),
    db: {
      setMeta: (k, v) => metas.set(k, v),
      latestCookies: (id) => snaps.get(id) || null,
      addSnapshot: ({ sessionId, cookies }) => { snaps.set(sessionId, { cookies }); added++; }
    }
  };
  snaps.set('src123456789012345', { cookies: [{ name: 'ESTSAUTH', value: 'v' }] });
  ProxyServer.prototype.markReplaySession.call(fake, 'replay1234567890123', 'src123456789012345');
  ProxyServer.prototype.markReplaySession.call(fake, 'replay1234567890123', 'src123456789012345');
  assert.strictEqual(metas.get('replay:replay1234567890123'), 1);
  assert.strictEqual(metas.get('replaySrc:replay1234567890123'), 'src123456789012345');
  assert.strictEqual(added, 1, 'second mark must not seed again');
  assert.strictEqual(snaps.get('replay1234567890123').cookies[0].name, 'ESTSAUTH');
});

test('resyncCookies falls back to the recorded source jar', () => {
  const ctx = engineCtx({ cookies: [{ name: 'ESTSAUTH', value: 'src', domain: 'base.test', path: '/', phishHost: 'login.base.test' }] });
  ctx.db.getMeta = (k) => (k === 'replaySrc:s1' ? 'source9' : null);
  const own = ctx.db.latestCookies;
  ctx.db.latestCookies = (id) => (id === 's1' ? null : own());
  const out = Engine.prototype.resyncCookies.call(ctx, 's1', 'login.base.test');
  assert.strictEqual(out.length, 1);
  assert.match(out[0], /^ESTSAUTH=src/);
});

test('the injected script polls the resync endpoint', () => {
  const fake = { resyncMs: 10 * 60e3 };
  const js = ProxyServer.prototype.resyncScript.call(fake);
  assert.ok(js.includes('/.sable/resync'));
  assert.ok(js.includes('setInterval(go,600000)'));
});
