'use strict';

// The extension plants cookies with chrome.cookies.set, so the placement the jar
// produces has to survive that translation. Getting this wrong is silent: a
// domain/url mix-up is rejected, and an httpOnly+url pair loses the path.

const test = require('node:test');
const assert = require('node:assert');

const { originPlacement, chromeCookie } = require('../src/main/proxy/cookies');

const BASE = { baseDomain: 'cloudacmportal.com' };

function place(cookie) { return chromeCookie(originPlacement(cookie, BASE)); }

test('a domain cookie becomes a domain + path, never a url', () => {
  const c = place({
    name: 'ESTSAUTH', value: 'v', path: '/', secure: true, httpOnly: true,
    origHost: 'login.microsoftonline.com', origDomain: 'login.microsoftonline.com'
  });
  assert.strictEqual(c.domain, '.login.microsoftonline.com');
  assert.strictEqual(c.path, '/');
  assert.strictEqual(c.url, undefined);
  assert.strictEqual(c.httpOnly, true);
});

test('a host-only cookie carries a url and no domain', () => {
  const c = place({ name: 'a', value: 'v', path: '/mail/inbox', origHost: 'outlook.cloud.microsoft', origDomain: BASE.baseDomain });
  assert.strictEqual(c.url, 'https://outlook.cloud.microsoft/mail/inbox');
  assert.strictEqual(c.domain, undefined);
  assert.strictEqual(c.path, undefined, 'chrome derives the path from the url');
});

test('__Host- stays host-only with a path of /', () => {
  const c = place({ name: '__Host-MSAAUTHP', value: 'v', path: '/mail', origHost: 'login.live.com', origDomain: 'live.com' });
  assert.strictEqual(c.url, 'https://login.live.com/');
  assert.strictEqual(c.domain, undefined);
  assert.strictEqual(c.secure, true);
});

test('sameSite maps to the extension vocabulary and None implies secure', () => {
  assert.strictEqual(place({ name: 'a', value: 'v', origHost: 'x.test', sameSite: 'None' }).sameSite, 'no_restriction');
  assert.strictEqual(place({ name: 'a', value: 'v', origHost: 'x.test', sameSite: 'Lax' }).sameSite, 'lax');
  assert.strictEqual(place({ name: 'a', value: 'v', origHost: 'x.test', sameSite: 'Strict' }).sameSite, 'strict');
  assert.strictEqual(place({ name: 'a', value: 'v', origHost: 'x.test', sameSite: 'None' }).secure, true);
  assert.strictEqual(place({ name: 'a', value: 'v', origHost: 'x.test', sameSite: '' }).sameSite, undefined);
});

test('an absolute expiry is converted to seconds', () => {
  const c = place({ name: 'a', value: 'v', origHost: 'x.test', expires: 1_700_000_000_000 });
  assert.strictEqual(c.expirationDate, 1_700_000_000);
});

test('a placement with no scope has no cookie', () => {
  assert.strictEqual(chromeCookie(null), null);
  assert.strictEqual(chromeCookie({ name: 'a', value: 'v' }), null);
});

test('the value is always a string, even when the jar held null', () => {
  assert.strictEqual(place({ name: 'a', value: null, origHost: 'x.test' }).value, '');
});
