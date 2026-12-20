'use strict';

// The popup's jar parser: what an operator pasted has to become something
// chrome.cookies.set accepts, and getting the scope wrong is silent (the cookie
// is planted on our host and Microsoft never sees it).

const test = require('node:test');
const assert = require('node:assert');

const { parseHeader, parseJson, normSame, hostOf } = require('../extension/jar');

test('a header import lands on the typed host, host-only by default', () => {
  const list = parseHeader('A1=abc; A1S=def', 'mail.yahoo.com');
  assert.strictEqual(list.length, 2);
  assert.strictEqual(list[0].url, 'https://mail.yahoo.com/');
  assert.strictEqual(list[0].domain, '');
  assert.strictEqual(list[0].secure, true, 'planted cookies default to secure');
});

test('a dotted host becomes a Domain cookie instead of a url', () => {
  const [c] = parseHeader('A1=abc', '.yahoo.com');
  assert.strictEqual(c.domain, '.yahoo.com');
  assert.strictEqual(c.url, '');
});

test('header parsing skips junk and empty names', () => {
  assert.strictEqual(parseHeader('; a=1 ;; b=2; =dropped', 'x.test').length, 2);
  assert.strictEqual(parseHeader('', 'x.test').length, 0);
});

test('a plan import keeps its scopes', () => {
  const list = parseJson(JSON.stringify({
    url: 'https://outlook.cloud.microsoft/mail/',
    cookies: [
      { name: 'OIDC', value: '1', domain: '.outlook.cloud.microsoft', path: '/', secure: true, sameSite: 'no_restriction' },
      { name: '__Host-X', value: 'v', url: 'https://login.live.com/' }
    ]
  }));
  assert.strictEqual(list[0].domain, '.outlook.cloud.microsoft');
  assert.strictEqual(list[0].sameSite, 'None');
  assert.strictEqual(list[1].url, 'https://login.live.com/');
  assert.strictEqual(list[1].domain, '');
});

test('a plan import adds the dot when the server omitted it', () => {
  const [c] = parseJson(JSON.stringify([{ name: 'a', value: 'b', domain: 'live.com' }]));
  assert.strictEqual(c.domain, '.live.com', 'a bare domain would be read as host-only by chrome');
});

test('a bare array works as well as the wrapped plan', () => {
  assert.strictEqual(parseJson(JSON.stringify([{ name: 'a', value: 'b', url: 'https://x/' }])).length, 1);
});

test('sameSite accepts both vocabularies and drops the rest', () => {
  assert.strictEqual(normSame('no_restriction'), 'None');
  assert.strictEqual(normSame('none'), 'None');
  assert.strictEqual(normSame('Lax'), 'Lax');
  assert.strictEqual(normSame('strict'), 'Strict');
  assert.strictEqual(normSame('whatever'), '');
});

test('hostOf reads both scope shapes', () => {
  assert.strictEqual(hostOf({ domain: '.a.b' }), 'a.b');
  assert.strictEqual(hostOf({ url: 'https://c.d/e' }), 'c.d');
  assert.strictEqual(hostOf({}), '');
});
