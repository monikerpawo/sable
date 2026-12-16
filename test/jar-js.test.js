'use strict';

// The "copy cookie JS" export. It is pasted into a console on the real sign-in
// origin, so the cookie *attributes* are what make it work: a `__Host-` name is
// rejected by the browser if a Domain is present, and every cookie needs Secure
// on an https origin.

const test = require('node:test');
const assert = require('node:assert');

const { buildJarJs } = require('../src/main/export');

const at = (extra) => [{ name: 'ESTSAUTH', value: 'abc', domain: '.login.microsoftonline.com', path: '/', expires: Math.floor(Date.now() / 1000) + 3600, ...extra }];

test('a __Host- cookie is written without a Domain', () => {
  const js = buildJarJs([{ name: '__Host-X', value: 'v', domain: '.sable.test', path: '/', expires: Math.floor(Date.now() / 1000) + 60 }], 's');
  assert.match(js, /__Host-X=v; path=\/; secure; samesite=lax/);
  assert.doesNotMatch(js, /__Host-X=v; path=\/; domain=/);
});

test('a normal cookie keeps its domain', () => {
  const js = buildJarJs(at(), 's');
  assert.match(js, /domain=login\.microsoftonline\.com/);
});

test('every line is wrapped so one rejected cookie cannot abort the rest', () => {
  const js = buildJarJs([...at({ name: 'A' }), ...at({ name: 'B' })], 's');
  const writes = js.split('\n').filter((l) => l.includes('document.cookie'));
  assert.strictEqual(writes.length, 2);
  for (const line of writes) assert.match(line, /try \{ document\.cookie = .* \} catch \(e\) \{\}/);
});

test('a cookie with no expiry gets a working one, not a session cookie', () => {
  const js = buildJarJs([{ name: 'N', value: 'v', domain: '.sable.test', path: '/' }], 's');
  assert.match(js, /max-age=(\d+)/);
  assert.ok(Number(/max-age=(\d+)/.exec(js)[1]) >= 1800);
});

test('values with quotes and spaces survive as a JSON string literal', () => {
  const js = buildJarJs([{ name: 'Q', value: 'a b"c', domain: '', path: '/' }], 's');
  assert.match(js, /document\.cookie = "Q=a b\\"c; path=\/; secure; samesite=lax; max-age=\d+"/);
});

test('an empty jar still produces runnable code', () => {
  const js = buildJarJs([], 's');
  assert.match(js, /^\/\/ Sable jar snippet/);
  assert.match(js, /\(function \(\) \{/);
  assert.match(js, /\}\(\)\);/);
  assert.doesNotMatch(js, /document\.cookie/);
});
