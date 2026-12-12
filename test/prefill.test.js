'use strict';

// Prefill: a campaign sends `?l=<token>&login_hint=<address>` (plain, base64, or
// the reversed-base64 form the O365 gate kits use). The landing replacement
// drops the query, so the address is stashed per session and re-attached to the
// upstream authorize URL as `login_hint`. Getting this wrong is invisible: the
// login still works, it just does not pre-fill.

const test = require('node:test');
const assert = require('node:assert');

const { decodePrefill, readPrefill, withPrefill } = require('../src/main/proxy/server');

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const rev = (s) => b64(s).split('').reverse().join('');

test('plain, base64 and reversed-base64 addresses all decode', () => {
  for (const value of [
    'ada@example.com',
    encodeURIComponent(b64('ada@example.com')),
    b64('ada@example.com'),
    rev('ada@example.com'),
    encodeURIComponent(rev('ada@example.com')),
    // base64url is what the lure builder emits (no + / =)
    Buffer.from('ada@example.com').toString('base64url')
  ]) {
    assert.strictEqual(decodePrefill(value), 'ada@example.com', value);
  }
});

test('junk is rejected rather than pre-filled', () => {
  for (const value of ['', null, 'zyluquog', 'not an address', b64('nope')]) {
    assert.strictEqual(decodePrefill(value), null, String(value));
  }
});

test('only our own param names are read, first valid one wins', () => {
  assert.strictEqual(readPrefill('/?l=tok&login_hint=ada%40example.com'), 'ada@example.com');
  assert.strictEqual(readPrefill('/?email=' + encodeURIComponent(b64('bob@example.com'))), 'bob@example.com');
  // a bare `u` is not ours, and an unrelated param must not be mistaken for one
  assert.strictEqual(readPrefill('/?l=tok&sso_reload=true'), null);
  assert.strictEqual(readPrefill('/?login_hint=junk&email=ada%40example.com'), 'ada@example.com');
});

test('prefill merges into a landing without breaking its own query', () => {
  const landing = '/common/oauth2/v2.0/authorize?client_id=abc&redirect_uri=https%3A%2F%2Foutlook.cloud.microsoft%2F&response_mode=fragment';
  const out = withPrefill(landing, 'ada@example.com');
  const q = new URL(out, 'https://x').searchParams;
  assert.strictEqual(q.get('login_hint'), 'ada@example.com');
  assert.strictEqual(q.get('client_id'), 'abc');
  assert.strictEqual(q.get('response_mode'), 'fragment');
  // the encoded redirect_uri survives re-encoding
  assert.strictEqual(q.get('redirect_uri'), 'https://outlook.cloud.microsoft/');
});

test('an existing login_hint is not overwritten', () => {
  assert.strictEqual(withPrefill('/authorize?login_hint=orig%40example.com', 'new@example.com'), '/authorize?login_hint=orig%40example.com');
});

test('no address leaves the landing byte-identical', () => {
  assert.strictEqual(withPrefill('/authorize?a=1', null), '/authorize?a=1');
  assert.strictEqual(withPrefill('/authorize', ''), '/authorize');
});
