'use strict';

// Regression: Yahoo's batch API (save draft / saveAndSend) posts one
// multipart `batchJson` part whose `message.headers.from` is the address the
// app built from the rewritten account (`donnakin1965@<apex>`). Only form and
// JSON bodies were unmapped upstream, so Yahoo was told to send from an
// unknown domain and answered `saveAndSend` 200 with an application error -
// the "there was a problem" toast, and every draft autosave failed the same
// way. The multipart part must travel with the real domain; an upload part
// (binary) must be left untouched.

const test = require('node:test');
const assert = require('node:assert');

const { ProxyServer } = require('../src/main/proxy/server');
const { buildHostMap } = require('../src/main/proxy/rewrite');

const map = buildHostMap([
  { orig: 'mail.yahoo.com', phish: 'mail.sable.test' },
  { orig: 'yahoo.com', phish: 'sable.test' }
], 'sable.test');

const batch = (from, to = 'stevendutton186@gmail.com') =>
  '------b\r\nContent-Disposition: form-data; name="batchJson"\r\n\r\n' +
  JSON.stringify({
    requests: [{
      id: 'SaveMessage',
      message: { headers: { subject: 'x', from: [{ name: 'Donna', email: from }], to: [{ email: to }] } }
    }]
  }) +
  '\r\n------b--\r\n';

test('the sender address is sent upstream on the real domain', () => {
  const out = ProxyServer.unmapMultipartBody(batch('donnakin1965@sable.test'), map);
  assert.ok(out.includes('donnakin1965@yahoo.com'), 'From must be the real mailbox');
  assert.ok(!out.includes('donnakin1965@sable.test'));
  assert.ok(out.includes('stevendutton186@gmail.com'), 'an unrelated recipient is untouched');
  assert.doesNotThrow(() => JSON.parse(out.slice(out.indexOf('{'), out.lastIndexOf('}') + 1)));
});

test('a multipart body is unchanged when it names no phish host', () => {
  const body = batch('someone@yahoo.com');
  assert.strictEqual(ProxyServer.unmapMultipartBody(body, map), body);
});

test('a multipart upload with a filename part is left alone', () => {
  const body = batch('donnakin1965@sable.test').replace(
    '\r\n------b--',
    '\r\n------b\r\nContent-Disposition: form-data; name="attachment"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n\u0000\u0001\u00ff\r\n------b--'
  );
  assert.strictEqual(ProxyServer.unmapMultipartBody(body, map), body);
});

test('empty and non-string bodies pass through', () => {
  assert.strictEqual(ProxyServer.unmapMultipartBody('', map), '');
  assert.strictEqual(ProxyServer.unmapMultipartBody(null, map), null);
});
