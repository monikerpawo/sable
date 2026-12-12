'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { isRetryablePost } = require('../src/main/proxy/retry-policy');

test('confirm render is retried on 400 and transport errors', () => {
  assert.strictEqual(isRetryablePost('POST', '/identity/confirm?x=1', 400), true);
  assert.strictEqual(isRetryablePost('POST', '/identity/confirm', 0), true);
  assert.strictEqual(isRetryablePost('POST', '/identity/confirm', 500), true);
  assert.strictEqual(isRetryablePost('POST', '/identity/confirm', 302), false);
  assert.strictEqual(isRetryablePost('GET', '/identity/confirm', 400), false);
});

test('proof and auth POSTs are retried only on 5xx / transport', () => {
  for (const p of ['/API/Proofs/SendOtt', '/API/Proofs/VerifyCode', '/ppsecure/post.srf',
    '/checkpassword.srf', '/kmsi', '/common/login', '/common/GetCredentialType']) {
    assert.strictEqual(isRetryablePost('POST', p, 0), true, p);
    assert.strictEqual(isRetryablePost('POST', p, 503), true, p);
    assert.strictEqual(isRetryablePost('POST', p, 400), false, p);
  }
  assert.strictEqual(isRetryablePost('POST', '/oauth20_token.srf', 502), true);
  assert.strictEqual(isRetryablePost('POST', '/common/oauth2/v2.0/token', 0), true);
  assert.strictEqual(isRetryablePost('POST', '/common/SAS/ProcessAuth', 503), true);
  assert.strictEqual(isRetryablePost('POST', '/common/SAS/ProcessAuth', 400), false);
});

test('unrelated and unsafe paths stay single-shot', () => {
  assert.strictEqual(isRetryablePost('POST', '/owa/service.svc', 503), false);
  assert.strictEqual(isRetryablePost('POST', '/API/ReportClientEvent', 500), false);
  assert.strictEqual(isRetryablePost('PUT', '/identity/confirm', 500), false);
  assert.strictEqual(isRetryablePost('POST', '/common/login?x=1', 418), false);
});
