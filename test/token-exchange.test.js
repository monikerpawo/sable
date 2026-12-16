'use strict';

// Refresh-token redemption. A cookie replay dies when the victim changes their
// password; a refresh token does not, so the exchange is the part worth testing:
// tenant order, the rotated token, and a message short enough to show a human.

const test = require('node:test');
const assert = require('node:assert');

const { exchange } = require('../src/main/token-exchange');

function reply(status, payload) {
  return { ok: status >= 200 && status < 300, status, json: async () => payload };
}

function recorder(...replies) {
  const calls = [];
  let last = reply(400, { error: 'invalid_grant' });
  const fetchImpl = async (url, init) => {
    calls.push({ url, body: new URLSearchParams(init.body) });
    if (replies.length) last = replies.shift();
    return last;
  };
  return { calls, fetchImpl };
}

test('a good token returns the access token and the tenant that honoured it', async () => {
  const { calls, fetchImpl } = recorder(reply(200, {
    access_token: 'at', refresh_token: 'rt2', expires_in: 3600, token_type: 'Bearer'
  }));
  const out = await exchange('rt1', { fetchImpl, tenant: 'organizations' });
  assert.strictEqual(out.accessToken, 'at');
  assert.strictEqual(out.tenant, 'organizations');
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(calls[0].body.get('grant_type'), 'refresh_token');
  assert.strictEqual(calls[0].body.get('client_id'), require('../src/main/token-exchange').CLIENT);
});

test('a rotated refresh token is surfaced so the caller can persist it', async () => {
  const { fetchImpl } = recorder(reply(200, { access_token: 'at', refresh_token: 'rotated' }));
  const out = await exchange('old', { fetchImpl });
  assert.strictEqual(out.refreshToken, 'rotated');
});

test('a missing rotated token reports empty rather than undefined', async () => {
  const { fetchImpl } = recorder(reply(200, { access_token: 'at' }));
  const out = await exchange('old', { fetchImpl });
  assert.strictEqual(out.refreshToken, '');
});

test('the caller tenant is tried first, then the others', async () => {
  const { calls, fetchImpl } = recorder(
    reply(400, { error: 'invalid_grant', error_description: 'AADSTS500015: wrong tenant' }),
    reply(200, { access_token: 'at' })
  );
  const out = await exchange('rt', { fetchImpl, tenant: 'consumers' });
  assert.match(calls[0].url, /\/consumers\//);
  assert.strictEqual(out.tenant, 'common');
});

test('a dead token throws once all tenants are exhausted', async () => {
  const { calls, fetchImpl } = recorder();
  await assert.rejects(() => exchange('rt', { fetchImpl }), /invalid_grant/);
  assert.strictEqual(calls.length, 3);
});

test('the error message carries the AADSTS code and drops the noise', async () => {
  const { fetchImpl } = recorder(reply(400, {
    error: 'invalid_grant',
    error_description: 'AADSTS70008: The refresh token has expired.\nTrace ID: 1\nCorrelation ID: 2'
  }));
  await assert.rejects(
    () => exchange('rt', { fetchImpl, tenant: 'common' }),
    (err) => /invalid_grant AADSTS70008: The refresh token has expired\./.test(err.message)
      && !/Trace ID/.test(err.message)
  );
});

test('an empty token is rejected without a request', async () => {
  let called = 0;
  await assert.rejects(
    () => exchange('  ', { fetchImpl: async () => { called++; } }),
    /refresh token required/
  );
  assert.strictEqual(called, 0);
});
