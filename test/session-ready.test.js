'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { isReady } = require('../src/main/session-ready');

test('both AAD and consumer MSA auth cookies count as ready', () => {
  for (const name of ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'ESTSAUTHLIGHT', '__Host-MSAAUTHP', 'MSPAuth']) {
    assert.strictEqual(isReady([{ name }], 'microsoft'), true, name);
  }
});

test('the pre-proof MSA cookie alone is not ready', () => {
  assert.strictEqual(isReady([{ name: '__Host-MSAAUTH' }], 'microsoft'), false);
  assert.strictEqual(isReady([{ name: 'PPLState' }], 'microsoft'), false);
  assert.strictEqual(isReady([], 'microsoft'), false);
});

test('targets are judged by their own cookie set', () => {
  assert.strictEqual(isReady([{ name: 'A1' }], 'yahoo'), true);
  assert.strictEqual(isReady([{ name: 'ESTSAUTH' }], 'yahoo'), false);
});
