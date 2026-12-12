'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { isStalled, STALL_MS } = require('../src/main/session-state');

test('creds without auth stall after the window', () => {
  const now = 10_000_000;
  const s = { hasCreds: true, ready: false, last_activity: now - STALL_MS - 1 };
  assert.strictEqual(isStalled(s, now), true);
  assert.strictEqual(isStalled({ ...s, last_activity: now - 1000 }, now), false);
});

test('ready, credential-less and timestamp-less rows never stall', () => {
  const now = 10_000_000;
  assert.strictEqual(isStalled({ hasCreds: true, ready: true, last_activity: 0 }, now), false);
  assert.strictEqual(isStalled({ hasCreds: false, ready: false, last_activity: 0 }, now), false);
  assert.strictEqual(isStalled({ hasCreds: true, ready: false, last_activity: 0 }, now), false);
  assert.strictEqual(isStalled(null, now), false);
});

test('falls back to last_seen then first_seen', () => {
  const now = 10_000_000;
  assert.strictEqual(isStalled({ hasCreds: true, last_seen: now - STALL_MS - 1 }, now), true);
  assert.strictEqual(isStalled({ hasCreds: true, first_seen: now - STALL_MS - 1 }, now), true);
});
