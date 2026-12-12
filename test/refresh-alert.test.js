'use strict';

// A refresh that keeps failing is the only warning that a session is dying on
// Microsoft's clock. Alert on the third consecutive failure, every tenth after,
// and reset on success.

const test = require('node:test');
const assert = require('node:assert');
const { Engine } = require('../src/main/engine');

function bare() {
  const e = Object.create(Engine.prototype);
  e.refreshFails = new Map();
  e.caps = [];
  e.telegramEnabled = false;
  e.db = {
    addCapture: (c) => e.caps.push(c),
    getSession: () => ({ id: 's1', phishlet: 'microsoft', upn: 'a@b.test' })
  };
  return e;
}

test('three consecutive failures record one refresh signal', async () => {
  const e = bare();
  await e.refreshFailed('s1', 500);
  await e.refreshFailed('s1', 500);
  assert.strictEqual(e.caps.length, 0, 'two blips stay quiet');
  await e.refreshFailed('s1', 500);
  assert.strictEqual(e.caps.length, 1);
  assert.strictEqual(e.caps[0].name, 'refresh');
  assert.match(e.caps[0].value, /x3/);
  assert.strictEqual(e.caps[0].kind, 'meta');
});

test('it re-alerts every tenth failure and not on every one', async () => {
  const e = bare();
  for (let i = 1; i <= 12; i++) await e.refreshFailed('s1', 0);
  assert.strictEqual(e.caps.length, 2, 'at 3 and at 10');
  await e.refreshFailed('s1', 0);
  assert.strictEqual(e.caps.length, 2);
});

test('a success resets the counter', async () => {
  const e = bare();
  await e.refreshFailed('s1', 500);
  await e.refreshFailed('s1', 500);
  e.refreshOk('s1');
  await e.refreshFailed('s1', 500);
  assert.strictEqual(e.caps.length, 0, 'counter restarted from 1');
});

test('no session id is a no-op', async () => {
  const e = bare();
  assert.strictEqual(await e.refreshFailed(null, 500), 0);
});
