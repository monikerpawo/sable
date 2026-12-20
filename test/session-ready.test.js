'use strict';

const test = require('node:test');
const assert = require('node:assert');
const Database = require('better-sqlite3');
const { isReady, readySqlMatch } = require('../src/main/session-ready');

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
  assert.strictEqual(isReady([{ name: 'A1' }], 'yahoo', true), true);
  assert.strictEqual(isReady([{ name: 'ESTSAUTH' }], 'yahoo'), false);
});

test('Yahoo pre-auth device cookies are not READY until a password is captured', () => {
  // A1/A3/A1S are set by the login document itself; a jar with only those
  // replays to the sign-in page.
  for (const name of ['A1', 'A1S', 'T', 'Y']) {
    assert.strictEqual(isReady([{ name }], 'yahoo'), false, name);
    assert.strictEqual(isReady([{ name }], 'yahoo', true), true, name);
  }
  // Microsoft/Google keep their old behaviour with no password flag.
  assert.strictEqual(isReady([{ name: 'ESTSAUTH' }], 'microsoft'), true);
  assert.strictEqual(isReady([{ name: 'SAPISID' }], 'google'), true);
});

test('ready SQL matches compact and indented jars alike', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE snapshots (cookies_json TEXT NOT NULL)');
  const names = ['ESTSAUTH', 'ESTSAUTHPERSISTENT'];
  const args = names.map((n) => `"name":"${n}"`);
  db.prepare('INSERT INTO snapshots (cookies_json) VALUES (?)')
    .run(JSON.stringify([{ name: 'ESTSAUTH', value: 'x' }]));
  db.prepare('INSERT INTO snapshots (cookies_json) VALUES (?)')
    .run(JSON.stringify([{ name: 'ESTSAUTHPERSISTENT', value: 'x' }], null, 2));
  db.prepare('INSERT INTO snapshots (cookies_json) VALUES (?)')
    .run(JSON.stringify([{ name: 'ESTSAUTHLIGHTX', value: 'x' }]));

  const rows = db.prepare(`SELECT (${readySqlMatch(names)}) AS hit FROM snapshots`).all(...args);
  assert.deepStrictEqual(rows.map((r) => r.hit), [1, 1, 0]);
  db.close();
});
