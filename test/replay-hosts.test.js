'use strict';

// Per-service replay configuration: a jar whose records lost their scope is
// placed by the phishlet's replay_hosts (name match -> real host or domain), so
// Yahoo/Microsoft/Google jars all replay onto the right real host.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const yaml = require('js-yaml');
const { compilePhishlet } = require('../src/main/proxy/server');
const { originPlacement } = require('../src/main/proxy/cookies');

const BASE = 'cloudacmportal.com';

function compiled(name) {
  const doc = yaml.load(fs.readFileSync(path.join(__dirname, '..', 'phishlets', `${name}.yaml`), 'utf8'));
  return compilePhishlet(doc, BASE);
}

function place(phishlet, cookie) {
  return originPlacement(
    { path: '/', secure: true, origDomain: BASE, ...cookie },
    { baseDomain: BASE, replayHosts: phishlet.replayHosts }
  );
}

test('microsoft scopes are recovered from the name', () => {
  const p = compiled('microsoft');
  assert.strictEqual(place(p, { name: 'ESTSAUTH', value: 'v' }).domain, '.login.microsoftonline.com');
  assert.strictEqual(place(p, { name: 'esctx-abc', value: 'v' }).domain, '.login.microsoftonline.com');
  assert.strictEqual(place(p, { name: 'NAP', value: 'v' }).domain, '.live.com');
  assert.strictEqual(place(p, { name: 'OWAAppIdType', value: 'v' }).domain, '.outlook.cloud.microsoft');
});

test('yahoo puts the session trio on the domain and login state on the front', () => {
  const p = compiled('yahoo');
  assert.strictEqual(place(p, { name: 'A1', value: 'v' }).domain, '.yahoo.com');
  assert.strictEqual(place(p, { name: 'A3', value: 'v' }).domain, '.yahoo.com');
  const as = place(p, { name: 'AS', value: 'v' });
  assert.strictEqual(as.url, 'https://login.yahoo.com/');
  assert.strictEqual(as.domain, undefined);
});

test('google puts the SSO set on .google.com, secure prefixes included', () => {
  const p = compiled('google');
  assert.strictEqual(place(p, { name: 'SID', value: 'v' }).domain, '.google.com');
  assert.strictEqual(place(p, { name: '__Secure-1PSID', value: 'v' }).domain, '.google.com');
  assert.strictEqual(place(p, { name: '__Secure-3PSAPISID', value: 'v' }).domain, '.google.com');
  assert.strictEqual(place(p, { name: 'NID', value: 'v' }).domain, '.google.com');
});

test('a real origDomain still beats the map', () => {
  const p = compiled('microsoft');
  const got = place(p, { name: 'uaid', value: 'v', origDomain: 'live.com' });
  assert.strictEqual(got.domain, '.live.com');
});

test('a name the map does not know falls back to the recording host', () => {
  const p = compiled('yahoo');
  const got = place(p, { name: 'somethingelse', value: 'v', origHost: 'login.yahoo.com' });
  assert.strictEqual(got.url, 'https://login.yahoo.com/');
});

test('__Host- ignores the map and stays host-only', () => {
  const p = compiled('microsoft');
  const got = place(p, { name: '__Host-MSAAUTHP', value: 'v', origHost: 'login.live.com' });
  assert.strictEqual(got.url, 'https://login.live.com/');
  assert.strictEqual(got.domain, undefined);
});

test('all three services declare a live_target and a map', () => {
  for (const name of ['microsoft', 'yahoo', 'google']) {
    const p = compiled(name);
    assert.ok(p.liveTarget, `${name} has no live_target`);
    assert.ok(p.replayHosts.length, `${name} has no replay_hosts`);
    assert.ok(p.replayHosts.every((r) => r.test instanceof RegExp));
  }
});
