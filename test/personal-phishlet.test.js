'use strict';

// "Personal Microsoft" is a separate phishlet, not a marker on the work one:
// its own hosts, its own consumer landing, and a `personal` flag that pins the
// authority to `consumers` for every visit (not just replays). These tests keep
// it from silently sharing hosts or folding back to `common`.

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

const { loadFile } = require('../src/main/phishlets/loader');
const { compilePhishlet, authorityMode } = require('../src/main/proxy/server');
const { indicatorsFor } = require('../src/main/session-indicators');

const dir = path.join(__dirname, '..', 'phishlets');
const personal = compilePhishlet(loadFile(path.join(dir, 'microsoft-personal.yaml')), { baseDomain: 'cloudacmportal.com' });
const work = compilePhishlet(loadFile(path.join(dir, 'microsoft.yaml')), { baseDomain: 'cloudacmportal.com' });

test('the personal phishlet carries the flag and a consumers landing', () => {
  assert.strictEqual(personal.personal, true);
  assert.strictEqual(work.personal, false);
  assert.match(personal.hosts[0].landing, /^\/consumers\/oauth2\/v2\.0\/authorize\?/);
  assert.match(work.hosts[0].landing, /^\/common\/oauth2\/v2\.0\/authorize\?/);
});

test('our host lists are disjoint so a host cannot resolve to both', () => {
  const w = new Set(work.hosts.map((h) => h.phish_sub).filter(Boolean));
  const shared = personal.hosts.filter((h) => h.phish_sub && w.has(h.phish_sub)).map((h) => h.phish_sub);
  assert.deepStrictEqual(shared, []);
  assert.strictEqual(personal.apexOwner, false);
  assert.strictEqual(personal.hostMap.entries.find((e) => e.orig === 'login.microsoftonline.com').phish, 'loginp.cloudacmportal.com');
});

test('a personal phishlet is consumer even when a work cookie is present', () => {
  assert.strictEqual(authorityMode(personal, true, false), 'consumer');
  assert.strictEqual(authorityMode(personal, true, true), 'consumer');
  assert.strictEqual(authorityMode(work, true, false), 'work');
  assert.strictEqual(authorityMode(work, false, true), 'consumer');
  assert.strictEqual(authorityMode(work, false, false), 'common');
});

test('indicators still resolve for the clone', () => {
  assert.ok(indicatorsFor('microsoft-personal'));
  assert.ok(indicatorsFor('microsoft'));
  assert.strictEqual(indicatorsFor('nope'), null);
});
