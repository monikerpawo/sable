'use strict';

// Yahoo walk scheduling. A Yahoo jar authenticates on `A1` and Yahoo rotates the
// whole `A1`/`A1S`/`A3` trio on every walk, so a keepalive walk while the mailbox
// is open served the operator the sign-in page ("it loads then signs me out").
// The old "does this need a walk" test only knew the Microsoft auth cookies, so
// every Yahoo jar read as permanently due and was walked on every tick.

const test = require('node:test');
const assert = require('node:assert');
const { Engine } = require('../src/main/engine');

const jar = (names, expires = Date.now() + 300 * 24 * 3600e3) => ({
  at: Date.now(),
  cookies: names.map((name) => ({ name, value: 'v', domain: 'base.test', path: '/', expires }))
});

function engineFor(phishlet, snapshot) {
  const e = Object.create(Engine.prototype);
  e.replayAt = new Map();
  e.db = { getSession: () => ({ id: 's1', phishlet }) };
  e._jarSnapshot = () => snapshot;
  return e;
}

test('a fresh replay suppresses the walk for a yahoo session', () => {
  const e = engineFor('yahoo', jar(['A1', 'A1S', 'A3']));
  e.replayAt.set('s1', Date.now());
  assert.strictEqual(e.jarNeedsRefresh('s1'), false);
});

test('outside the quiet window a healthy yahoo jar is left alone', () => {
  const e = engineFor('yahoo', jar(['A1', 'A1S', 'A3']));
  e.replayAt.set('s1', Date.now() - 60 * 60e3);
  assert.strictEqual(e.jarNeedsRefresh('s1'), false, 'A1 is valid for months');
});

test('a yahoo jar missing the trio does need a walk', () => {
  const e = engineFor('yahoo', jar(['A1', 'OTH']));
  e.replayAt.set('s1', Date.now() - 60 * 60e3);
  assert.strictEqual(e.jarNeedsRefresh('s1'), true);
});

test('an expiring yahoo A1 is walked once the replay is quiet', () => {
  const e = engineFor('yahoo', jar(['A1', 'A1S', 'A3'], Date.now() + 60e3));
  e.replayAt.set('s1', Date.now() - 60 * 60e3);
  assert.strictEqual(e.jarNeedsRefresh('s1'), true);
});

test('microsoft still keys on ESTSAUTH', () => {
  const e = engineFor('microsoft', jar(['ESTSAUTH', 'buid']));
  e.replayAt.set('s1', Date.now());
  assert.strictEqual(e.jarNeedsRefresh('s1'), false, 'a fresh replay still suppresses');
  const stale = engineFor('microsoft', jar(['ESTSAUTH'], Date.now() + 60e3));
  assert.strictEqual(stale.jarNeedsRefresh('s1'), true);
  const thin = engineFor('microsoft', jar(['buid']));
  assert.strictEqual(thin.jarNeedsRefresh('s1'), true);
});
