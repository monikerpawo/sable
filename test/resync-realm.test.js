'use strict';

// Consumer (MSA) replays and work (AAD) replays share the resync top-up, but a
// context cookie belongs to the authorize that is running NOW. Re-planting the
// jar's copy after the page minted its own made the MSA password POST answer
// `contextID ... did not have a matching cookie`. Consumer replays get the
// transient names filtered; work replays keep every cookie (esctx/buid/fpc are
// auth on AAD).

const test = require('node:test');
const assert = require('node:assert');

const { ProxyServer } = require('../src/main/proxy/server');

function server(jar, snapshot) {
  const s = new ProxyServer({});
  s.db = { latestCookies: () => snapshot };
  s.jars = new Map([['s1', { snapshot: () => jar }]]);
  return s;
}

test('a consumer replay skips context cookies on resync', () => {
  const s = server([], { cookies: [] });
  const skip = s.resyncSkip('s1');
  assert.ok(skip, 'a filter is returned');
  for (const n of ['esctx', 'esctx-Ab12', 'NAP', 'MSPAuth', 'MSPProf', 'MSPPre', 'MSPRequ', 'MSPOK', 'ANON', 'fpc']) {
    assert.ok(skip.test(n), n + ' is skipped');
  }
  for (const n of ['__Host-MSAAUTHP', 'MSPCID', 'MUID', 'OIDC', 'ESTSAUTHPERSISTENT']) {
    assert.ok(!skip.test(n), n + ' is kept');
  }
});

test('a work jar keeps every cookie', () => {
  const s = server([{ name: 'ESTSAUTH', value: 'v' }], null);
  assert.strictEqual(s.resyncSkip('s1'), null);
});

test('the realm is read from the stored snapshot, not the live jar', () => {
  // A work replay's live jar is empty until the first Set-Cookie; the snapshot
  // still says AAD, so the consumer filter must not apply.
  const s = server([], { cookies: [{ name: 'ESTSAUTH', value: 'v' }] });
  assert.strictEqual(s.resyncSkip('s1'), null);
});
