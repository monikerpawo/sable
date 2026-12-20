'use strict';

// Yahoo replay bounce heal. Yahoo ties `A1` to the device that used it last, so
// replaying a session from a different container/profile is answered with
// `login.yahoo.com?...&reason=invalid_cred`: the shell paints from cache and is
// then thrown out ("it signed me out"). The heal re-runs the reset hop instead
// of stranding the operator on the sign-in form, which rebinds the session.
//
// Only replays get it, only on the login host (never the app host), only yahoo,
// and never more than two attempts.

const test = require('node:test');
const assert = require('node:assert');
const { ProxyServer } = require('../src/main/proxy/server');

const phishlet = (name, live) => ({
  name,
  liveTarget: live,
  hostMap: {
    entries: [
      { orig: 'login.yahoo.com', phish: 'ylogin.base.test' },
      { orig: 'mail.yahoo.com', phish: 'mail.base.test' }
    ]
  }
});

const APP = 'https://mail.base.test';

test('a yahoo replay on the login host gets the heal', () => {
  const s = new ProxyServer({});
  const js = s.healScript(phishlet('yahoo', 'mail.yahoo.com/'), 'ylogin.base.test');
  assert.match(js, /invalid_cred/);
  assert.match(js, /\[\?&\.\]done=/, 'the bounce carries `.done=`, dot-prefixed');
  assert.ok(js.includes(APP + '/.sable/reset?cold=1&to='), 'heals through a cold reset on the app origin');
  assert.match(js, /n>=2/, 'bounded retries');
  assert.match(js, /sessionStorage/, 'the counter survives the bounce');
});

test('the app URL is taken from the bounce, not rebuilt', () => {
  const s = new ProxyServer({});
  const js = s.healScript(phishlet('yahoo', 'mail.yahoo.com/'), 'ylogin.base.test');
  assert.match(js, /decodeURIComponent\(m\?m\[1\]/, 'reads the whole done= value');
  assert.doesNotMatch(js, /URLSearchParams/, 'URLSearchParams cannot see a dotted key');
  assert.match(js, /encodeURIComponent/, 'the app URL travels as a value, not a path');
});

test('the app host does not heal over itself', () => {
  const s = new ProxyServer({});
  assert.strictEqual(s.healScript(phishlet('yahoo', 'mail.yahoo.com/'), 'mail.base.test'), '');
});

test('microsoft replays are untouched', () => {
  const s = new ProxyServer({});
  assert.strictEqual(
    s.healScript({ ...phishlet('microsoft', 'outlook.cloud.microsoft/'), name: 'microsoft' }, 'yml.base.test'),
    ''
  );
});

test('a phishlet without a live target has nothing to heal to', () => {
  const s = new ProxyServer({});
  assert.strictEqual(s.healScript(phishlet('yahoo', ''), 'ylogin.base.test'), '');
});

test('the done= target is carried through, encoded', () => {
  const s = new ProxyServer({});
  const js = s.healScript(phishlet('yahoo', 'mail.yahoo.com/'), 'ylogin.base.test');
  assert.match(js, /exec\(q\)/, 'scans the query for the app URL');
  assert.match(js, /encodeURIComponent/, 'the app URL is a value, not a path');
});
