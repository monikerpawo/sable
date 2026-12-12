'use strict';

// The Turnstile interstitial. Two invariants matter:
//   - a pass is signed for one browser (tid), so one visitor's clear cannot be
//     replayed onto another;
//   - the widget never mounts twice (interstitial *and* cover), or the second
//     one shows an empty slot that nobody can satisfy.

const test = require('node:test');
const assert = require('node:assert');

const { Cloak, COVER_COPY } = require('../src/main/proxy/cloak');

const gate = (extra = {}) => new Cloak({
  secret: 's',
  turnstile: { siteKey: '0x4AAAAAAAsitekey', secret: 'cf-secret', mode: 'gate', ...extra }
});

test('gate mode needs a secret, not just a site key', () => {
  assert.strictEqual(new Cloak({ secret: 's' }).gateMode(), false);
  assert.strictEqual(new Cloak({ secret: 's', turnstile: { siteKey: 'k', secret: 'x' } }).gateMode(), false, 'cover is the default mode');
  assert.strictEqual(new Cloak({ secret: 's', turnstile: { siteKey: 'k', secret: 'x', mode: 'gate' } }).gateMode(), true);
  assert.strictEqual(new Cloak({ secret: 's', turnstile: { siteKey: 'k', secret: ' ', mode: 'gate' } }).gateMode(), false, 'blank secret');
});

test('a pass is bound to its browser id', () => {
  const cloak = gate();
  const pass = cloak.issueGatePass('tid-a');
  assert.strictEqual(cloak.gatePassed('tid-a', pass), true);
  assert.strictEqual(cloak.gatePassed('tid-b', pass), false);
  assert.strictEqual(cloak.gatePassed('tid-a', ''), false);
  assert.strictEqual(cloak.gatePassed('tid-a', pass + 'x'), false);
});

test('a pass does not cross installs', () => {
  const a = gate();
  const b = new Cloak({ secret: 'other', turnstile: { siteKey: 'k', secret: 'x', mode: 'gate' } });
  assert.strictEqual(b.gatePassed('tid', a.issueGatePass('tid')), false);
});

test('the interstitial is unbranded and carries its return target', () => {
  const body = gate().gatePage({ returnTo: '/?l=tok&x=1', tid: 'tid-1' });
  assert.match(body, /0x4AAAAAAAsitekey/);
  assert.match(body, /name="rt" value="\/\?l=tok&amp;x=1"/);
  assert.match(body, /name="tid" value="tid-1"/);
  assert.match(body, /challenges\.cloudflare\.com\/turnstile/);
  assert.doesNotMatch(body, /Microsoft 365/, 'no branding before the check');
});

test('a quote in the return target cannot break out of the attribute', () => {
  const body = gate().gatePage({ returnTo: '/?a="><script>x</script>', tid: 't' });
  assert.match(body, /value="\/\?a=&quot;&gt;&lt;script&gt;x&lt;\/script&gt;"/);
});

test('the failure message is escaped and rendered', () => {
  const body = gate().gatePage({ returnTo: '/', tid: 't', error: 'Nope <b>' });
  assert.match(body, /Nope &lt;b&gt;/);
});

test('the cover drops its widget in gate mode', () => {
  const cloak = gate();
  assert.doesNotMatch(cloak.cover('login.example.com'), /cf-turnstile/);
  const coverMode = new Cloak({ secret: 's', turnstile: { siteKey: 'k', secret: 'x', mode: 'cover' } });
  assert.match(coverMode.cover('login.example.com'), /cf-turnstile/);
});

test('cover copy rotates', () => {
  const cloak = new Cloak({ secret: 's' });
  const seen = new Set();
  for (let i = 0; i < 80; i++) seen.add(cloak.cover('x.example').match(/<p class="sub">([^<]*)<\/p>/)[1]);
  assert.ok(seen.size > 1, 'expected more than one variant');
  assert.ok(seen.size <= COVER_COPY.length);
});

test('the external bounce is on by default and off with the cover', () => {
  assert.match(new Cloak({ secret: 's' }).bareRedirect(), /^https:/, 'a real site answers a bare host');
  assert.match(new Cloak({ secret: 's', cover: { bare_redirect: 'https://example.org/' } }).bareRedirect(), /^https:/);
  assert.strictEqual(new Cloak({ secret: 's', cover: { bare_redirect: '' } }).bareRedirect(), '');
  const off = new Cloak({ secret: 's', cover: { enabled: false } });
  assert.strictEqual(off.bareRedirect(), '');
});
