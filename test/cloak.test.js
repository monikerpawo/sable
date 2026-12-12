'use strict';

const test = require('node:test');
const assert = require('node:assert');

const {
  Cloak,
  LureStore,
  scoreFingerprint,
  decoyPage,
  challengePage,
  signedValue,
  verifySigned,
  mergeConfig,
  DEFAULT_CONFIG
} = require('../src/main/proxy/cloak');

const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';

function clockAt(t) {
  return () => t;
}

test('UA deny list blocks known crawlers (headless Chrome is score-only)', () => {
  const cloak = new Cloak({ secret: 's' });
  const cfg = cloak.config({});
  for (const ua of [
    'Googlebot/2.1',
    'curl/8.4.0',
    'Wget/1.21',
    'python-requests/2.31.0',
    'Mozilla/5.0 (compatible; bingbot/2.0)',
    'Puppeteer/1.0'
  ]) {
    assert.strictEqual(cloak.checkUserAgent(cfg, ua).pass, false, ua);
  }
});

test('UA deny list passes real browsers', () => {
  const cloak = new Cloak({ secret: 's' });
  const cfg = cloak.config({});
  for (const ua of [
    BROWSER,
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    // Headless Chrome is a real Chrome: it must clear the UA gate. It is only
    // score-penalised, so the challenge still runs and the fingerprint decides.
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36'
  ]) {
    assert.strictEqual(cloak.checkUserAgent(cfg, ua).pass, true, ua);
  }
});

test('an empty UA is rejected', () => {
  const cloak = new Cloak({ secret: 's' });
  assert.strictEqual(cloak.checkUserAgent(cloak.config({}), '').pass, false);
});

test('an allow list is authoritative', () => {
  const cloak = new Cloak({ secret: 's' });
  const cfg = cloak.config({ cloak: { ua: { allow: ['CorporateBrowser/'] } } });
  assert.strictEqual(cloak.checkUserAgent(cfg, BROWSER).pass, false);
  assert.strictEqual(cloak.checkUserAgent(cfg, 'CorporateBrowser/3.1').pass, true);
});

test('every rejection carries a human reason', () => {
  const cloak = new Cloak({ secret: 's' });
  const res = cloak.checkUserAgent(cloak.config({}), 'curl/8');
  assert.match(res.reason, /curl|deny/);
});

test('signed values round-trip and detect tampering', () => {
  const signed = signedValue('k', 'payload');
  assert.strictEqual(verifySigned('k', signed), 'payload');
  assert.strictEqual(verifySigned('k', `${signed}extra`), null);
  assert.strictEqual(verifySigned('other', signed), null);
  assert.strictEqual(verifySigned('k', 'no-dot'), null);
});

test('fingerprint: an ordinary desktop scores above the threshold', () => {
  const { score } = scoreFingerprint({
    canvas: 'hashvalue1', webglVendor: 'Google Inc. (NVIDIA)', webglRenderer: 'ANGLE (NVIDIA)',
    pluginCount: 5, timezoneOffset: 300, webdriver: false,
    languages: ['en-US'], hardwareConcurrency: 8, deviceMemory: 8, ua: BROWSER
  });
  assert.ok(score >= 50, `score ${score}`);
});

test('fingerprint: headless markers sink the score', () => {
  const { score, reasons } = scoreFingerprint({
    canvas: '', webglVendor: 'Google Inc. (Google)',
    webglRenderer: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader driver)',
    pluginCount: 0, timezoneOffset: 0, webdriver: true, languages: [],
    hardwareConcurrency: 0, deviceMemory: 0, ua: 'HeadlessChrome/140'
  });
  assert.ok(score < 50, `score ${score}`);
  assert.ok(reasons.some((r) => /HeadlessChrome|webdriver/.test(r)));
});

test('fingerprint: software GPU is penalised', () => {
  const hardware = scoreFingerprint({ canvas: 'x'.repeat(10), webglVendor: 'NVIDIA', webglRenderer: 'GTX', pluginCount: 3, timezoneOffset: 0, webdriver: false, languages: ['en'], hardwareConcurrency: 8, deviceMemory: 8 }).score;
  const software = scoreFingerprint({ canvas: 'x'.repeat(10), webglVendor: 'SwiftShader', webglRenderer: 'llvmpipe', pluginCount: 3, timezoneOffset: 0, webdriver: false, languages: ['en'], hardwareConcurrency: 8, deviceMemory: 8 }).score;
  assert.ok(software < hardware, `${software} should be below ${hardware}`);
});

test('fingerprint: webdriver false is worth more than missing', () => {
  const base = { canvas: 'x'.repeat(10), webglVendor: 'v', pluginCount: 3, timezoneOffset: 0, languages: ['en'] };
  const explicit = scoreFingerprint({ ...base, webdriver: false }).score;
  const missing = scoreFingerprint({ ...base }).score;
  const yes = scoreFingerprint({ ...base, webdriver: true }).score;
  assert.ok(explicit > missing);
  assert.ok(missing > yes);
});

test('config merge is deep and does not mutate defaults', () => {
  const merged = mergeConfig(DEFAULT_CONFIG, { ua: { allow: ['x'] }, delay_ms: 250 });
  assert.deepStrictEqual(merged.ua.allow, ['x']);
  assert.strictEqual(merged.delay_ms, 250);
  assert.ok(DEFAULT_CONFIG.ua.deny.length > 10);
  assert.deepStrictEqual(DEFAULT_CONFIG.ua.allow, []);
  assert.ok(Array.isArray(merged.ua.deny), 'deny list survives a partial merge');
});

test('challenge redirects once, then serves the fingerprint page', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const first = cloak.checkChallenge(cfg, { cookies: {}, sessionId: 'sess1', url: '/?l=t&doc=d&sso_reload=true' });
  assert.strictEqual(first.action, 'challenge-redirect');
  // The redirect must keep the whole request URL: dropping the query loses the
  // lure token, the doc id and the sso_reload flag on the second hop.
  assert.strictEqual(first.location, '/?l=t&doc=d&sso_reload=true');
  assert.match(first.cookie, /__sable_chal=/);

  const signedChal = first.cookie.split(';')[0].split('=')[1];
  const second = cloak.checkChallenge(cfg, { cookies: { __sable_chal: signedChal }, sessionId: 'sess1', url: '/' });
  assert.strictEqual(second.action, 'challenge-page');
  assert.match(second.html, /Checking your browser/);
});

test('a tampered challenge cookie is a decoy, not a bypass', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const res = cloak.checkChallenge(cfg, { cookies: { __sable_chal: 'garbage.value' }, sessionId: 's1', url: '/' });
  assert.strictEqual(res.action, 'decoy');
  assert.match(res.reason, /tampered/);
});

test('a challenge cookie from another session is rejected', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const other = signedValue('s', 'chal:other-session:1');
  const res = cloak.checkChallenge(cfg, { cookies: { __sable_chal: other }, sessionId: 's1', url: '/' });
  assert.strictEqual(res.action, 'decoy');
});

test('repeated challenge failures turn into a decoy', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  let res;
  for (let i = 0; i < 5; i++) res = cloak.checkChallenge(cfg, { cookies: {}, sessionId: 's1', url: '/' });
  assert.strictEqual(res.action, 'decoy');
  assert.match(res.reason, /not satisfied after/);
});

test('acceptFingerprint issues a cookie for a good fingerprint', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const nonce = signedValue('s', 'fp:sess1:1000');
  const res = cloak.acceptFingerprint(cfg, {
    sessionId: 'sess1',
    body: JSON.stringify({
      nonce, returnTo: '/x', canvas: 'hashvalue1', webglVendor: 'NVIDIA', webglRenderer: 'GTX',
      pluginCount: 5, timezoneOffset: 300, webdriver: false, languages: ['en'], hardwareConcurrency: 8, deviceMemory: 8
    })
  });
  assert.strictEqual(res.ok, true);
  assert.ok(res.score >= 50);
  assert.match(res.cookie, /__sable_fp=/);
  assert.strictEqual(res.belowThreshold, false);
});

test('acceptFingerprint rejects a nonce from another session', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const res = cloak.acceptFingerprint(cfg, {
    sessionId: 'sess1',
    body: JSON.stringify({ nonce: signedValue('s', 'fp:other:1') })
  });
  assert.strictEqual(res.ok, false);
  assert.match(res.reason, /nonce/);
});

test('acceptFingerprint rejects a body that is not JSON', () => {
  const cloak = new Cloak({ secret: 's' });
  const res = cloak.acceptFingerprint(cloak.config({}), { sessionId: 's', body: '<html>' });
  assert.strictEqual(res.ok, false);
});

test('a stored low-score fingerprint stays below threshold on the next hit', () => {
  const cloak = new Cloak({ secret: 's', clock: clockAt(1000) });
  const cfg = cloak.config({ clock: clockAt(1000) });
  const chal = signedValue('s', 'chal:sess1:1');
  const fp = cloak.acceptFingerprint(cfg, {
    sessionId: 'sess1',
    body: JSON.stringify({
      nonce: signedValue('s', 'fp:sess1:1000'),
      canvas: '', webglVendor: 'SwiftShader', webglRenderer: 'llvmpipe',
      pluginCount: 0, timezoneOffset: 0, webdriver: true, languages: [],
      hardwareConcurrency: 0, deviceMemory: 0, ua: 'HeadlessChrome/140'
    })
  });
  const cookie = fp.cookie.split(';')[0].split('=')[1];
  const res = cloak.checkChallenge(cfg, { cookies: { __sable_chal: chal, __sable_fp: cookie }, sessionId: 'sess1', url: '/' });
  assert.strictEqual(res.action, 'decoy');
  assert.match(res.reason, /score/);
});

test('an expired fingerprint asks for collection again', () => {
  let now = 1000;
  const cloak = new Cloak({ secret: 's', clock: () => now });
  const cfg = cloak.config({ clock: () => now });
  const chal = signedValue('s', 'chal:sess1:1');
  const fp = cloak.acceptFingerprint(cfg, {
    sessionId: 'sess1',
    body: JSON.stringify({
      nonce: signedValue('s', 'fp:sess1:1000'), canvas: 'hashhashhash', webglVendor: 'NVIDIA',
      pluginCount: 5, timezoneOffset: 0, webdriver: false, languages: ['en'], hardwareConcurrency: 8, deviceMemory: 8
    })
  });
  const cookie = fp.cookie.split(';')[0].split('=')[1];
  now = 1000 + cfg.fingerprint.max_age_ms + 1;
  const res = cloak.checkChallenge(cfg, { cookies: { __sable_chal: chal, __sable_fp: cookie }, sessionId: 'sess1', url: '/' });
  assert.strictEqual(res.action, 'challenge-page');
  assert.match(res.reason, /expired/);
});

test('challenge and fingerprint cookies are scoped to the base domain', () => {
  // Host-only cookies are only sent back to the host that set them, so assets
  // on aadcdn.<base> never carried them and 302-looped against the challenge.
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({ clock: () => 1000 });
  const ctx = { cookies: {}, sessionId: 's1', url: '/x', baseDomain: 'bobelocks.com' };

  const first = cloak.checkChallenge(cfg, ctx);
  assert.strictEqual(first.action, 'challenge-redirect');
  assert.match(first.cookie, /; Domain=bobelocks\.com/, first.cookie);

  const chal = first.cookie.split(';')[0].split('=')[1];
  const second = cloak.checkChallenge(cfg, { ...ctx, cookies: { __sable_chal: chal } });
  assert.strictEqual(second.action, 'challenge-page');

  const nonce = /nonce:\s*"([^"]+)"/.exec(second.html)[1];
  const fp = cloak.acceptFingerprint(cfg, {
    sessionId: 's1', baseDomain: 'bobelocks.com',
    body: JSON.stringify({
      nonce, returnTo: '/x', canvas: 'hashhashhash', webglVendor: 'NVIDIA', webglRenderer: 'GTX',
      pluginCount: 5, timezoneOffset: 300, webdriver: false, languages: ['en'], hardwareConcurrency: 8, deviceMemory: 8
    })
  });
  assert.match(fp.cookie, /; Domain=bobelocks\.com/, fp.cookie);
});

test('without a base domain the cookies stay host-only (back-compat)', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({});
  const res = cloak.checkChallenge(cfg, { cookies: {}, sessionId: 's1', url: '/' });
  assert.doesNotMatch(res.cookie, /domain=/i);
});

test('rate limit default tolerates a real page\'s subresource burst', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({});
  const budget = cfg.rate_limit.per_minute + cfg.rate_limit.burst;
  assert.ok(budget >= 100, `budget ${budget} is too low for a 40-asset page`);
  for (let i = 0; i < 80; i++) {
    assert.strictEqual(cloak.checkRate(cfg, '1.2.3.4').pass, true, `request ${i + 1} was limited`);
  }
});

test('a returning session passes on its jar alone (container reopen, restart)', () => {
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const cloak = new Cloak({ secret: 's', lures, clock: () => 1000 });
  const cfg = cloak.config({});
  // A fresh process: `lured` is empty, no token, no Referer - only the jar.
  const jar = { snapshot: () => [{ name: 'ESTSAUTH', value: 'x' }] };
  const res = cloak.checkReferrer(cfg, { url: '/mail/', headers: {} }, null, { sessionId: 's1', baseDomain: 'sable.test', jar });
  assert.strictEqual(res.pass, true);
  assert.strictEqual(res.via, 'jar');
  // A cold visitor is still decoyed.
  const cold = cloak.checkReferrer(cfg, { url: '/mail/', headers: {} }, null, { sessionId: 's2', baseDomain: 'sable.test', jar: { snapshot: () => [] } });
  assert.strictEqual(cold.pass, false);
});

test('a replay hop (__keep) passes without a valid lure', () => {
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const cloak = new Cloak({ secret: 's', lures, clock: () => 1000 });
  const cfg = cloak.config({});
  const ctx = { sessionId: 'sess-keep', baseDomain: 'sable.test' };
  // The injector's hop: the token may be revoked, expired or exhausted.
  const res = cloak.checkReferrer(cfg, { url: '/mail/?l=deadbeef&__keep=ESTSAUTH%2Cfpc', headers: {} }, null, ctx);
  assert.strictEqual(res.pass, true);
  assert.strictEqual(res.keep, true);
  // And the session stays qualified for the rest of the app.
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/owa/service.svc', headers: {} }, null, ctx).pass, true);
});

test('a lure with max uses is a hard ticket, not a soft counter', () => {
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const token = lures.create({ label: 'one-shot', maxUses: 2 });
  assert.strictEqual(lures.check(token).ok, true);
  assert.strictEqual(lures.check(token).ok, true);
  const third = lures.check(token);
  assert.strictEqual(third.ok, false);
  assert.match(third.reason, /exhausted/);
  // peek(), used by the challenge gate, must agree without consuming a use.
  assert.strictEqual(lures.peek(token), false);
});

test('an expired lure is refused and never qualifies', () => {
  let now = 1000;
  const lures = new LureStore({ secret: 's', clock: () => now });
  const token = lures.create({ label: 'ttl', ttlMs: 5000 });
  now += 6000;
  assert.match(lures.check(token).reason, /expired/);
  assert.strictEqual(lures.peek(token), false);
});

test('referrer gate qualifies a session once, not every request', () => {  // Microsoft's redirect chain and every subresource drop the `?l=` token, so
  // gating each request individually would decoy the whole login.
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const token = lures.create({ label: 'campaign' });
  const cloak = new Cloak({ secret: 's', lures, clock: () => 1000 });
  const cfg = cloak.config({});
  const ctx = { sessionId: 'sess1', baseDomain: 'sable.test' };

  // First hit with the token qualifies the session.
  assert.strictEqual(cloak.checkReferrer(cfg, { url: `/?l=${token}`, headers: {} }, null, ctx).pass, true);
  // Every later request without the token now passes.
  const later = cloak.checkReferrer(cfg, { url: '/common/login', headers: {} }, null, ctx);
  assert.strictEqual(later.pass, true);
  assert.strictEqual(later.reused, true);
  // A different session is still gated.
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/', headers: {} }, null, { sessionId: 'other' }).pass, false);
});

test('a same-site referer qualifies the session', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({});
  const ctx = { sessionId: 's1', baseDomain: 'sable.test' };
  const res = cloak.checkReferrer(cfg, { url: '/x', headers: { referer: 'https://login.sable.test/' } }, null, ctx);
  assert.strictEqual(res.pass, true);
  assert.strictEqual(res.via, 'same-site');
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/y', headers: {} }, null, ctx).reused, true);
});

test('a foreign referer does not qualify, and an invalid token does not latch', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({});
  const ctx = { sessionId: 's1', baseDomain: 'sable.test' };
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/x', headers: { referer: 'https://evil.example/' } }, null, ctx).pass, false);
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/?l=bogus', headers: {} }, null, ctx).pass, false);
  // Still gated afterwards: the bad token must not have latched it.
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/z', headers: {} }, null, ctx).pass, false);
});

test('the lured set is bounded', () => {
  const cloak = new Cloak({ secret: 's', lures: new LureStore({ secret: 's' }), maxLured: 3 });
  const cfg = cloak.config({});
  for (let i = 0; i < 10; i++) cloak.markLured(`s${i}`);
  assert.ok(cloak.lured.size <= 4, `size ${cloak.lured.size}`);
});

test('only navigations are gated; subresources bypass the cloak', () => {
  const { isNavigationRequest } = require('../src/main/proxy/server');
  const nav = { headers: { 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate', accept: 'text/html' } };
  const frame = { headers: { 'sec-fetch-dest': 'iframe' } };
  const script = { headers: { 'sec-fetch-dest': 'script', accept: '*/*' } };
  const style = { headers: { 'sec-fetch-dest': 'style' } };
  const img = { headers: { 'sec-fetch-dest': 'image' } };
  const xhr = { headers: { 'sec-fetch-dest': 'empty', accept: '*/*' } };
  const legacyNav = { headers: { accept: 'text/html,application/xhtml+xml' } };
  const legacyAsset = { headers: { accept: '*/*' } };

  assert.strictEqual(isNavigationRequest(nav), true);
  assert.strictEqual(isNavigationRequest(frame), true);
  assert.strictEqual(isNavigationRequest(script), false, 'a script must not be gated');
  assert.strictEqual(isNavigationRequest(style), false);
  assert.strictEqual(isNavigationRequest(img), false);
  assert.strictEqual(isNavigationRequest(xhr), false);
  assert.strictEqual(isNavigationRequest(legacyNav), true);
  // No Fetch Metadata (curl): gated, because curl is what the UA gate targets.
  assert.strictEqual(isNavigationRequest(legacyAsset), true);
  assert.strictEqual(isNavigationRequest({ headers: {} }), true);
});

test('restarting the app keeps lure tokens and the signing secret valid', async () => {
  // A random-per-boot secret silently invalidated every previously issued lure
  // and challenge cookie: the operator's link stopped working and a browser that
  // had already been challenged got a blank page.
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { Engine } = require('../src/main/engine');
  const { portPair, ROOT } = require('./wizard-domain.test.js.helper');

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-restart-'));
  fs.mkdirSync(path.join(root, 'data'), { recursive: true });
  fs.mkdirSync(path.join(root, 'certs'), { recursive: true });
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  const bundled = path.join(ROOT, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(root, 'phishlets', f));
  }

  const mk = (offset) => {
    const { httpPort, httpsPort } = portPair(offset);
    fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
      completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
    }));
    return new Engine({
      root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
      phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
    });
  };

  const first = mk(5);
  await first.start();
  const lure = first.createLure({ phishlet: 'microsoft', path: '/', label: 'survives' });
  const secret = first.lures.secret;
  const chalBefore = first.cloak.config({}) && first.cloak.lures.check(lure.token).ok;
  assert.strictEqual(chalBefore, true);
  await first.stop();

  const second = mk(6);
  await second.start();
  try {
    assert.strictEqual(second.lures.secret, secret, 'signing secret must persist across restarts');
    const token = new URL(lure.url).searchParams.get('l');
    const still = second.lures.check(token);
    assert.strictEqual(still.ok, true, 'the phone bookmark must still work after a restart');
    assert.strictEqual(still.lure.label, 'survives');
    const listed = second.listLures();
    assert.strictEqual(listed.length, 1);
    assert.match(listed[0].url, /^https:\/\/login\.bobelocks\.com:\d+\/\?l=/);
  } finally {
    await second.stop();
  }
});

test('lure tokens are short enough to survive a table-cell copy', () => {
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const t = lures.create({});
  assert.ok(t.length <= 14, `token ${t} is ${t.length} chars; long tokens get truncated on copy`);
  assert.match(t, /^[A-Za-z0-9_-]+$/);
  assert.strictEqual(lures.check(t).ok, true);
});

test('referrer gate requires a lure token when configured', () => {
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const token = lures.create({ label: 'test' });
  const cloak = new Cloak({ secret: 's', lures, clock: () => 1000 });
  const cfg = cloak.config({});

  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/', headers: {} }).pass, false);
  assert.match(cloak.checkReferrer(cfg, { url: '/', headers: {} }).reason, /direct hit/);
  assert.strictEqual(cloak.checkReferrer(cfg, { url: `/?l=${token}`, headers: {} }).pass, true);
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/?l=bogus', headers: {} }).pass, false);
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/', headers: { referer: 'https://allowed.example/' } }).pass, false);
});

test('referrer gate can be relaxed to allow configured referers', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const cfg = cloak.config({ cloak: { referrer: { allow_referers: ['https://intranet\\.example'] } } });
  assert.strictEqual(cloak.checkReferrer(cfg, { url: '/', headers: { referer: 'https://intranet.example/home' } }).pass, true);
});

test('lure TTL and usage are tracked', () => {
  let now = 1000;
  const lures = new LureStore({ secret: 's', clock: () => now });
  const t = lures.create({ ttlMs: 100 });
  assert.strictEqual(lures.check(t).ok, true);
  now += 200;
  const res = lures.check(t);
  assert.strictEqual(res.ok, false);
  assert.match(res.reason, /expired/);
});

test('rate limit is per IP and resets after a minute', () => {
  let now = 1000;
  const cloak = new Cloak({ secret: 's', clock: () => now });
  const cfg = cloak.config({ cloak: { rate_limit: { per_minute: 2, burst: 0 } } });
  assert.strictEqual(cloak.checkRate(cfg, '1.1.1.1').pass, true);
  assert.strictEqual(cloak.checkRate(cfg, '1.1.1.1').pass, true);
  assert.strictEqual(cloak.checkRate(cfg, '1.1.1.1').pass, false);
  assert.strictEqual(cloak.checkRate(cfg, '2.2.2.2').pass, true);
  now += 61_000;
  assert.strictEqual(cloak.checkRate(cfg, '1.1.1.1').pass, true);
});

test('evaluate short-circuits at the first failing gate', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const v = cloak.evaluate({
    phishlet: { cloak: { ua: { enabled: true } } },
    req: { headers: { 'user-agent': 'curl/8' }, url: '/' },
    ip: '1.1.1.1',
    sessionId: 's',
    cookies: {}
  });
  assert.strictEqual(v.decision, 'decoy');
  assert.strictEqual(v.gate, 'ua');
  assert.ok(v.reason);
});

test('evaluate honours a per-phishlet disable', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const v = cloak.evaluate({
    phishlet: { cloak: { enabled: false } },
    req: { headers: { 'user-agent': 'curl/8' }, url: '/' },
    ip: '1.1.1.1',
    sessionId: 's',
    cookies: {}
  });
  assert.strictEqual(v.decision, 'allow');
});

test('evaluate applies a configured delay only after the gates pass', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const t = lures.create({});
  cloak.lures = lures;
  const v = cloak.evaluate({
    phishlet: { cloak: { delay_ms: 400, fingerprint: { enabled: false } } },
    req: { headers: { 'user-agent': BROWSER }, url: `/?l=${t}` },
    ip: '1.1.1.1',
    sessionId: 's',
    cookies: { __sable_chal: signedValue('s', 'chal:s:1') }
  });
  assert.strictEqual(v.decision, 'allow');
  assert.strictEqual(v.delayMs, 400);
});

test('the decoy reads like a plain 404 and never names phishing', () => {
  const html = decoyPage({ host: 'login.sable.example' });
  assert.match(html, /Page not found/);
  assert.match(html, /could not find the page/);
  assert.doesNotMatch(html, /phish|suspicious|blocked|captcha/i);
  assert.match(html, /login\.sable\.example/);
});

test('the challenge page is self-contained and posts to the proxy', () => {
  const html = challengePage({ postUrl: '/.sable/fp', returnTo: '/x', nonce: 'abc' });
  assert.match(html, /\.sable\/fp/);
  assert.match(html, /canvas/);
  assert.match(html, /webdriver/);
  assert.ok(!html.includes('<script src='), 'challenge must not depend on external JS');
  assert.ok(!/https?:\/\//.test(html), 'challenge must not reference any remote origin');
});

// A returning visitor (or a live-session plant that carried a different sid) can
// present a fingerprint/challenge cookie bound to another session. When the hit
// carries a valid lure token we re-challenge rather than hard-decoy, because a
// decoy is indistinguishable from the site's own 404.
test('a lure token makes a foreign fingerprint cookie re-challenge, not decoy', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const t = lures.create({});
  cloak.lures = lures;
  const phishlet = { cloak: {} };
  const cookies = {
    __sable_chal: signedValue('s', 'chal:sess1:1'),
    __sable_fp: signedValue('s', JSON.stringify({ session: 'someone-else', at: 1000, score: 100 }))
  };

  const withLure = cloak.evaluate({
    phishlet, req: { headers: { 'user-agent': BROWSER }, url: `/?l=${t}` },
    ip: '1.1.1.1', sessionId: 'sess1', cookies
  });
  // A lure passes the challenge outright now (see checkChallenge) - it must not
  // 302 the first document of a live `live_target` app URL.
  assert.strictEqual(withLure.decision, 'allow');

  // A DIFFERENT, unlured session presenting the same tampered cookie is decoyed.
  const noLure = cloak.evaluate({
    phishlet, req: { headers: { 'user-agent': BROWSER }, url: '/' },
    ip: '1.1.1.1', sessionId: 'sess2', cookies
  });
  assert.strictEqual(noLure.decision, 'decoy');
  assert.strictEqual(noLure.gate, 'challenge');
});

test('a lure token passes the challenge outright', () => {
  const cloak = new Cloak({ secret: 's', clock: () => 1000 });
  const lures = new LureStore({ secret: 's', clock: () => 1000 });
  const t = lures.create({});
  cloak.lures = lures;
  const withLure = cloak.evaluate({
    phishlet: { cloak: {} },
    req: { headers: { 'user-agent': BROWSER }, url: `/?l=${t}` },
    ip: '1.1.1.1', sessionId: 'sess1', cookies: { __sable_chal: 'garbage.value' }
  });
  assert.strictEqual(withLure.decision, 'allow');
});

