// The engine's control endpoints are served under `/.sable/*`. A rebranded
// install emits `/.aitm/*` from inject_js instead (phishlets/google.yaml), so
// the alias must fold onto the canonical prefix or the beacons are proxied to
// the IdP and silently lost (200 from Google, never recorded).
const test = require('node:test');
const assert = require('node:assert');
const { internalUrl } = require('../src/main/proxy/server');

test('the AitM control prefix folds onto the engine prefix', () => {
  for (const p of ['beacon', 'botguard', 'fp', 'resync', 'reset', 'cover', 'ts', 'doc']) {
    assert.strictEqual(internalUrl(`/.aitm/${p}`), `/.sable/${p}`);
  }
});

test('a query string survives the fold', () => {
  assert.strictEqual(internalUrl('/.aitm/reset?cookies=1&to=%2Fmail%2F'), '/.sable/reset?cookies=1&to=%2Fmail%2F');
});

test('the canonical prefix and upstream paths are untouched', () => {
  assert.strictEqual(internalUrl('/.sable/beacon'), '/.sable/beacon');
  assert.strictEqual(internalUrl('/common/oauth2/v2.0/authorize?x=1'), '/common/oauth2/v2.0/authorize?x=1');
  assert.strictEqual(internalUrl('/.aitm'), '/.aitm');
  assert.strictEqual(internalUrl(''), '/');
  assert.strictEqual(internalUrl(undefined), '/');
});
