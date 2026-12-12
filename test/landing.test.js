'use strict';

// The landing must survive the fluent login page's self-reload. The reload is
// `/?l=<token>&sso_reload=true`; if that no longer counts as a landing the
// victim falls through to the upstream root and is dragged into the
// Office/Copilot authorize instead of the app the landing points at.

const test = require('node:test');
const assert = require('node:assert');
const { isRootLandingRequest, carrySsoReload, foldAuthorityTenant } = require('../src/main/proxy/server');

test('bare root and lure root are landings', () => {
  for (const u of ['/', '', '?', '/?l=abc', '/?l=abc&sso_reload=true', '/?foo=bar&l=xyz']) {
    assert.strictEqual(isRootLandingRequest(u), true, `expected landing for ${JSON.stringify(u)}`);
  }
});

test('a root without our lure param is not a landing', () => {
  for (const u of ['/?foo=bar', '/?sso_reload=true']) {
    assert.strictEqual(isRootLandingRequest(u), false, `expected non-landing for ${JSON.stringify(u)}`);
  }
});

test('non-root paths are never landings', () => {
  for (const u of ['/common/login', '/mail/', '/mail/?l=x', '/kmsi?l=x']) {
    assert.strictEqual(isRootLandingRequest(u), false, `expected non-landing for ${JSON.stringify(u)}`);
  }
});

test('the sso_reload flag survives the landing replacement', () => {
  const landing = '/common/oauth2/v2.0/authorize?client_id=x&kmsi=1';
  assert.strictEqual(
    carrySsoReload('/?l=tok&sso_reload=true', landing),
    `${landing}&sso_reload=true`
  );
  // No flag, or already present: unchanged.
  assert.strictEqual(carrySsoReload('/?l=tok', landing), landing);
  assert.strictEqual(carrySsoReload('/?l=tok&sso_reload=true', `${landing}&sso_reload=true`), `${landing}&sso_reload=true`);
});

test('authority tenant folds to common only for oauth2/v2.0 endpoints', () => {
  // folded: authorize / token / discovery
  assert.strictEqual(foldAuthorityTenant('/consumers/oauth2/v2.0/authorize'), '/common/oauth2/v2.0/authorize');
  assert.strictEqual(foldAuthorityTenant('/organizations/oauth2/v2.0/token'), '/common/oauth2/v2.0/token');
  assert.strictEqual(foldAuthorityTenant('/organizations/v2.0/.well-known/openid-configuration'), '/common/v2.0/.well-known/openid-configuration');
  // NOT folded: savestate is a real MSA endpoint that 404s as /common/savestate
  assert.strictEqual(foldAuthorityTenant('/consumers/savestate'), '/consumers/savestate');
  // already common / unrelated paths untouched
  assert.strictEqual(foldAuthorityTenant('/common/oauth2/v2.0/authorize'), '/common/oauth2/v2.0/authorize');
  assert.strictEqual(foldAuthorityTenant('/common/login'), '/common/login');
  assert.strictEqual(foldAuthorityTenant('/kmsi'), '/kmsi');
});
