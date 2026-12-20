'use strict';

// The DNR rules that keep a replay from parking on an account picker, and that
// route a consumer jar to the MSA-only authority. The browser applies one
// highest-priority match, then re-evaluates the redirect target, so the harness
// below does the same (bounded) before asserting.

const test = require('node:test');
const assert = require('node:assert');

const { buildReplayRules } = require('../extension/rules.js');

// Apply the rules the way the browser does: highest priority wins, one redirect,
// then re-evaluate the result.
function apply(rules, url) {
  const ordered = rules.slice().sort((a, b) => b.priority - a.priority);
  let cur = url;
  for (let hop = 0; hop < 4; hop++) {
    let hit = false;
    for (const r of ordered) {
      const m = new RegExp(r.condition.regexFilter).exec(cur);
      if (!m) continue;
      cur = r.action.redirect.regexSubstitution.replace(/\\(\d)/g, (all, n) => m[Number(n)] || '');
      hit = true;
      break;
    }
    if (!hit) break;
  }
  return cur;
}

const ORG = 'https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?client_id=id&scope=s&redirect_uri=r&prompt=select_account&nonce=n';

test('a consumer authorize folds to /consumers/ and loses select_account', () => {
  const out = new URL(apply(buildReplayRules(7, true), ORG));
  assert.strictEqual(out.pathname, '/consumers/oauth2/v2.0/authorize');
  assert.strictEqual(out.searchParams.get('prompt'), null);
  assert.strictEqual(out.searchParams.get('nonce'), 'n', 'other query parts survive');
  assert.strictEqual(out.searchParams.get('client_id'), 'id');
});

test('a work authorize keeps organizations but still loses select_account', () => {
  const out = new URL(apply(buildReplayRules(7, false), ORG));
  assert.strictEqual(out.pathname, '/organizations/oauth2/v2.0/authorize');
  assert.strictEqual(out.searchParams.get('prompt'), null);
});

test('a trailing select_account is removed with its separator', () => {
  const at = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=id&prompt=select_account';
  const out = apply(buildReplayRules(9, true), at);
  assert.strictEqual(new URL(out).searchParams.get('prompt'), null);
  assert.ok(!/[?&]$/.test(out), 'no dangling separator: ' + out);
  assert.strictEqual(new URL(out).searchParams.get('client_id'), 'id');
});

test('other prompt modes survive the drop', () => {
  const url = 'https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?a=1&prompt=none&b=2';
  assert.ok(apply(buildReplayRules(7, false), url).includes('prompt=none'));
  const both = 'https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?a=1&prompt=select_account%20login&b=2';
  assert.ok(apply(buildReplayRules(7, false), both).includes('login'), apply(buildReplayRules(7, false), both));
});

test('rules are scoped to the replay tab and never touch non-AAD URLs', () => {
  for (const r of buildReplayRules(42, true)) assert.deepStrictEqual(r.condition.tabIds, [42]);
  const yahoo = 'https://login.yahoo.com/config/login';
  assert.strictEqual(apply(buildReplayRules(7, true), yahoo), yahoo);
});
