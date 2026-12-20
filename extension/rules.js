'use strict';

// Session DNR rules for a replay tab. Kept in its own file so the rule shapes are
// unit-testable; background.js loads this with importScripts/manifest scripts.
// `var`, not `const`: Firefox may load this both from manifest `scripts` and
// through importScripts, and a re-run must not redeclare a lexical binding.
var AUTHORIZE = '^https://login\\.microsoftonline\\.com/';
var TENANTS = '(common|organizations|consumers)';

function rule(id, priority, tail, substitution, tabId) {
  return {
    id, priority,
    action: { type: 'redirect', redirect: { regexSubstitution: substitution } },
    condition: {
      regexFilter: AUTHORIZE + tail,
      resourceTypes: ['main_frame', 'sub_frame', 'xmlhttprequest', 'script', 'other'],
      tabIds: [tabId]
    }
  };
}

// Always drop `prompt=select_account` (a reused profile keeps other accounts'
// cookies, and the picker has nobody to click). Fold the tenant to the MSA-only
// `/consumers/` only for a consumer jar - a work jar keeps `organizations`, its
// ESTSAUTH is an AAD session. Priority: prompt edits (3) run before the fold (1).
function buildReplayRules(tabId, consumer) {
  const rules = [
    rule(102, 3, `${TENANTS}/(oauth2|v2\\.0)/(.*)([?&])prompt=select_account&(.*)$`,
      'https://login.microsoftonline.com/\\1/\\2/\\3\\4\\5', tabId),
    rule(103, 3, `${TENANTS}/(oauth2|v2\\.0)/(.*)([?&])prompt=select_account$`,
      'https://login.microsoftonline.com/\\1/\\2/\\3', tabId)
  ];
  if (consumer) {
    rules.push(rule(101, 1, '(?:common|organizations)/(oauth2|v2\\.0)/(.*)$',
      'https://login.microsoftonline.com/consumers/\\1/\\2', tabId));
  }
  return rules;
}

if (typeof module !== 'undefined') module.exports = { buildReplayRules };
