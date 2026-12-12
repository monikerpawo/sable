'use strict';

// Classify an AAD multi-factor page so callers can react without hard-coding
// Microsoft markup in three places. Pure on purpose: the proxy, the drill and
// the tests all share the same definitions.

const PUSH = /approve (?:a )?(?:sign-in|request)|open (?:your )?authenticator|enter the number shown|match the number|number matching/i;
const PASSKEY = /face,? fingerprint,? pin or security key|use (?:a )?(?:security key|passkey)|sign in with (?:a )?(?:security key|passkey)|your device will open a security window/i;
const CODE = /use a verification code|enter (?:the |your )?(?:code|verification code)|get a verification code/i;
const METHODS = /choose a verification method|sign in another way|other ways to sign in|verify your identity|more information required/i;

function classifyMfa({ text = '', hasCodeInput = false, hasApproveButton = false } = {}) {
  if (hasCodeInput) return 'code';
  const t = String(text);
  if (PUSH.test(t) || hasApproveButton) return 'push';
  if (PASSKEY.test(t)) return 'passkey';
  if (CODE.test(t)) return 'code-choice';
  if (METHODS.test(t)) return 'methods';
  return null;
}

module.exports = { classifyMfa };
