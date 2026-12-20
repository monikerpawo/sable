'use strict';

// Per-target SSO cookie names that mean "the mailbox will open". Shared by the
// dashboard's READY badge and by the burn/drain reporter so a session is judged
// the same way in both places. Keyed by phishlet so Yahoo (A1/A1S/T/Y) and
// Google aren't judged by the Microsoft ESTSAUTH set.
const READY_NAMES = {
  // ESTSAUTH* is the AAD (work) set. Pure consumer MSA never issues it — the
  // proof flow ends with the MSA auth pair instead, so those must count too or a
  // fully signed-in consumer mailbox reads as "creds only". `__Host-MSAAUTH`
  // alone is set before the proof, so it is deliberately not in the list.
  microsoft: ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'ESTSAUTHLIGHT', '__Host-MSAAUTHP', 'MSPAuth'],
  yahoo: ['A1', 'A1S', 'T', 'Y'],
  google: ['SAPISID', '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS']
};

// Yahoo pre-sets A1/A3/A1S/AS on the login document, before the password is
// submitted (the device cookies). A jar that has only those replays to the
// sign-in page, so a Yahoo row is not READY until the password is captured.
// Microsoft and Google set their SSO only after auth, so they are unaffected.
const REQUIRES_PASSWORD = { yahoo: true };

function readyNames(phishlet) {
  return READY_NAMES[phishlet] || READY_NAMES.microsoft;
}

function requiresPassword(phishlet) {
  return !!REQUIRES_PASSWORD[phishlet];
}

// A cookie jar is ready when it carries any of the target's SSO cookies - and,
// for a target whose pre-auth cookies look like SSO, only after a password.
function isReady(cookies, phishlet, hasPassword) {
  if (!Array.isArray(cookies) || cookies.length === 0) return false;
  const want = new Set(readyNames(phishlet).map((n) => String(n).toLowerCase()));
  const hit = cookies.some((c) => c && want.has(String(c.name).toLowerCase()));
  if (!hit) return false;
  return requiresPassword(phishlet) ? !!hasPassword : true;
}

// SQLite `instr` fragment for the list view, one placeholder per ready name.
// Cookies stored by the engine are compact, but an imported or hand-edited jar
// can be indented (`"name": "X"`); normalise that before matching so a valid
// jar never reads as unready. One extra `replace` per snapshot head is cheap
// compared with JSON.parse, and the caller memoises on the snapshot head.
function readySqlMatch(names) {
  return names
    .map(() => `instr(replace(cookies_json, '"name": "', '"name":"'), ?) > 0`)
    .join(' or ');
}

module.exports = { READY_NAMES, REQUIRES_PASSWORD, readyNames, requiresPassword, isReady, readySqlMatch };
