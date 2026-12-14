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

function readyNames(phishlet) {
  return READY_NAMES[phishlet] || READY_NAMES.microsoft;
}

// A cookie jar is ready when it carries any of the target's SSO cookies.
function isReady(cookies, phishlet) {
  if (!Array.isArray(cookies) || cookies.length === 0) return false;
  const want = new Set(readyNames(phishlet).map((n) => String(n).toLowerCase()));
  return cookies.some((c) => c && want.has(String(c.name).toLowerCase()));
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

module.exports = { READY_NAMES, readyNames, isReady, readySqlMatch };
