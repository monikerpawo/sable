'use strict';

// Session quality warnings.
//
// A captured password and an ESTSAUTH cookie is not the same trophy as a
// Primary Refresh Token. A session with a PRT can mint access tokens for every
// resource the user can reach; a session without one is stuck with whatever
// cookie the browser was holding and dies at the first real token exchange.
// Likewise, a device-bound session satisfies Conditional Access "device must be
// compliant" rules, and a non-device-bound one is challenged for MFA.
//
// Operators cannot be expected to know which cookie is which, so the detail
// pane says it in words. The checks are name-based against the jar snapshot and
// the capture rows, and every indicator list is per-target so adding a new IdP
// is a data edit.

const INDICATORS = {
  microsoft: {
    label: 'Microsoft 365',
    // Primary Refresh Token, in each of the shapes AAD hands it over.
    prt: [
      'x-ms-RefreshTokenCredential',
      'RefreshToken',
      'rtFa',
      'FedAuth',
      'refresh_token'
    ],
    // Proof the session is tied to a device (joined/registered) rather than
    // being a plain cloud session.
    deviceBound: [
      'x-ms-DeviceCredential',
      'device_id',
      'deviceId',
      'ESTSAUTO',
      'PKeyAuth'
    ],
    // Persistence: without this the stolen session dies when the browser closes.
    persistent: ['ESTSAUTHPERSISTENT'],
    // A real PRT cookie is a URL-encoded blob several hundred characters long.
    // Both heuristics are Microsoft-only: SAPISID and Yahoo's A1 are short and
    // are not URL-encoded, so applying these there would always fire.
    prtMinLength: 200,
    prtExpectUrlEncoded: true
  },
  google: {
    label: 'Google Workspace',
    // Google has no PRT; the long-lived artefacts are the SAPISID/PSID family.
    prt: ['SAPISID', '__Secure-1PSID', '__Secure-3PSID', 'LSID'],
    deviceBound: ['__Secure-1PSIDTS', '__Secure-3PSIDTS', 'ACCOUNT_CHOOSER'],
    persistent: ['__Secure-1PSID', 'NID'],
    prtMinLength: 0,
    prtExpectUrlEncoded: false
  },
  yahoo: {
    label: 'Yahoo Mail',
    prt: ['A1', 'A1S', 'T'],
    deviceBound: ['Y'],
    persistent: ['A1'],
    prtMinLength: 0,
    prtExpectUrlEncoded: false
  }
};

function normalise(set) {
  return new Set([...set].map((s) => String(s).toLowerCase()));
}

// Collect every name a session has produced: cookie names from the snapshot
// plus every capture row. Both matter — a value may have been captured as a
// body field rather than a cookie on some flows.
function observedNames(session, cookies) {
  const names = new Set();
  for (const c of cookies || []) if (c && c.name) names.add(c.name);
  for (const c of (session && session.captures) || []) if (c && c.name) names.add(c.name);
  return names;
}

function findMissing(presentLower, candidates) {
  const missing = [];
  for (const candidate of candidates) {
    if (!presentLower.has(String(candidate).toLowerCase())) missing.push(candidate);
  }
  return missing;
}

// Returns an array of warnings. Empty array = nothing to say, which is the
// common case for a clean capture.
function sessionWarnings(session, cookies) {
  if (!session) return [];
  const spec = INDICATORS[session.phishlet];
  if (!spec) return [];

  const names = observedNames(session, cookies);
  const present = normalise(names);
  const warnings = [];

  const missingPrt = findMissing(present, spec.prt);
  if (missingPrt.length === spec.prt.length) {
    warnings.push({
      code: 'no-prt',
      level: 'warn',
      title: `No primary refresh token for ${spec.label}`,
      detail:
        `None of ${spec.prt.join(', ')} are present. The session cannot mint access ` +
        'tokens for other resources on its own, so anything beyond the captured app ' +
        'needs the original browser.',
      missing: missingPrt
    });
  }

  const missingDevice = findMissing(present, spec.deviceBound);
  if (missingDevice.length === spec.deviceBound.length) {
    warnings.push({
      code: 'no-device-binding',
      level: 'warn',
      title: 'Session is not device-bound',
      detail:
        `None of ${spec.deviceBound.join(', ')} are present, so this looks like a plain ` +
        'cloud session. A Conditional Access rule requiring a compliant or hybrid-joined ' +
        'device will not be satisfied by it and will prompt for MFA.',
      missing: missingDevice
    });
  }

  const missingPersistent = findMissing(present, spec.persistent);
  if (missingPersistent.length === spec.persistent.length) {
    warnings.push({
      code: 'no-persistence',
      level: 'info',
      title: 'Session is not persistent',
      detail:
        `${spec.persistent.join(', ')} missing, so the session ends when the victim's ` +
        'browser closes rather than surviving a restart.',
      missing: missingPersistent
    });
  }

  // A PRT that arrived but is unreadable is worth calling out separately: the
  // cookie is URL-encoded JSON and some flows hand over a truncated copy. Only
  // meaningful for targets that declare the heuristics.
  const prtName = spec.prt[0];
  const prtCookie = (cookies || []).find((c) => c && c.name === prtName);
  if (prtCookie && prtCookie.value && (spec.prtMinLength || spec.prtExpectUrlEncoded)) {
    if (spec.prtMinLength && prtCookie.value.length < spec.prtMinLength) {
      warnings.push({
        code: 'prt-truncated',
        level: 'warn',
        title: `${prtName} looks truncated`,
        detail: `Only ${prtCookie.value.length} characters. A full ${prtName} is usually several hundred.`,
        missing: []
      });
    }
    if (spec.prtExpectUrlEncoded && !/%[0-9a-f]{2}/i.test(prtCookie.value)) {
      warnings.push({
        code: 'prt-unencoded',
        level: 'info',
        title: `${prtName} is not URL-encoded`,
        detail: 'Cross-resource replay usually expects the URL-encoded form of this cookie.',
        missing: []
      });
    }
  }

  return warnings;
}

function indicatorsFor(phishlet) {
  // A `-personal` clone is the same IdP with a different realm entry point.
  return INDICATORS[String(phishlet || '').replace(/-personal$/, '')] || null;
}

module.exports = { sessionWarnings, indicatorsFor, INDICATORS };
