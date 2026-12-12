'use strict';

// Which failed upstream requests may be re-sent once. Only used for POSTs that
// render a page or perform an idempotent check; the body is buffered by the
// caller, so a retry re-sends exactly the same bytes.
//
// MSA's consumer branch answers bare 400 "something is temporarily wrong with
// this site" on the confirm render, and its edge 5xx's on password/KMSI/token
// legs. A victim cannot retry those from the error page, so the proxy does.
// Status 0 means a transport error (reset/timeout/DNS) rather than a response.

const RETRY = [
  { path: /^\/identity\/confirm\b/, statuses: [400, 500, 502, 503, 504] },
  { path: /^\/API\/Proofs\//, statuses: [500, 502, 503, 504] },
  { path: /^\/ppsecure\/post\.srf\b/, statuses: [500, 502, 503, 504] },
  { path: /^\/checkpassword\.srf\b/, statuses: [500, 502, 503, 504] },
  { path: /^\/kmsi(?:\/|\?|$)/, statuses: [500, 502, 503, 504] },
  { path: /\/oauth20_token(?:\.srf)?(?:\/|\?|$)/, statuses: [500, 502, 503, 504] },
  { path: /\/oauth2\/v2\.0\/token(?:\/|\?|$)/, statuses: [500, 502, 503, 504] },
  { path: /^\/common\/(?:login|GetCredentialType)\b/, statuses: [500, 502, 503, 504] },
  // AAD multi-factor (SAS). Only 5xx so an approval push is not sent twice.
  { path: /^\/common\/SAS\//, statuses: [500, 502, 503, 504] }
];

function isRetryablePost(method, path, status) {
  if (String(method || '').toUpperCase() !== 'POST') return false;
  const p = String(path || '');
  const code = Number(status) || 0;
  for (const rule of RETRY) {
    if (rule.path.test(p) && (code === 0 || rule.statuses.includes(code))) return true;
  }
  return false;
}

module.exports = { isRetryablePost, RETRY };
