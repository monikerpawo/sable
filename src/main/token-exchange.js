'use strict';

// Refresh token -> access token exchange.
//
// A cookie replay dies the moment the victim changes their password; a refresh
// token survives it, and can mint a fresh access token afterwards. That is the
// whole reason to capture one, and the reason to keep it out of the request log.
//
// Only a public client is needed: the Azure CLI app is pre-consented for the
// Office resource and carries no secret, so nothing has to be configured. A
// work/school jar wants `common`, a consumer one wants `consumers`; we try the
// caller's tenant first and then the other, because a jar's kind is not always
// known when the operator clicks.

const CLIENT = process.env.SABLE_TOKEN_CLIENT_ID || '04b07795-8ddb-461a-bbee-02f9e1bf7b46';
const SCOPE = 'https://outlook.office.com/.default offline_access openid profile';
const TENANTS = new Set(['common', 'consumers', 'organizations']);

const tokenUrl = (tenant) => `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`;

// AAD error descriptions carry the address and tenant; keep the message short
// enough to show in a toast and never echo the token itself.
function describe(payload) {
  const code = String((payload && payload.error) || 'exchange_failed');
  const text = String((payload && payload.error_description) || '');
  const aadsts = /AADSTS\d+/.exec(text);
  const detail = text.split('\n')[0].replace(/^AADSTS\d+:\s*/, '').slice(0, 160);
  return `${code}${aadsts ? ` ${aadsts[0]}` : ''}${detail ? `: ${detail}` : ''}`;
}

async function exchangeOnce(refreshToken, { tenant, scope, clientId, fetchImpl, timeoutMs }) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetchImpl(tokenUrl(tenant), {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: refreshToken,
        scope
      }).toString(),
      signal: ac.signal
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || !payload.access_token) {
      const err = new Error(describe(payload));
      err.status = res.status;
      err.payload = payload;
      throw err;
    }
    return payload;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Redeem a refresh token for an access token.
 * Returns the AAD payload plus the tenant that answered. A rotated refresh token
 * is returned when AAD issues one - callers must persist it, or the old one
 * silently expires out from under the session.
 */
async function exchange(refreshToken, opts = {}) {
  const token = String(refreshToken || '').trim();
  if (!token) throw new Error('refresh token required');
  const primary = TENANTS.has(String(opts.tenant || '')) ? String(opts.tenant) : 'common';
  const order = [primary, ...[...TENANTS].filter((t) => t !== primary)];
  const config = {
    scope: opts.scope || SCOPE,
    clientId: opts.clientId || CLIENT,
    fetchImpl: opts.fetchImpl || fetch,
    timeoutMs: Number(opts.timeoutMs) || 15000
  };
  let last = null;
  for (const tenant of order) {
    try {
      const payload = await exchangeOnce(token, { ...config, tenant });
      return {
        accessToken: payload.access_token,
        refreshToken: payload.refresh_token || '',
        expiresIn: Number(payload.expires_in) || 0,
        scope: payload.scope || config.scope,
        tokenType: payload.token_type || 'Bearer',
        tenant,
        at: Date.now()
      };
    } catch (err) {
      // A tenant mismatch and a dead token both surface as 400s and are hard to
      // tell apart, so try the remaining tenants; the winner, if any, is the
      // authority for this jar.
      last = err;
    }
  }
  throw last;
}

module.exports = { exchange, tokenUrl, SCOPE, CLIENT };
