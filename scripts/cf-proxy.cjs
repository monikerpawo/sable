'use strict';

// Put Cloudflare's proxy safely in front of the Sable origin, or take it back
// out. This only touches zone settings; the A records themselves are switched
// by `cf-setup.cjs --proxied` / `--grey`.
//
//   node scripts/cf-proxy.cjs on     # Full(strict) + Total TLS + rewriter-safe
//   node scripts/cf-proxy.cjs off    # undo the proxy-only bits
//   node scripts/cf-proxy.cjs status # show what is set now
//
// Defaults are chosen for this engine, not for a generic site:
//   Full (strict)          the origin has a real cert; "Flexible" would loop on
//                          the origin's http->https 301.
//   Rocket Loader OFF      it rewrites <script> tags behind the parse5 rewriter.
//   Email Obfuscation OFF  it rewrites addresses/HTML that inject_js may touch.
//   Auto Minify OFF        ditto; keep the byte-for-byte page the IdP served.
//   Bot Fight Mode ON      crawlers get challenged at the edge instead of a 404
//                          decoy from the origin, so the origin stays anonymous.
//   Security level Medium  challenges obvious scanners, leaves real victims alone.
//   Total TLS ON           Universal SSL is single-level; the phish hosts are
//                          deeper, so every host needs its own edge certificate
//                          (requires Advanced Certificate Manager, $10/mo).
//
// Token scopes needed: Zone:Read, Zone Settings:Edit, SSL and Certificates:Edit,
// Zone WAF:Edit. `cf-setup.cjs` only needs DNS:Edit - use one broader token.

const fs = require('fs');
const path = require('path');
const { Cloudflare, apiRequest } = require('../src/main/certs/cloudflare');
const { phishHosts } = require('../src/main/certs/phish-hosts');
const { dataDir, certDir } = require('../src/main/paths');

const SETUP = path.join(dataDir(), 'setup.json');
const REPO = path.join(__dirname, '..');

const SETTINGS = {
  ssl: 'strict',
  always_use_https: 'on',
  automatic_https_rewrites: 'on',
  rocket_loader: 'off',
  email_obfuscation: 'off',
  server_side_exclude: 'on',
  hotlink_protection: 'off',
  brotli: 'on',
  security_level: 'medium',
  browser_check: 'on',
  bot_fight_mode: 'on',
  minify: { css: 'off', html: 'off', js: 'off' }
};

const mode = (process.argv[2] || 'status').toLowerCase();
if (!['on', 'off', 'status'].includes(mode)) {
  console.error('usage: node scripts/cf-proxy.cjs [on|off|status]');
  process.exit(1);
}

(async () => {
  const setup = fs.existsSync(SETUP) ? JSON.parse(fs.readFileSync(SETUP, 'utf8')) : {};
  const token = process.env.CF_API_TOKEN || setup.cfToken;
  const zone = process.env.CF_ZONE || setup.cfZone || setup.baseDomain;
  if (!token || !zone) { console.error('need cfToken + cfZone in setup.json (or CF_API_TOKEN/CF_ZONE)'); process.exit(1); }

  const cf = new Cloudflare({ token, zone });
  const zid = await cf.zoneId();

  const get = async (s) => {
    try { return (await apiRequest('GET', `/zones/${zid}/settings/${s}`, token)).result.value; }
    catch (err) { return `ERR (${err.message})`; }
  };
  const put = async (s, value) => {
    try {
      await apiRequest('PATCH', `/zones/${zid}/settings/${s}`, token, { value });
      return 'ok';
    } catch (err) { return `ERR (${err.message})`; }
  };

  if (mode === 'status') {
    for (const s of Object.keys(SETTINGS)) console.log(`${s} = ${JSON.stringify(await get(s))}`);
    console.log(`total_tls = ${JSON.stringify(await totalTls(zid, token, 'GET').catch((e) => e.message))}`);
    return;
  }

  if (mode === 'on') {
    for (const [s, value] of Object.entries(SETTINGS)) {
      const r = await put(s, value);
      console.log(`${r === 'ok' ? 'set ' : 'FAIL'} ${s} -> ${JSON.stringify(value)}${r === 'ok' ? '' : ' ' + r}`);
    }
    const tt = await totalTls(zid, token, 'PATCH', { enabled: true, ca: 'lets_encrypt' });
    console.log(tt.ok
      ? 'set  Total TLS -> on (lets_encrypt)'
      : `FAIL Total TLS -> ${tt.error}\n     Advanced Certificate Manager is required ($10/mo, zone-scoped): https://dash.cloudflare.com/?to=/:account/${zone}/ssl-tls/edge-certificates`);
    await coverage(zid, token, zone);
    return;
  }

  // off: the rewriter-safe settings are harmless in grey mode too, so only turn
  // proxy-only behaviour back off.
  for (const [s, value] of Object.entries({ bot_fight_mode: 'off', always_use_https: 'off' })) {
    const r = await put(s, value);
    console.log(`${r === 'ok' ? 'set ' : 'FAIL'} ${s} -> ${JSON.stringify(value)}${r === 'ok' ? '' : ' ' + r}`);
  }
  const tt = await totalTls(zid, token, 'PATCH', { enabled: false });
  console.log(tt.ok ? 'set  Total TLS -> off' : `skip Total TLS (${tt.error})`);
  console.log('remember: node scripts/cf-setup.cjs --grey  (flip the records back)');
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });

async function totalTls(zid, token, method, body) {
  try {
    const r = await apiRequest(method, `/zones/${zid}/acm/total_tls`, token, method === 'PATCH' ? body : undefined);
    return { ok: true, value: r && r.result };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// A proxied deep host without a certificate is an ERR_SSL_VERSION_OR_CIPHER_
// MISMATCH wall for every victim. Check each phish host at the edge and report
// the ones the edge does not cover yet.
async function coverage(zid, token, zone) {
  const hosts = phishHosts({ phishletDir: path.join(REPO, 'phishlets'), certDir: certDir(), baseDomain: zone, dataDir: dataDir() });
  const packs = (await apiRequest('GET', `/zones/${zid}/ssl/certificate_packs?status=all`, token).catch(() => ({ result: [] }))).result || [];
  const covered = new Set();
  for (const p of packs) for (const h of (p.hosts || [])) covered.add(String(h).toLowerCase());
  const missing = hosts.filter((h) => !coveredBy(h, covered));
  console.log(`\nedge certificates: ${hosts.length - missing.length}/${hosts.length} hostnames covered`);
  if (missing.length) {
    console.log('not covered yet (Total TLS issues these shortly once ACM is active):');
    for (const h of missing) console.log(`  - ${h}`);
  }
  console.log('re-run `status` in a minute, or watch SSL/TLS -> Edge Certificates in the dashboard.');
}

// A wildcard certificate covers exactly one label, so `*.example.com` hides
// `login.example.com` but not `login.deep.example.com`.
function coveredBy(host, covered) {
  if (covered.has(host)) return true;
  const i = host.indexOf('.');
  return i > 0 && covered.has(`*.${host.slice(i + 1)}`);
}
