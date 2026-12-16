'use strict';

// Onboarding wizard: domain + Cloudflare token -> live, idempotent.
//
//   SABLE_DOMAIN=phish.example.com SABLE_CF_TOKEN=cfut_... node scripts/onboard.cjs
//   (or: node scripts/onboard.cjs <domain> <token>)
//
// Dashboard credentials are optional and, if omitted, are generated once and
// kept: pass --admin-user/--admin-pass (or SABLE_ADMIN_USER/SABLE_ADMIN_PASS) to
// choose your own. `serve.cjs` also reads those env vars directly, so they can
// be set later in `.env` without re-onboarding.
//
// What it does, in order:
//   1. validates the token and finds the zone
//   2. reconciles DNS: apex + wildcard A -> this box (DNS-only), pruning junk
//   3. waits for the zone to be active + publicly resolvable
//   4. writes setup.json
//   5. issues a production Let's Encrypt wildcard (*.apex else *.*.apex via SANs)
//
// Safe to re-run: DNS is idempotent, a fresh cert just replaces the old one.

const fs = require('fs');
const path = require('path');
const https = require('https');
const { Cloudflare, apiRequest } = require('../src/main/certs/cloudflare');
const { phishHosts } = require('../src/main/certs/phish-hosts');
const { Engine } = require('../src/main/engine');
const { prettify } = require('../src/main/proxy/cloak');
const { dataDir, certDir } = require('../src/main/paths');

const PROCESS_ARGS = process.argv.slice(2);
const DOMAIN = (PROCESS_ARGS[0] || (process.env.AITM_DOMAIN || process.env.SABLE_DOMAIN) || '').trim().toLowerCase();
const TOKEN = (PROCESS_ARGS[1] && !PROCESS_ARGS[1].startsWith('--') ? PROCESS_ARGS[1] : (process.env.AITM_CF_TOKEN || process.env.SABLE_CF_TOKEN) || '').trim();

function flag(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 ? process.argv[i + 1] : undefined;
}
// Optional chosen dashboard credentials (flag > env). Blank falls back to the
// existing setup.json value, then to 'admin' + a generated password.
const ADMIN_USER_ARG = String(flag('admin-user') || (process.env.AITM_ADMIN_USER || process.env.SABLE_ADMIN_USER) || '').trim();
const ADMIN_PASS_ARG = flag('admin-pass') || (process.env.AITM_ADMIN_PASS || process.env.SABLE_ADMIN_PASS) || '';

function die(msg) { console.error(`\nâœ– ${msg}\n`); process.exit(1); }
if (!DOMAIN) die('no domain (set SABLE_DOMAIN or pass arg 1)');
if (!TOKEN) die('no Cloudflare token (set SABLE_CF_TOKEN or pass arg 2)');
if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(DOMAIN)) die(`"${DOMAIN}" does not look like a domain`);

function httpsJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { timeout: 15000 }, (res) => {
      let d = ''; res.on('data', (c) => { d += c; });
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  fs.mkdirSync(dataDir(), { recursive: true });
  console.log(`\nSable onboarder\n  domain : ${DOMAIN}\n  data   : ${dataDir()}\n`);

  // --- 1. public IP + zone -------------------------------------------------
  let ip = ((process.env.AITM_IP || process.env.SABLE_IP) || '').trim();
  if (!ip) ip = (await httpsJson('https://api.ipify.org?format=json')).ip;
  console.log(`  public ip: ${ip}`);

  const cf = new Cloudflare({ token: TOKEN, zone: DOMAIN, log: (t, d) => console.log(`  [${t}] ${d.message}`) });
  const zid = await cf.zoneId().catch(() => die(
    `Cloudflare token can't see zone "${DOMAIN}".\n  Add the site in Cloudflare, then point the registrar NS at the assigned pair.`));
  console.log('  âœ“ zone found');

  // --- 2. reconcile DNS ----------------------------------------------------
  // Proxy mode (`SABLE_CF_PROXIED=1` / `--proxied`) creates one record per phish
  // host so Total TLS can certify the deep names; grey mode keeps just the pair.
  const proxied = PROCESS_ARGS.includes('--grey') ? false
    : PROCESS_ARGS.includes('--proxied') ? true
      : (process.env.AITM_CF_PROXIED || process.env.SABLE_CF_PROXIED) ? (process.env.AITM_CF_PROXIED || process.env.SABLE_CF_PROXIED) !== '0' : false;
  const hosts = proxied ? phishHosts({
    phishletDir: path.resolve(__dirname, '..', 'phishlets'),
    certDir: certDir(),
    baseDomain: DOMAIN,
    dataDir: dataDir()
  }) : [];
  const desired = [...new Set([DOMAIN, `*.${DOMAIN}`, ...hosts])];
  const all = await cf.listARecords();
  const kept = new Map();
  for (const rec of all) {
    if (rec.name === `www.${DOMAIN}`) { await cf.deleteRecord(rec.id); console.log('  - del www (covered by *)'); continue; }
    if (!desired.includes(rec.name)) continue;
    const good = rec.content === ip && rec.proxied === proxied && !kept.has(rec.name);
    if (good) { kept.set(rec.name, rec.id); continue; }
    await cf.deleteRecord(rec.id);
    console.log(`  - del stale ${rec.name} -> ${rec.content}${rec.proxied ? ' (proxied)' : ''}`);
  }
  for (const name of desired) {
    const r = await cf.upsertA(name, ip, proxied);
    console.log(`  âœ“ A ${name} -> ${ip} (${proxied ? 'proxied' : 'dns-only'}${r && r.unchanged ? ', unchanged' : ''})`);
  }

  const ns = await cf.nameservers().catch(() => []);

  // --- 3. wait for activation + propagation --------------------------------
  process.stdout.write('  waiting for NS delegation');
  for (let i = 0; i < 60; i++) {
    const z = (await apiRequest('GET', `/zones/${zid}`, TOKEN)).result;
    if (z && z.status === 'active') break;
    process.stdout.write('.');
    await sleep(5000);
  }
  console.log(' âœ“');
  if (ns.length) console.log(`  registrar NS must be: ${ns.join(', ')}`);

  const cfNs = (h) => h.endsWith('.ns.cloudflare.com');
  for (let i = 0; i < 60; i++) {
    try {
      const r = await httpsJson(`https://dns.google/resolve?name=${encodeURIComponent(DOMAIN)}&type=NS`);
      const hosts = (r.Answer || []).map((a) => String(a.data).replace(/\.$/, ''));
      const a = await httpsJson(`https://dns.google/resolve?name=${encodeURIComponent(DOMAIN)}&type=A`);
      const addr = (a.Answer || []).map((x) => x.data);
      if (hosts.length && hosts.every(cfNs) && addr.includes(ip)) { console.log('  âœ“ DNS live on Cloudflare'); break; }
    } catch (e) { /* retry */ }
    if (i === 0) process.stdout.write('  waiting for public DNS');
    process.stdout.write('.');
    await sleep(10000);
    if (i === 59) console.log('\n  ! DNS not fully propagated yet â€” cert may retry');
  }
  console.log('');

  // --- 4. setup.json -------------------------------------------------------
  const crypto = require('crypto');
  const setupFile = path.join(dataDir(), 'setup.json');
  const setup = fs.existsSync(setupFile) ? JSON.parse(fs.readFileSync(setupFile, 'utf8')) : {};
  Object.assign(setup, {
    completed: true,
    baseDomain: DOMAIN,
    httpPort: 80,
    httpsPort: 443,
    livePort: 8443,
    certMode: 'acme',
    acmeChallenge: 'dns-01',
    acmeStaging: false,
    acmeEmail: setup.acmeEmail || '',
    cfToken: TOKEN,
    cfZone: DOMAIN,
    cfProxied: proxied,
    // Dashboard credentials (used when served over the proxy at admin.<domain>).
    adminUser: ADMIN_USER_ARG || setup.adminUser || 'admin',
    adminPass: ADMIN_PASS_ARG || setup.adminPass || crypto.randomBytes(9).toString('base64url'),
    // Plausible cover site served to scanners / bare visits (reputation).
    cover: setup.cover || { enabled: true, org: prettify(DOMAIN), tagline: 'Sign in to your account' },
    turnstile: {
      siteKey: (process.env.AITM_TURNSTILE_SITEKEY || process.env.SABLE_TURNSTILE_SITEKEY) || (setup.turnstile && setup.turnstile.siteKey) || '',
      secret: (process.env.AITM_TURNSTILE_SECRET || process.env.SABLE_TURNSTILE_SECRET) || (setup.turnstile && setup.turnstile.secret) || ''
    }
  });
  fs.writeFileSync(setupFile, JSON.stringify(setup, null, 2));
  console.log(`  âœ“ wrote ${setupFile}`);

  // --- 5. cert -------------------------------------------------------------
  const engine = new Engine({
    root: path.resolve(__dirname, '..'),
    dataDir: dataDir(),
    certDir: certDir(),
    phishletDir: path.resolve(__dirname, '..', 'phishlets'),
    baseDomain: DOMAIN,
    httpPort: 9080,
    httpsPort: 9443,
    // Ephemeral: the running service already holds 8443/443/80 on the host.
    livePort: 0,
    openExternal: async () => {},
    safeStorage: null
  });
  engine.on('log', (e) => { if (/acme|txt-visible|cert/i.test(e.type || '')) console.log(`  [${e.type}] ${e.stage || e.message || ''}`); });
  await engine.start();
  console.log('  issuing Let\'s Encrypt wildcard (dns-01)â€¦');
  const cert = await engine.issueCert({ domain: DOMAIN, challenge: 'dns-01', staging: false });
  const leaf = engine.certReport().find((c) => c.domain === DOMAIN);
  await engine.stop();

  console.log(`\nâœ” LIVE:  https://${DOMAIN}/`);
  console.log(`  cert expires: ${leaf ? leaf.notAfter.slice(0, 10) : '?'} (auto-renews)`);
  console.log(`  SANs: ${(cert.names || []).join(', ')}`);
  console.log(`\n  dashboard: https://admin.${DOMAIN}/   (user ${setup.adminUser || 'admin'} / pass ${setup.adminPass || '(none)'})`);
  console.log(`  next: start the service, then mint a lure:`);
  console.log(`    docker compose up -d`);
  console.log(`    ssh -L 8787:127.0.0.1:8787 root@<this-host>   # dashboard`);
  console.log(`    open http://localhost:8787  ->  "New lure"\n`);
})().catch((err) => die(err.stack || err.message));
