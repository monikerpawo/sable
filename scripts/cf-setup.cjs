'use strict';

// One-shot Cloudflare setup for the Sable lab.
//
//   1. add A records for the apex and *.apex (plus, in proxy mode, one record
//      per phish host) -> this box's public IP, and
//   2. store the API token + zone in setup.json so the app can issue a DNS-01
//      wildcard later.
//
// Usage:
//   node scripts/cf-setup.cjs <api-token> [apex] [public-ip] [--proxied|--grey]
// or set CF_API_TOKEN (and optionally CF_ZONE / CF_IP / SABLE_CF_PROXIED=1).
//
// Proxy modes:
//   --grey     (default) traffic goes straight to the origin. Origin IP is
//              public and accumulates prober reputation directly.
//   --proxied  Cloudflare terminates TLS; crawlers and scanners only ever see
//              Cloudflare ranges. One record per phish host is created so Total
//              TLS can certify the deep names (see scripts/cf-proxy.cjs).
//
// The token needs: Zone -> DNS -> Edit (plus Zone -> Zone -> Read to resolve the
// zone id). `cf-proxy.cjs` needs Zone Settings/SSL, so use one token with those
// scopes too if you plan to run it. Create the site in Cloudflare first so NS
// are assigned, point the registrar's nameservers at those NS, then run this.

const fs = require('fs');
const https = require('https');
const path = require('path');
const { Cloudflare } = require('../src/main/certs/cloudflare');
const { phishHosts } = require('../src/main/certs/phish-hosts');
const { dataDir } = require('../src/main/paths');

const SETUP = path.join(dataDir(), 'setup.json');
const REPO = path.join(__dirname, '..');

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { timeout: 15000 }, (res) => {
      const ch = []; res.on('data', (c) => ch.push(c));
      res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(ch).toString('utf8'))); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}
const httpGetText = (url) => new Promise((resolve, reject) => {
  https.get(url, { timeout: 15000 }, (res) => {
    const ch = [];
    res.on('data', (c) => ch.push(c));
    res.on('end', () => resolve(Buffer.concat(ch).toString('utf8').trim()));
  }).on('error', reject);
});

(async () => {
  const setup = fs.existsSync(SETUP) ? JSON.parse(fs.readFileSync(SETUP, 'utf8')) : {};
  const args = process.argv.slice(2);
  const flag = (n) => args.includes(`--${n}`);
  const positional = args.filter((a) => !a.startsWith('--'));
  const token = positional[0] || process.env.CF_API_TOKEN || setup.cfToken;
  const zone = positional[1] || process.env.CF_ZONE || setup.cfZone || setup.baseDomain;
  if (!token) { console.error('no token: pass it as arg or set CF_API_TOKEN'); process.exit(1); }
  if (!zone) { console.error('no zone: pass apex as arg 2 or set it in setup.json baseDomain'); process.exit(1); }

  const proxied = flag('grey') ? false
    : flag('proxied') ? true
      : process.env.SABLE_CF_PROXIED ? process.env.SABLE_CF_PROXIED !== '0'
        : setup.cfProxied === true;

  let ip = positional[2] || process.env.CF_IP;
  if (!ip) { try { ip = await httpGetText('https://api.ipify.org'); } catch (e) { /* try alt */ } }
  if (!ip) { try { ip = (await httpGetJson('https://api.ipify.org?format=json')).ip; } catch (e) { /* */ } }
  if (!ip) { console.error('could not detect public IP; pass it as arg 4'); process.exit(1); }
  console.log(`zone=${zone} ip=${ip} mode=${proxied ? 'proxied (orange)' : 'dns-only (grey)'}`);

  const cf = new Cloudflare({ token, zone, log: (t, d) => console.log(`[${t}] ${d.message}`) });
  let ns = [];
  try { ns = await cf.nameservers(); } catch (err) { console.error(`\n${err.message}\nAdd ${zone} as a site in Cloudflare first, then re-run.`); process.exit(2); }

  // Cloudflare's "add site" scan imports junk: several apex/www A records
  // pointing at the old registrar parking IPs, all orange-clouded. Reconcile
  // down to exactly what we serve: apex + wildcard always, plus one name per
  // phish host in proxy mode (Total TLS needs a record per hostname).
  const hosts = proxied ? phishHosts({ phishletDir: path.join(REPO, 'phishlets'), certDir: path.join(dataDir(), 'certs'), baseDomain: zone, dataDir: dataDir() }) : [];
  const desired = [...new Set([zone, `*.${zone}`, ...hosts])];
  const all = await cf.listARecords();
  const kept = new Set();
  for (const rec of all) {
    if (rec.name === `www.${zone}`) { await cf.deleteRecord(rec.id); console.log('del  A www (covered by *)'); continue; }
    if (!desired.includes(rec.name)) continue; // leave unrelated A records alone
    const good = rec.content === ip && rec.proxied === proxied && !kept.has(rec.name);
    if (good) { kept.add(rec.name); continue; }
    await cf.deleteRecord(rec.id);
    console.log(`del  stale A ${rec.name} -> ${rec.content}${rec.proxied ? ' (proxied)' : ''}`);
  }

  // Grey mode: the explicit per-host records are proxy-only scaffolding. Drop
  // them so a revert is a clean apex + wildcard pair again.
  if (!proxied) {
    for (const rec of await cf.listARecords()) {
      if (rec.name !== zone && rec.name !== `*.${zone}` && rec.name.endsWith(`.${zone}`)) {
        await cf.deleteRecord(rec.id);
        console.log(`del  A ${rec.name} (proxy-mode scaffolding)`);
      }
    }
  }

  for (const name of desired) {
    const rec = await cf.upsertA(name, ip, proxied);
    console.log(`A ${name} -> ${ip} (${rec && rec.unchanged ? 'unchanged' : 'set'}, ${proxied ? 'proxied' : 'dns-only'})`);
  }

  // Persist for the app so it can issue the wildcard next.
  setup.cfToken = token; setup.cfZone = zone; setup.cfProxied = proxied;
  fs.writeFileSync(SETUP, JSON.stringify(setup, null, 2));
  console.log('\nsaved cfToken/cfZone/cfProxied to setup.json');
  if (ns.length) console.log(`\nRegistrar nameservers for ${zone} must be:\n  ${ns.join('\n  ')}`);
  if (proxied) {
    console.log('\nProxy mode also needs, once per zone:');
    console.log('  - SSL/TLS mode "Full (strict)" (else the origin http->https 301 loops)');
    console.log('  - Rocket Loader + Email Obfuscation + Auto Minify OFF (the rewriter owns the HTML)');
    console.log('  - Advanced Certificate Manager + Total TLS for the deep hosts, and the');
    console.log('    origin firewall locked to Cloudflare ranges:');
    console.log('      node scripts/cf-proxy.cjs on     # zone settings + Total TLS');
    console.log('      sh scripts/cf-firewall.sh on     # run ON the VPS');
  }
  console.log('\nNext: open Setup -> certs, choose dns-01, issue the wildcard (or ask me).');
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
