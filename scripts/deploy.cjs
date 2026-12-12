'use strict';

// One-command deploy/rotate, run from the dev machine.
//
//   node scripts/deploy.cjs cloudcrn.live
//
// Takes care of the whole loop: create the Cloudflare zone, point the
// registrar's nameservers at it (NameSilo API), wait for delegation, then SSH
// to the VPS and run the onboarding wizard + restart the service.
//
// Credentials are asked once and cached in ~/.sable/creds.json, so later runs
// are just `node scripts/deploy.cjs <newdomain>`.
//
// Flags (all optional): --cf-token --namesilo-key --vps --ssh-key --email --yes
//                       --admin-user --admin-pass   (dashboard credentials)

const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const { spawnSync } = require('child_process');
const readline = require('readline');

const CF = 'api.cloudflare.com';
// The box (and this dev account) were renamed AitM; keep the old Sable home
// readable so a deploy script from either generation finds the same creds.
const CREDS_FILE = path.join(os.homedir(), '.aitm', 'creds.json');
const LEGACY_CREDS_FILE = path.join(os.homedir(), '.sable', 'creds.json');

function loadCreds() {
  for (const f of [CREDS_FILE, LEGACY_CREDS_FILE]) {
    try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { /* try next */ }
  }
  return {};
}
function saveCreds(c) {
  fs.mkdirSync(path.dirname(CREDS_FILE), { recursive: true });
  fs.writeFileSync(CREDS_FILE, JSON.stringify(c, null, 2), { mode: 0o600 });
}

function flag(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 ? process.argv[i + 1] : undefined;
}
const has = (name) => process.argv.includes(`--${name}`);

const DOMAIN = (process.argv[2] || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/$/, '');
if (!DOMAIN) { console.error('usage: node scripts/deploy.cjs <domain> [--cf-token ...]'); process.exit(1); }

const creds = loadCreds();
const CF_TOKEN = flag('cf-token') || process.env.AITM_CF_TOKEN || process.env.SABLE_CF_TOKEN || creds.cfToken;
const NS_KEY = flag('namesilo-key') || process.env.NAMESILO_KEY || creds.nameSiloKey;
const VPS = flag('vps') || process.env.AITM_VPS || process.env.SABLE_VPS || creds.vps || 'root@143.244.167.147';
const SSH_KEY = flag('ssh-key') || process.env.AITM_SSH_KEY || process.env.SABLE_SSH_KEY || creds.sshKey
  || (fs.existsSync(path.join(os.homedir(), '.ssh', 'aitm_vps'))
    ? path.join(os.homedir(), '.ssh', 'aitm_vps')
    : path.join(os.homedir(), '.ssh', 'sable_vps'));
// Optional chosen dashboard credentials, forwarded to the VPS onboarder and to
// .env-style env. Blank keeps the existing setup.json value.
const ADMIN_USER = flag('admin-user') || process.env.AITM_ADMIN_USER || process.env.SABLE_ADMIN_USER || '';
const ADMIN_PASS = flag('admin-pass') || process.env.AITM_ADMIN_PASS || process.env.SABLE_ADMIN_PASS || '';
const EMAIL = flag('email') || creds.email || '';
// Orange-cloud the new zone by default: the origin IP should never be the thing
// that carries a burned domain's reputation. AITM_CF_PROXIED=0 or --grey keeps
// the old DNS-only behaviour.
const PROXIED = process.argv.includes('--grey') ? false
  : process.argv.includes('--proxied') ? true
    : (process.env.AITM_CF_PROXIED ?? process.env.SABLE_CF_PROXIED) !== '0';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const B = '\x1b[1m'; const D = '\x1b[2m'; const G = '\x1b[32m'; const R = '\x1b[31m'; const X = '\x1b[0m';
const ok = (s) => console.log(`${G}✔${X} ${s}`);
const step = (s) => console.log(`\n${B}${s}${X}`);

function ask(q) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((res) => rl.question(q, (a) => { rl.close(); res(a.trim()); }));
}

function httpsJson(method, host, urlPath, token, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = https.request({
      host, path: urlPath, method,
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        ...(data ? { 'content-length': Buffer.byteLength(data) } : {})
      }, timeout: 20000
    }, (res) => {
      const ch = []; res.on('data', (c) => ch.push(c));
      res.on('end', () => {
        let j = null; try { j = JSON.parse(Buffer.concat(ch).toString('utf8')); } catch (e) { /* */ }
        if (res.statusCode >= 400 || (j && j.success === false)) {
          const msg = (j && j.errors && j.errors.map((e) => e.message).join('; ')) || `HTTP ${res.statusCode}`;
          return reject(new Error(msg));
        }
        resolve(j);
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function httpGet(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { timeout: 15000 }, (res) => {
      let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve(d));
    }).on('error', reject);
  });
}
async function doh(name, type) {
  try { return JSON.parse(await httpGet(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`)).Answer || []; }
  catch (e) { return []; }
}

async function nameSilo(action, params) {
  const qs = new URLSearchParams({ version: '1', type: 'json', key: NS_KEY, ...params }).toString();
  const txt = await httpGet(`https://www.namesilo.com/api/${action}?${qs}`);
  let j = null; try { j = JSON.parse(txt); } catch (e) { throw new Error(`NameSilo: unparseable reply`); }
  const code = j && j.reply && j.reply.code;
  if (code !== '300') throw new Error(`NameSilo ${action}: code ${code} ${(j && j.reply && j.reply.detail) || ''}`);
  return j.reply;
}

function ssh(cmd, { inherit = true } = {}) {
  const args = ['-i', SSH_KEY, '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=15', VPS, cmd];
  const r = spawnSync('ssh', args, { stdio: inherit ? 'inherit' : 'pipe' });
  if (r.error) throw (r.error);
  if (r.status !== 0) throw new Error(`ssh exited ${r.status}`);
  return r.stdout ? r.stdout.toString() : '';
}

(async () => {
  console.log(`${B}AitM Phisher deploy${X}  domain=${DOMAIN}  vps=${VPS}`);

  // --- credentials ---------------------------------------------------------
  step('1/5 credentials');
  const next = { ...creds, vps: VPS, sshKey: SSH_KEY };
  if (!CF_TOKEN) next.cfToken = await ask('Cloudflare API token (Zone:Edit + Zone:Read, All zones): ');
  else next.cfToken = CF_TOKEN;
  if (!NS_KEY && !has('no-namesilo')) {
    const a = await ask('NameSilo API key (blank = set NS by hand): ');
    if (a) next.nameSiloKey = a;
  }
  saveCreds(next);
  const cfToken = next.cfToken;
  const nsKey = next.nameSiloKey;
  ok('credentials cached in ~/.sable/creds.json');
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(DOMAIN)) { console.error(`${R}✖ "${DOMAIN}" is not a domain${X}`); process.exit(1); }

  // --- zone ----------------------------------------------------------------
  step('2/5 Cloudflare zone');
  let zone = (await httpsJson('GET', CF, `/client/v4/zones?name=${encodeURIComponent(DOMAIN)}`, cfToken)).result[0];
  if (zone) ok(`zone exists (${zone.status})`);
  else {
    const accounts = (await httpsJson('GET', CF, '/client/v4/accounts', cfToken)).result;
    if (!accounts.length) throw new Error('token cannot list accounts (needs Zone:Edit at account scope)');
    zone = (await httpsJson('POST', CF, '/client/v4/zones', cfToken, { name: DOMAIN, account: { id: accounts[0].id }, jump_start: false })).result;
    ok(`zone created: ${zone.name}`);
  }
  const ns = zone.name_servers || [];
  if (ns.length < 2) throw new Error('zone has no assigned nameservers');

  // --- registrar NS --------------------------------------------------------
  step('3/5 registrar nameservers');
  if (nsKey) {
    const cur = (await doh(DOMAIN, 'NS')).map((a) => String(a.data).replace(/\.$/, '')).sort();
    if (cur.length && cur.every((h) => ns.includes(h))) ok(`already delegated to Cloudflare (${cur.join(', ')})`);
    else {
      await nameSilo('changeNameservers', { domain: DOMAIN, ns1: ns[0], ns2: ns[1] });
      ok(`NS set at NameSilo -> ${ns.join(', ')}`);
    }
  } else {
    console.log(`${D}set these at the registrar:${X}\n  ${ns.join('\n  ')}`);
    if (!has('yes')) await ask('press enter once the NS are set ');
  }

  // --- wait for delegation -------------------------------------------------
  step('4/5 waiting for delegation');
  process.stdout.write('  ');
  for (let i = 0; i < 90; i++) {
    const cur = (await doh(DOMAIN, 'NS')).map((a) => String(a.data).replace(/\.$/, ''));
    if (cur.length && cur.every((h) => ns.includes(h))) { console.log(); ok(`delegated to ${cur.join(', ')}`); break; }
    process.stdout.write('.');
    if (i === 89) console.log(`\n  ${D}still propagating; continuing${X}`);
    await sleep(10000);
  }

  // --- onboard on the VPS --------------------------------------------------
  step('5/5 onboarding on the VPS (DNS records + wildcard cert + restart)');
  // Run INSIDE the container: that guarantees the config/cert land in the same
  // data dir the service uses (/data), and the container's netns has 80/443/8443
  // free so nothing clashes with the running service. The box may be the
  // renamed AitM layout (/opt/aitm-phisher, service `aitm`) or the old Sable
  // one; detect it and feed both env spellings so either onboarder is happy.
  const dir = `$( [ -d /opt/aitm-phisher ] && echo /opt/aitm-phisher || echo /opt/sable )`;
  const svc = `$( [ -d /opt/aitm-phisher ] && echo aitm || echo sable )`;
  const runOnboard = `cd ${dir} && docker compose run --rm ` +
    `-e AITM_DOMAIN=${DOMAIN} -e SABLE_DOMAIN=${DOMAIN} ` +
    `-e AITM_CF_TOKEN='${cfToken}' -e SABLE_CF_TOKEN='${cfToken}' ` +
    `-e AITM_EMAIL='${EMAIL}' -e SABLE_EMAIL='${EMAIL}' ` +
    `-e AITM_CF_PROXIED=${PROXIED ? '1' : '0'} -e SABLE_CF_PROXIED=${PROXIED ? '1' : '0'} ` +
    (ADMIN_USER ? `-e AITM_ADMIN_USER='${ADMIN_USER}' -e SABLE_ADMIN_USER='${ADMIN_USER}' ` : '') +
    (ADMIN_PASS ? `-e AITM_ADMIN_PASS='${ADMIN_PASS}' -e SABLE_ADMIN_PASS='${ADMIN_PASS}' ` : '') +
    `${svc} node scripts/onboard.cjs`;
  ssh(runOnboard, { inherit: false });
  ssh(`cd ${dir} && docker compose up -d --force-recreate`, { inherit: false });

  // --- origin lockdown ------------------------------------------------------
  // The allowlist lives in DOCKER-USER and is re-armed by a boot unit, so a new
  // campaign never depends on remembering these two commands.
  if (PROXIED) {
    step('locking the origin to Cloudflare + zone settings');
    ssh('sh /opt/sable/scripts/cf-firewall.sh on', { inherit: false });
    ssh('cp /opt/sable/scripts/sable-cf-firewall.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable sable-cf-firewall.service', { inherit: false });
    // Settings need extra token scopes; do not fail the deploy if they are absent.
    ssh(`cd /opt/sable && docker compose exec -T sable node scripts/cf-proxy.cjs on || echo '  (cf-proxy needs Zone Settings/SSL edit scopes)'`, { inherit: false });
  }

  // --- record the registrar expiry (the classic silent domain killer) -------
  if (nsKey) {
    try {
      const info = await nameSilo('getDomainInfo', { domain: DOMAIN });
      const exp = info && info.expires;
      if (exp) {
        ssh(`cd /opt/sable && node -e "const fs=require('fs'),p='data/data/setup.json';const s=JSON.parse(fs.readFileSync(p));s.domainExpiry='${exp}';fs.writeFileSync(p,JSON.stringify(s,null,2))"`, { inherit: false });
        const days = Math.round((new Date(exp) - Date.now()) / 86400000);
        ok(`registrar expiry recorded: ${exp} (${days} days — auto-renew it!)`);
      }
    } catch (e) { console.log(`${D}expiry lookup skipped: ${e.message}${X}`); }
  }

  // --- report --------------------------------------------------------------
  const rawSetup = ssh('cat /opt/sable/data/data/setup.json', { inherit: false })
    || ssh('find /opt/sable/data -name setup.json -exec cat {} \\;', { inherit: false });
  let pass = ''; let user = 'admin';
  try { const s = JSON.parse(rawSetup); pass = s.adminPass || ''; user = s.adminUser || 'admin'; } catch (e) { /* */ }
  console.log(`dashboard:  https://admin.${DOMAIN}/   ${D}(user ${ADMIN_USER || user} / pass ${ADMIN_PASS || pass || '?'})${X}`);

  console.log(`\n${B}${G}LIVE${X}  https://${DOMAIN}/`);
  console.log(`login URL:  https://login.${DOMAIN}/?l=<lure>`);
  console.log(`\nre-run the same command to rotate to another domain.\n`);
})().catch((e) => { console.error(`\n${R}✖ ${e.message}${X}\n`); process.exit(1); });
