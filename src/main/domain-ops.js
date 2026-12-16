'use strict';

// Domain operations (Cloudflare) shared by the CLI script and the dashboard:
// list zones, plan/apply a record removal, rotate the apex.

const fs = require('fs');
const path = require('path');
const { Cloudflare, apiRequest } = require('./certs/cloudflare');
const { readHosts } = require('./certs/phish-hosts');

function classify(name, z) {
  if (name === z) return 'apex';
  if (name === `*.${z}`) return 'wild';
  if (name.startsWith('_acme-challenge.')) return 'acme';
  if (name.endsWith(`.${z}`)) return 'hosts';
  return 'other';
}

async function listZones(token) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const r = await apiRequest('GET', `/zones?per_page=50&page=${page}`, token);
    out.push(...(r.result || []).map((z) => ({ name: z.name, status: z.status })));
    if ((r.result || []).length < 50) break;
  }
  return out;
}

// Records this app manages under a zone (optionally filtered).
async function planRemove({ token, zone, only = [], keep = [] }) {
  const cf = new Cloudflare({ token, zone });
  const all = [...await cf.listRecords('A'), ...await cf.listRecords('TXT')];
  let ours = all.filter((r) => classify(r.name, zone) !== 'other');
  if (only.length) ours = ours.filter((r) => only.includes(classify(r.name, zone)));
  if (keep.length) { const k = new Set(keep); ours = ours.filter((r) => !k.has(r.name)); }
  return ours.map((r) => ({ id: r.id, name: r.name, type: r.type, content: r.content || '', cls: classify(r.name, zone) }));
}

async function removeRecords({ token, zone, ids, zoneDrop = false }) {
  const cf = new Cloudflare({ token, zone });
  const zid = await cf.zoneId();
  let n = 0;
  for (const id of ids || []) { await cf.deleteRecord(id); n++; }
  let dropped = false;
  if (zoneDrop) { await apiRequest('DELETE', `/zones/${zid}`, token); dropped = true; }
  return { removed: n, zoneDropped: dropped };
}

// Create the zone if missing, reconcile the A records, and issue the wildcard.
// opts: { domain, cfToken, proxied, phishletDir, dataDir }
async function rotate({ domain, cfToken, proxied = true, phishletDir, dataDir }) {
  domain = String(domain || '').trim().toLowerCase();
  const token = cfToken;
  if (!domain || !token) throw new Error('domain and Cloudflare token required');
  const cf = new Cloudflare({ token, zone: domain });

  // Zone must exist (create when the token has Account:Read + Zone:Edit).
  const zr = await apiRequest('GET', `/zones?name=${encodeURIComponent(domain)}`, token);
  if (!(zr.result || []).length) {
    const acc = await apiRequest('GET', '/accounts?per_page=1', token).catch(() => null);
    const accountId = acc && acc.result && acc.result[0] && acc.result[0].id;
    if (!accountId) throw new Error(`zone ${domain} not in Cloudflare and no account could be read`);
    await apiRequest('POST', '/zones', token, { name: domain, account: { id: accountId } });
  }

  const ip = await fetch('https://api.ipify.org').then((r) => r.text()).catch(() => '');
  const hosts = proxied ? [...readHosts(phishletDir || '', domain)] : [];
  const list = [...new Set([domain, `*.${domain}`, ...hosts])];
  for (const name of list) { try { await cf.upsertA(name, ip, proxied); } catch (e) { /* */ } }

  const setupFile = path.join(dataDir, 'setup.json');
  const setup = JSON.parse(fs.readFileSync(setupFile, 'utf8'));
  const previous = String(setup.baseDomain || '').toLowerCase();

  // Bulletproof fronts. A gateway on `dest_mode = 'auto'` follows the new apex
  // already (the destination is minted per visit), so only a pinned one has to
  // be rewritten; the sent link never changes either way. A gateway *host* on
  // the old apex is reported instead of moved, because its DNS lives in the zone
  // that is being left behind.
  let repointed = 0;
  const stranded = [];
  try {
    const rows = gatewaysIn(dataDir);
    for (const gw of rows) {
      const host = String(gw.host || '').toLowerCase();
      if (previous && host.endsWith(`.${previous}`)) stranded.push(host);
      if (gw.dest_mode !== 'fixed' || !gw.dest_url || !previous) continue;
      let url;
      try { url = new URL(gw.dest_url); } catch (err) { continue; }
      if (!url.hostname.toLowerCase().endsWith(previous)) continue;
      url.hostname = url.hostname.toLowerCase().replace(previous, domain);
      setGatewayDest(dataDir, gw.id, url.toString());
      repointed++;
    }
  } catch (err) { /* a gateway must never block a rotation */ }

  setup.baseDomain = domain; setup.cfZone = domain; setup.cfToken = token; setup.cfProxied = !!proxied;
  fs.writeFileSync(setupFile, JSON.stringify(setup, null, 2));
  return {
    domain, proxied, dnsRecords: list.length,
    repointed,
    stranded,
    note: 'restart the service to apply the new apex'
  };
}

// Direct DB access: rotate runs from a CLI, before any engine exists.
function openDb(dataDir) {
  const Database = require('better-sqlite3');
  const file = ['sable.sqlite', 'sable.db']
    .map((n) => path.join(dataDir, n))
    .find((f) => fs.existsSync(f));
  if (!file) return null;
  return new Database(file, { fileMustExist: true });
}

function gatewaysIn(dataDir) {
  const db = openDb(dataDir);
  try {
    return db ? db.prepare('SELECT id, host, dest_mode, dest_url FROM gateways').all() : [];
  } finally {
    try { if (db) db.close(); } catch (err) { /* */ }
  }
}

function setGatewayDest(dataDir, id, url) {
  const db = openDb(dataDir);
  try {
    if (db) db.prepare('UPDATE gateways SET dest_url = ? WHERE id = ?').run(url, id);
  } finally {
    try { if (db) db.close(); } catch (err) { /* */ }
  }
}

module.exports = { listZones, planRemove, removeRecords, rotate, classify, suggestDomains };

// Candidate domain names for a base word, each checked for Safe Browsing status
// and whether it resolves (registered). Only clean + unregistered ones are good
// picks for a fresh rotation.
async function suggestDomains(base, { tlds = ['com', 'net', 'io', 'co', 'org'], n = 24 } = {}) {
  const { safeBrowsing, doh } = require('./health');
  const w = String(base || '').toLowerCase().replace(/[^a-z0-9-]/g, '');
  const names = [];
  const push = (s, t) => { if (s && s.length <= 63) names.push(`${s}.${t}`); };
  for (const t of tlds) {
    push(w, t); push(`${w}auth`, t); push(`get${w}`, t); push(`${w}-login`, t);
    push(`${w}verify`, t); push(`${w}-verify`, t); push(`${w}portal`, t); push(`my${w}`, t);
  }
  const uniq = [...new Set(names)].slice(0, n);
  const out = [];
  for (const host of uniq) {
    const [sb, ips] = await Promise.all([safeBrowsing(host), doh(host, 'A')]);
    out.push({ host, sb, registered: ips.length > 0 });
  }
  out.sort((a, b) => (a.sb.danger === b.sb.danger ? (a.registered === b.registered ? a.host.localeCompare(b.host) : a.registered ? 1 : -1) : a.sb.danger ? 1 : -1));
  return out;
}
