'use strict';

// Every hostname the phishlets can hand a victim's browser, as a flat list.
//
// Cloudflare in front of the origin needs an edge certificate for each of these
// names, and Total TLS only issues for names that exist as proxied DNS records.
// The wildcard record covers them at the DNS layer (Cloudflare wildcards are
// multi-level), but a wildcard's *certificate* is single-level - so the deep
// hosts (`browser.events.data.<base>`, `outlook.cloud.<base>`, ...) need a
// record of their own before Total TLS will certify them.
//
// Sources, unioned and deduped:
//   - the apex, when a phishlet owns it (`apex_owner: true`)
//   - every declared `proxy_hosts[].phish_sub`
//   - any name already present in an issued certificate (covers drift hosts
//     that were observed in production: `www.browser.events.data.<base>`)
//   - `extraHosts`, which is where gateway hosts arrive: a "bulletproof" front
//     is a host of its own, sometimes on a second apex, and it has to exist as a
//     record before anything will certify it.

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

// Gateway hosts straight from the DB. Kept here rather than in the engine so the
// setup scripts can call it without booting one; a missing or locked DB just
// yields an empty list, because a gateway must never block DNS reconciliation.
function readGatewayHosts(dataDir) {
  const out = new Set();
  if (!dataDir) return out;
  let db = null;
  try {
    const Database = require('better-sqlite3');
    const file = ['sable.sqlite', 'sable.db']
      .map((n) => path.join(dataDir, n))
      .find((f) => fs.existsSync(f));
    if (!file) return out;
    db = new Database(file, { readonly: true, fileMustExist: true });
    for (const row of db.prepare('SELECT host FROM gateways WHERE active = 1').all()) {
      if (row && row.host) out.add(String(row.host).toLowerCase());
    }
  } catch (err) {
    return out;
  } finally {
    try { if (db) db.close(); } catch (err) { /* */ }
  }
  return out;
}

function readHosts(phishletDir, baseDomain) {
  const out = new Set();
  if (!baseDomain) return out;
  let files = [];
  try { files = fs.readdirSync(phishletDir).filter((f) => /\.ya?ml$/i.test(f)); } catch (err) { return out; }
  for (const file of files) {
    let doc;
    try { doc = yaml.load(fs.readFileSync(path.join(phishletDir, file), 'utf8')); } catch (err) { continue; }
    if (!doc || typeof doc !== 'object') continue;
    if (doc.apex_owner === true) out.add(baseDomain);
    for (const h of (Array.isArray(doc.proxy_hosts) ? doc.proxy_hosts : [])) {
      if (!h || typeof h !== 'object') continue;
      const sub = typeof h.phish_sub === 'string' ? h.phish_sub.trim().replace(/\.$/, '') : '';
      out.add(sub ? `${sub}.${baseDomain}` : baseDomain);
    }
  }
  return out;
}

// Hostnames already certified: `certs/host-<name>.json` files written by the CA,
// and the `altNames` of any leaf JSON. Anything outside `baseDomain` is ignored.
function readCertHosts(certDir, baseDomain) {
  const out = new Set();
  if (!baseDomain) return out;
  let files = [];
  try { files = fs.readdirSync(certDir).filter((f) => /\.json$/i.test(f)); } catch (err) { return out; }
  const push = (name) => {
    const n = String(name || '').trim().toLowerCase().replace(/^\*\./, '');
    if (!n || n === baseDomain) { if (n === baseDomain) out.add(n); return; }
    if (n.endsWith(`.${baseDomain}`)) out.add(n);
  };
  for (const file of files) {
    const m = /^host-(.+)\.json$/i.exec(file);
    if (m) push(m[1]);
    if (!/^leaf-/i.test(file)) continue;
    try {
      const j = JSON.parse(fs.readFileSync(path.join(certDir, file), 'utf8'));
      for (const n of (j.altNames || [])) push(n);
    } catch (err) { /* skip */ }
  }
  return out;
}

function phishHosts({ phishletDir, certDir, baseDomain, dataDir, extraHosts = [] }) {
  const all = new Set([baseDomain]);
  for (const n of readHosts(phishletDir, baseDomain)) all.add(n);
  if (certDir) for (const n of readCertHosts(certDir, baseDomain)) all.add(n);
  const gateways = dataDir ? readGatewayHosts(dataDir) : new Set();
  for (const n of gateways) all.add(n);
  for (const n of extraHosts) if (n) all.add(String(n).toLowerCase());
  all.delete('');
  return [...all].sort();
}

module.exports = { phishHosts, readHosts, readCertHosts, readGatewayHosts };
