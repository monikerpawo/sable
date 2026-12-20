'use strict';

// Origin-replay probe (dry run): does THIS jar plant into the real site, and
// where would each cookie actually land?
//
//   node scripts/probe-origin.cjs <session-id>
//   node scripts/probe-origin.cjs            # newest session with a jar
//
// No browser, no network, no ports: it applies the exact placement rule the
// replay uses (cookies.originPlacement) to the stored jar and reports what
// would reach the target, what would land elsewhere, and what has no scope
// left. Run it before opening a session on the real site, never after.
//
// Verdict:
//   GO     - the auth cookies plant on the app origin
//   MAYBE  - they plant, but on the sign-in host only (a fresh sign-in will be
//            required, the session itself is fine)
//   NO     - nothing usable: the jar predates `origDomain`/`origHost`
//
// It is read-only. It cannot tell you whether Microsoft's risk engine accepts
// the replay - that is the live gate (see docs/origin-replay.md).

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const { originPlacement, placementHost } = require(path.join(ROOT, 'src/main/proxy/cookies'));
const { dataDir } = require(path.join(ROOT, 'src/main/paths'));

function setup() {
  const file = path.join(dataDir(), 'setup.json');
  if (!fs.existsSync(file)) throw new Error(`no setup.json at ${file} - is this the right box?`);
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function openDb() {
  const Database = require(path.join(ROOT, 'node_modules/better-sqlite3'));
  const file = path.join(dataDir(), 'sable.sqlite');
  if (!fs.existsSync(file)) throw new Error(`no database at ${file}`);
  return new Database(file, { readonly: true, fileMustExist: true });
}

function liveTarget(name) {
  const file = path.join(ROOT, 'phishlets', `${name}.yaml`);
  if (!fs.existsSync(file)) return '';
  const m = /^\s*live_target:\s*['"]?([^'"\r\n#]+)/m.exec(fs.readFileSync(file, 'utf8'));
  return m ? m[1].trim() : '';
}

function pick(db) {
  const row = db.prepare(`
    SELECT s.id, s.phishlet, s.upn, s.user_agent,
           (SELECT COUNT(*) FROM snapshots WHERE session_id = s.id) AS snaps
    FROM sessions s
    WHERE (SELECT COUNT(*) FROM snapshots WHERE session_id = s.id) > 0
    ORDER BY s.last_seen DESC LIMIT 1
  `).get();
  if (!row) throw new Error('no session holds a cookie snapshot');
  return row;
}

function registrable(host) {
  const p = String(host || '').split('.').filter(Boolean);
  return p.length <= 2 ? p.join('.') : p.slice(-2).join('.');
}

function main() {
  const id = process.argv[2];
  const cfg = setup();
  const db = openDb();
  const s = id
    ? db.prepare('SELECT id, phishlet, upn, user_agent FROM sessions WHERE id = ?').get(id)
    : pick(db);
  if (!s) throw new Error(`unknown session: ${id}`);

  const snap = db.prepare('SELECT cookies_json, at FROM snapshots WHERE session_id = ? ORDER BY at DESC LIMIT 1').get(s.id);
  if (!snap) throw new Error(`session ${s.id} has no cookie snapshot`);
  const jar = JSON.parse(snap.cookies_json);

  const target = liveTarget(s.phishlet);
  const host = target ? target.split('/')[0] : '';
  const targetPath = target ? target.slice(host.length) || '/' : '/';

  console.log(`session   ${s.id}`);
  console.log(`phishlet  ${s.phishlet}   account ${s.upn || '(none)'}`);
  console.log(`apex      ${cfg.baseDomain}`);
  console.log(`target    ${host ? `https://${host}${targetPath}` : '(phishlet has no live_target)'}`);
  console.log(`UA        ${s.user_agent ? s.user_agent.slice(0, 90) : '(NONE - session will look like a foreign device)'}`);
  console.log(`snapshot  ${new Date(Number(snap.at)).toISOString()} (${jar.length} cookies)\n`);

  let planted = 0, dropped = 0, ours = 0, onTarget = 0, onSignIn = 0, hostOnly = 0;
  const appDomain = registrable(host);
  for (const c of jar) {
    if (/^__sable_/.test(c.name)) { console.log(`  ${c.name.padEnd(30)} -            our own cookie, not planted`); ours++; continue; }
    const p = originPlacement(c, { baseDomain: cfg.baseDomain });
    if (!p) { console.log(`  ${c.name.padEnd(30)} DROPPED      no original scope`); dropped++; continue; }
    planted++;
    const to = p.domain ? `${p.domain}${p.path}` : p.url;
    const where = placementHost(p);
    const isTarget = where === host || (where && host.endsWith(`.${where}`));
    if (isTarget) onTarget++;
    else if (appDomain && (where === appDomain || where.endsWith(`.${appDomain}`))) onSignIn++;
    if (p.url) hostOnly++;
    console.log(`  ${c.name.padEnd(30)} ${isTarget ? 'TARGET  ' : 'elsewhere'}    ${to}`);
  }

  console.log(`\nplanted ${planted} / ${jar.length}   target ${onTarget}   app-domain ${onSignIn}   no-scope ${dropped}   ours ${ours}`);
  const verdict = !planted || (!onTarget && !onSignIn) ? 'NO' : (onTarget ? 'GO' : 'MAYBE');
  console.log(`verdict ${verdict}`);
  if (hostOnly) console.log(`note: ${hostOnly} cookie(s) go back host-only - right for the host, but a broader Domain was probably lost to an old keepalive re-store`);
  if (verdict === 'NO') console.log('note: capture lived on the apex only - replay the wrapper, then re-capture after the fix ships');
  return verdict === 'NO' ? 1 : 0;
}

try { process.exitCode = main(); } catch (err) { console.error(`probe failed: ${err.message}`); process.exitCode = 2; }
