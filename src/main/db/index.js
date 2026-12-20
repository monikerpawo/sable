'use strict';

// SQLite store: WAL journal, append-only captures, derived session index.
//
// `captures` is insert-only (D6): an export always reflects the moment of
// capture, never a later mutation. Session rows are a cheap projection so the
// UI can list/last-seen without a group-by on every render.
//
// If the native binding is unavailable (ABI mismatch in a packaged build, asar
// unpacking oddity), we degrade to an in-memory store with the same surface
// plus a JSONL journal on disk, so the app never hard-crashes (D9).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function uuid() {
  return crypto.randomUUID();
}

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS identities (
  id            TEXT PRIMARY KEY,
  upn           TEXT NOT NULL UNIQUE,
  provider      TEXT NOT NULL,
  display_name  TEXT,
  created_at    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  notes         TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  id            TEXT PRIMARY KEY,
  phishlet      TEXT NOT NULL,
  host          TEXT NOT NULL,
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  ip            TEXT,
  user_agent    TEXT,
  referer       TEXT,
  creds_count   INTEGER NOT NULL DEFAULT 0,
  cookie_count  INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_phishlet ON sessions (phishlet, last_seen DESC);

CREATE TABLE IF NOT EXISTS captures (
  id            TEXT PRIMARY KEY,
  session_id    TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  at            INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  name          TEXT NOT NULL,
  value         TEXT,
  source        TEXT,
  url           TEXT,
  method        TEXT,
  phishlet      TEXT
);
CREATE INDEX IF NOT EXISTS idx_captures_session ON captures (session_id, at);
CREATE INDEX IF NOT EXISTS idx_captures_kind ON captures (kind, at DESC);

CREATE TABLE IF NOT EXISTS snapshots (
  id            TEXT PRIMARY KEY,
  session_id    TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  at            INTEGER NOT NULL,
  reason        TEXT NOT NULL,
  cookies_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_session ON snapshots (session_id, at DESC);

CREATE TABLE IF NOT EXISTS request_log (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id    TEXT,
  at            INTEGER NOT NULL,
  method        TEXT,
  host          TEXT,
  url           TEXT,
  status        INTEGER,
  upstream      TEXT,
  bytes         INTEGER,
  ms            INTEGER,
  phishlet      TEXT,
  note          TEXT
);
CREATE INDEX IF NOT EXISTS idx_request_log_at ON request_log (at DESC);

CREATE TABLE IF NOT EXISTS meta (
  key           TEXT PRIMARY KEY,
  value         TEXT
);

-- Lure landing pages ("gateways"): a hosted page that hands the visitor off to
-- the phish apex. Kept in the DB so the page and its destination can be changed
-- from the dashboard without a redeploy, and minted per visit so a burn does not
-- kill mail that is already out.
CREATE TABLE IF NOT EXISTS gateways (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  host          TEXT NOT NULL UNIQUE,
  html          TEXT NOT NULL,
  dest_mode     TEXT NOT NULL DEFAULT 'auto',
  dest_url      TEXT,
  ttl_ms        INTEGER NOT NULL DEFAULT 0,
  active        INTEGER NOT NULL DEFAULT 1,
  -- JSON object of operator-edited words for the page's {{key|default}} slots.
  -- Nullable: an untouched gateway renders from the defaults in its own html.
  vars          TEXT,
  -- Shell for the gate/cover this lure lands on, and the document language.
  -- Empty = install default.
  theme         TEXT,
  locale        TEXT,
  -- Attachment name used by the JS-free download (see gatewayAttachment).
  filename      TEXT,
  created_at    INTEGER NOT NULL,
  hits          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS lure_templates (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  html          TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);
`;

// Columns later migrations add. Kept as data so the migration is a loop rather
// than a wall of near-identical ALTERs.
const SESSION_COLUMNS = [
  ['method', "TEXT NOT NULL DEFAULT 'proxy'"],
  ['provider', "TEXT NOT NULL DEFAULT 'proxy'"],
  ['identity_id', 'TEXT'],
  ['score', 'TEXT'],
  ['expires_at', 'INTEGER'],
  ['upn', 'TEXT'],
  ['state', 'TEXT'],
  // The row this session continues (silent auth / token refresh in the same
  // browser). NULL = a capture root, i.e. a victim login that stands on its own.
  ['parent_id', 'TEXT'],
  // Last touch by the VICTIM. `last_seen` also moves on server-side keepalive
  // walks, so the dashboard's "seen" must not read it (everything looked "just now").
  ['last_activity', 'INTEGER']
];

// The one index phase 10 hangs off. Captures become "one row per (session,
// channel, name)" so a proxy capture and a device-code capture can coexist on
// the same session without either overwriting the other.
const CAPTURE_UNIQUE = 'idx_captures_channel_name';
const CAPTURE_METHODS = ['proxy', 'devicecode'];

class SqliteStore {
  constructor(file) {
    this.file = file;
    this.kind = 'sqlite';
    const Database = require('better-sqlite3');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new Database(file);
    this.db.pragma('journal_mode = WAL');
    this.db.exec(SCHEMA);
    // Migration must run before prepare(): the upsert statements name columns
    // that only the migration adds to a pre-phase-10 database, so preparing
    // first fails with "no column named method".
    this.migrate();
    this.prepare();
    // Latest-snapshot jar length per session, keyed on the snapshot head so a
    // new snapshot invalidates it. Snapshot rows are ~14 KB and `listSessions`
    // runs on every dashboard poll; without this the list parsed 500 jars per
    // poll and starved the proxy on a 1-vCPU box.
    this.cookieMemo = new Map();
  }

  prepare() {
    const db = this.db;
    this.stmt = {
      upsertSession: db.prepare(`
        INSERT INTO sessions (id, phishlet, host, first_seen, last_seen, ip, user_agent, referer, method, provider, upn, state, expires_at, score, parent_id, last_activity)
        VALUES (@id, @phishlet, @host, @at, @at, @ip, @ua, @referer, @method, @provider, @upn, @state, @expires_at, @score, @parent_id, @last_activity)
        ON CONFLICT (id) DO UPDATE SET
          last_seen = excluded.last_seen,
          ip = COALESCE(excluded.ip, sessions.ip),
          user_agent = COALESCE(excluded.user_agent, sessions.user_agent),
          referer = COALESCE(excluded.referer, sessions.referer),
          upn = COALESCE(excluded.upn, sessions.upn),
          state = COALESCE(excluded.state, sessions.state),
          expires_at = COALESCE(excluded.expires_at, sessions.expires_at),
          score = COALESCE(excluded.score, sessions.score),
          parent_id = COALESCE(sessions.parent_id, excluded.parent_id),
          last_activity = COALESCE(excluded.last_activity, sessions.last_activity)
      `),
      setParent: db.prepare('UPDATE sessions SET parent_id = @parent WHERE id = @id'),
      touch: db.prepare('UPDATE sessions SET last_activity = @at WHERE id = @id'),
      sessionForClient: db.prepare(`
        SELECT id FROM sessions
        WHERE ip = @ip AND user_agent = @ua AND phishlet = @phishlet AND last_seen >= @since
        ORDER BY last_seen DESC LIMIT 1
      `),
      linkIdentity: db.prepare('UPDATE sessions SET identity_id = @identity_id, upn = COALESCE(@upn, upn) WHERE id = @id'),
      setScore: db.prepare('UPDATE sessions SET score = @score, last_seen = @at WHERE id = @id'),
      rewriteMethod: db.prepare("UPDATE captures SET method = 'proxy' WHERE method IS NULL OR method NOT IN ('proxy','devicecode')"),
      dropDuplicateCaptures: db.prepare(`
        DELETE FROM captures WHERE rowid NOT IN (
          SELECT MAX(rowid) FROM captures GROUP BY session_id, method, name
        )
      `),
      indexExists: db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name = ?"),
      getVersion: db.prepare('PRAGMA user_version'),
      bumpCounts: db.prepare(`
        UPDATE sessions SET
          creds_count = (SELECT COUNT(*) FROM captures WHERE session_id = sessions.id AND kind = 'credential'),
          cookie_count = (SELECT COUNT(*) FROM captures WHERE session_id = sessions.id AND kind = 'cookie'),
          last_seen = @at
        WHERE id = @id
      `),
      setStatus: db.prepare('UPDATE sessions SET status = @status, last_seen = @at WHERE id = @id'),
      insertCapture: db.prepare(`
        INSERT INTO captures (id, session_id, at, kind, name, value, source, url, method, phishlet)
        VALUES (@id, @session_id, @at, @kind, @name, @value, @source, @url, @method, @phishlet)
        ON CONFLICT (session_id, method, name) DO UPDATE SET
          at = excluded.at,
          kind = excluded.kind,
          value = excluded.value,
          source = excluded.source,
          url = excluded.url,
          phishlet = excluded.phishlet
      `),
      upsertIdentity: db.prepare(`
        INSERT INTO identities (id, upn, provider, display_name, created_at, last_seen, notes)
        VALUES (@id, @upn, @provider, @display_name, @at, @at, @notes)
        ON CONFLICT (upn) DO UPDATE SET
          last_seen = excluded.last_seen,
          display_name = COALESCE(excluded.display_name, identities.display_name)
      `),
      getIdentity: db.prepare('SELECT * FROM identities WHERE upn = ?'),
      getIdentityById: db.prepare('SELECT * FROM identities WHERE id = ?'),
      listIdentities: db.prepare('SELECT * FROM identities ORDER BY last_seen DESC LIMIT ?'),
      sessionIdentity: db.prepare('SELECT identity_id FROM sessions WHERE id = ?'),
      sessionsForIdentity: db.prepare('SELECT * FROM sessions WHERE identity_id = ? ORDER BY last_seen DESC'),
      insertSnapshot: db.prepare(`
        INSERT INTO snapshots (id, session_id, at, reason, cookies_json)
        VALUES (@id, @session_id, @at, @reason, @cookies_json)
      `),
      insertLog: db.prepare(`
        INSERT INTO request_log (session_id, at, method, host, url, status, upstream, bytes, ms, phishlet, note)
        VALUES (@session_id, @at, @method, @host, @url, @status, @upstream, @bytes, @ms, @phishlet, @note)
      `),
      listSessions: db.prepare(`
        SELECT * FROM sessions ORDER BY last_seen DESC, id ASC LIMIT @limit OFFSET @offset
      `),
      getSession: db.prepare('SELECT * FROM sessions WHERE id = ?'),
      listCaptures: db.prepare('SELECT * FROM captures WHERE session_id = ? ORDER BY at ASC'),
      listSnapshots: db.prepare('SELECT * FROM snapshots WHERE session_id = ? ORDER BY at DESC LIMIT ?'),
      // The newest slice of a jar history. A busy session holds ~1000 snapshots /
      // ~180 MB of cookies_json and the relay asks for "the latest" on every
      // request, so the whole history must not be loaded each time.
      recentSnapshots: db.prepare('SELECT at, reason, cookies_json FROM snapshots WHERE session_id = ? ORDER BY at DESC LIMIT ?'),
      latestSnapshot: db.prepare('SELECT cookies_json FROM snapshots WHERE session_id = ? ORDER BY at DESC LIMIT 1'),
      // Index-only head of a session's snapshot stack; changes when one lands.
      snapshotHead: db.prepare('SELECT COUNT(*) AS n, MAX(at) AS at FROM snapshots WHERE session_id = ?'),
      pruneSnapshots: db.prepare(`
        DELETE FROM snapshots WHERE at < @cutoff AND id NOT IN (
          SELECT id FROM snapshots s WHERE s.at = (SELECT MAX(at) FROM snapshots x WHERE x.session_id = s.session_id)
        )
      `),
      capSnapshots: db.prepare(`
        DELETE FROM snapshots WHERE id NOT IN (
          SELECT id FROM (
            SELECT id, row_number() OVER (PARTITION BY session_id ORDER BY at DESC) AS rn
            FROM snapshots
          ) WHERE rn <= @keep
        )
      `),
  usernameFor: db.prepare("SELECT value FROM captures WHERE session_id = ? AND kind = 'credential' AND name IN ('username','email') ORDER BY at DESC LIMIT 1"),
      passwordFor: db.prepare("SELECT value FROM captures WHERE session_id = ? AND kind = 'credential' AND name IN ('password','passwd') ORDER BY at DESC LIMIT 1"),
      listLog: db.prepare('SELECT * FROM request_log ORDER BY at DESC LIMIT ?'),
      countSessions: db.prepare('SELECT COUNT(*) AS n FROM sessions'),
      credentialsFor: db.prepare(`
        SELECT * FROM captures WHERE session_id = ? AND kind = 'credential' ORDER BY at ASC
      `),
      deleteSession: db.prepare('DELETE FROM sessions WHERE id = ?'),
      deleteSnapshots: db.prepare('DELETE FROM snapshots WHERE session_id = ?'),
      deleteCookieCaptures: db.prepare("DELETE FROM captures WHERE session_id = ? AND kind = 'cookie'"),
      resetCookieCount: db.prepare('UPDATE sessions SET cookie_count = 0 WHERE id = ?'),
      setMeta: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value'),
      getMeta: db.prepare('SELECT value FROM meta WHERE key = ?')
    };
  }

  ensureSession({ sessionId, phishlet, host, at, ip, ua, referer, method, provider, upn, state, expiresAt, score, parentId, activity }) {
    const when = at || Date.now();
    this.stmt.upsertSession.run({
      id: sessionId,
      phishlet: phishlet || 'unknown',
      host: host || '',
      at: when,
      ip: ip || null,
      ua: ua || null,
      referer: referer || null,
      method: method || 'proxy',
      provider: provider || phishlet || 'proxy',
      upn: upn || null,
      state: state || null,
      expires_at: expiresAt || null,
      score: score || null,
      parent_id: parentId || null,
      last_activity: activity ? when : null
    });
  }

  touch(sessionId, at) {
    this.stmt.touch.run({ id: sessionId, at: at || Date.now() });
  }

  // Latest session for a client, used to adopt silent-auth traffic after a
  // restart (the in-memory reuse map is empty then).
  sessionForClient(ip, ua, phishlet, since) {
    return this.stmt.sessionForClient.get({ ip: ip || '', ua: ua || '', phishlet: phishlet || '', since: since || 0 }) || null;
  }

  // Detach a session from its parent (a session that turned out to hold its own
  // login is a capture of its own, not a continuation).
  setParent(sessionId, parentId) {
    this.stmt.setParent.run({ id: sessionId, parent: parentId || null });
  }

  // Identity is the only layer proxy and device-code sessions merge at, and
  // only once a UPN is known.
  upsertIdentity({ upn, provider, displayName, at, notes }) {
    if (!upn) return null;
    const clean = String(upn).trim().toLowerCase();
    if (!clean) return null;
    this.stmt.upsertIdentity.run({
      id: uuid(),
      upn: clean,
      provider: provider || 'unknown',
      display_name: displayName || null,
      at: at || Date.now(),
      notes: notes || null
    });
    return this.stmt.getIdentity.get(clean);
  }

  getIdentity(upn) {
    if (!upn) return null;
    return this.stmt.getIdentity.get(String(upn).trim().toLowerCase()) || null;
  }

  getIdentityById(id) {
    return id ? this.stmt.getIdentityById.get(id) || null : null;
  }

  listIdentities(limit = 200) {
    return this.stmt.listIdentities.all(limit);
  }

  sessionsForIdentity(identityId) {
    return this.stmt.sessionsForIdentity.all(identityId);
  }

  linkSessionIdentity(sessionId, identityId, upn) {
    this.stmt.linkIdentity.run({ id: sessionId, identity_id: identityId, upn: upn || null });
  }

  setScore(sessionId, score, at) {
    this.stmt.setScore.run({ id: sessionId, score, at: at || Date.now() });
  }

  // Status is the session lifecycle ('pending'|'captured'|'revoked'|...).
  // setStatus is distinct from the internal statement name to keep callers
  // readable.
  setStatus(sessionId, status, at) {
    this.stmt.setStatus.run({ id: sessionId, status, at: at || Date.now() });
  }

  addCapture(c) {
    const row = {
      id: c.id || uuid(),
      session_id: c.sessionId,
      at: c.at || Date.now(),
      kind: c.kind,
      name: c.name,
      value: c.value === undefined || c.value === null ? null : String(c.value),
      source: c.source || '',
      url: c.url || '',
      // `method` on a capture is the *channel*, not the HTTP verb: 'proxy' or
      // 'devicecode'. Legacy rows stored the verb and are backfilled by the
      // migration.
      method: c.method || 'proxy',
      phishlet: c.phishlet || ''
    };
    this.stmt.insertCapture.run(row);
    this.stmt.bumpCounts.run({ id: c.sessionId, at: row.at });
    return row;
  }

  addSnapshot({ sessionId, at, reason, cookies }) {
    const row = {
      id: uuid(),
      session_id: sessionId,
      at: at || Date.now(),
      reason: reason || 'capture',
      cookies_json: JSON.stringify(cookies || [])
    };
    this.stmt.insertSnapshot.run(row);
    return { ...row, cookies: cookies || [] };
  }

  logRequest(entry) {
    this.stmt.insertLog.run({
      session_id: entry.sessionId || null,
      at: entry.at || Date.now(),
      method: entry.method || '',
      host: entry.host || '',
      url: entry.url || '',
      status: entry.status || 0,
      upstream: entry.upstream || '',
      bytes: entry.bytes || 0,
      ms: entry.ms || 0,
      phishlet: entry.phishlet || '',
      note: entry.note || ''
    });
    // Trim the tail so the DB does not grow without bound on a long campaign.
    try {
      this.db.prepare('DELETE FROM request_log WHERE id <= (SELECT MAX(id) FROM request_log) - 20000').run();
    } catch (err) {
      // Pruning is best-effort.
    }
  }

  listSessions({ limit = 200, offset = 0 } = {}) {
    const rows = this.stmt.listSessions.all({ limit, offset });
    for (const r of rows) r.cookie_count = this.snapshotCookieCount(r.id);
    return rows;
  }

  // The card's "cookies" number must reflect the jar we actually hold, not the
  // subset of names a phishlet happened to declare. Derived from the latest
  // snapshot so existing rows read correctly too. Memoised on the snapshot head:
  // the row itself is ~14 KB and only changes when a capture lands.
  snapshotCookieCount(sessionId) {
    const head = this.stmt.snapshotHead.get(sessionId) || { n: 0, at: 0 };
    if (!head.n) return 0;
    const memo = this.cookieMemo.get(sessionId);
    if (memo && memo.n === head.n && memo.at === head.at) return memo.count;
    const snap = this.stmt.latestSnapshot.get(sessionId);
    const count = snap ? JSON.parse(snap.cookies_json).length : 0;
    if (this.cookieMemo.size > 5000) this.cookieMemo.clear();
    this.cookieMemo.set(sessionId, { n: head.n, at: head.at, count });
    return count;
  }

  // Drop old cookie snapshots so the store does not grow by ~1 MB per session
  // per day. The newest snapshot of every session always survives (replay and
  // readiness need it); `days` keeps a window of history for the drawer.
  //
  // A per-session cap is the real bound: a open replay tab writes a whole-jar
  // snapshot on every response (~100 KB each), so a busy session piled up ~1000
  // rows in a day - inside the age window. The newest 60 are all a replay or the
  // drawer reads anyway.
  pruneSnapshots(days = 3) {
    const cutoff = Date.now() - Math.max(1, days) * 86400e3;
    const res = this.stmt.pruneSnapshots.run({ cutoff });
    const capped = this.stmt.capSnapshots.run({ keep: 60 });
    try { this.db.pragma('wal_checkpoint(TRUNCATE)'); } catch (err) { /* best effort */ }
    return res.changes + capped.changes;
  }

  getSession(id, snapshotLimit = 60) {
    const session = this.stmt.getSession.get(id);
    if (!session) return null;
    session.cookie_count = this.snapshotCookieCount(id);
    const head = this.stmt.snapshotHead.get(id) || { n: 0 };
    return {
      ...session,
      // The drawer shows a recent slice; the whole history can be ~1000 rows.
      snapshot_total: head.n,
      captures: this.stmt.listCaptures.all(id),
      snapshots: this.stmt.listSnapshots.all(id, Math.max(1, snapshotLimit)).map((s) => ({
        id: s.id, at: s.at, reason: s.reason, cookies: JSON.parse(s.cookies_json)
      }))
    };
  }

  usernameFor(sessionId) {
    try {
      const row = this.stmt.usernameFor.get(sessionId);
      return row ? row.value : '';
    } catch (err) { return ''; }
  }

  passwordFor(sessionId) {
    try {
      const row = this.stmt.passwordFor.get(sessionId);
      return row ? row.value : '';
    } catch (err) { return ''; }
  }

  latestCookies(sessionId, window = 40) {
    // Read only the newest slice (see `recentSnapshots`): a busy session's whole
    // history is ~1000 rows / ~180 MB, and parsing it per request is what ran the
    // heap out of memory. The window is generous because every snapshot holds the
    // FULL jar - it exists only to skip a newest row whose auth cookie was
    // neutered.
    const snaps = this.stmt.recentSnapshots.all(sessionId, Math.max(1, window));
    if (!snaps.length) return null;
    const auth = /^(ESTSAUTH|ESTSAUTHPERSISTENT|ESTSAUTHLIGHT|__Host-MSAAUTHP|MSPAuth)$/i;
    let pick = 0;
    for (let i = 0; i < snaps.length; i++) {
      let list;
      try { list = JSON.parse(snaps[i].cookies_json); } catch (err) { continue; }
      if (Array.isArray(list) && list.some((c) => c && auth.test(c.name))) { pick = i; break; }
    }
    const row = snaps[pick];
    let cookies;
    try { cookies = JSON.parse(row.cookies_json); } catch (err) { cookies = []; }
    return { at: row.at, reason: row.reason, cookies };
  }

  markCaptured(sessionId, at) {
    this.stmt.setStatus.run({ id: sessionId, status: 'captured', at: at || Date.now() });
  }

  markOpen(sessionId, at) {
    this.stmt.setStatus.run({ id: sessionId, status: 'open', at: at || Date.now() });
  }

  requestLog(limit = 200) {
    return this.stmt.listLog.all(limit);
  }

  count() {
    return this.stmt.countSessions.get().n;
  }

  // Cheap existence check: getSession() also loads captures and snapshots,
  // which is wasteful on the hot path.
  hasSession(id) {
    return Boolean(this.stmt.getSession.get(id));
  }

  // The sessions row alone (creds_count included), without loading captures.
  sessionRow(id) {
    return this.stmt.getSession.get(id) || null;
  }

  // ------------------------------------------------------------------ migrate

  hasColumn(table, column) {
    return this.db.pragma(`table_info(${table})`).some((c) => c.name === column);
  }
  // Idempotent. `user_version` gates the versioned steps; the ALTERs are
  // guarded by table_info so a database created from the current SCHEMA (which
  // already has the columns) migrates to the same place as an old one.
  //
  // Uses its own short-lived prepared statements rather than `this.stmt`,
  // because it runs before `prepare()`.
  migrate() {
    const db = this.db;
    const version = db.prepare('PRAGMA user_version').get().user_version || 0;

    // --- step 1: captures become unique per (session, channel, name) --------
    // Order matters: drop the unique index BEFORE rewriting channels. On a
    // database that already has the index, the UPDATE can itself create a
    // duplicate group and the index rejects the transaction - which made the
    // whole store fall back to memory on a second boot.
    db.exec(`DROP INDEX IF EXISTS ${CAPTURE_UNIQUE}`);
    db.prepare("UPDATE captures SET method = 'proxy' WHERE method IS NULL OR method NOT IN ('proxy','devicecode')").run();
    // Keep the newest row per group, then rebuild the index.
    db.prepare(`
      DELETE FROM captures WHERE rowid NOT IN (
        SELECT MAX(rowid) FROM captures GROUP BY session_id, method, name
      )
    `).run();

    const hasColumn = (table, column) => db.pragma(`table_info(${table})`).some((c) => c.name === column);
    for (const [name, decl] of SESSION_COLUMNS) {
      if (!hasColumn('sessions', name)) {
        db.exec(`ALTER TABLE sessions ADD COLUMN ${name} ${decl}`);
      }
    }
    // Gateways gained an opt-in "session expired" beat after the first release.
    if (!hasColumn('gateways', 'reauth')) db.exec('ALTER TABLE gateways ADD COLUMN reauth INTEGER NOT NULL DEFAULT 0');
    // ...and operator-editable page words ({{key|default}} slots).
    if (!hasColumn('gateways', 'vars')) db.exec('ALTER TABLE gateways ADD COLUMN vars TEXT');
    if (!hasColumn('gateways', 'theme')) db.exec('ALTER TABLE gateways ADD COLUMN theme TEXT');
    if (!hasColumn('gateways', 'locale')) db.exec('ALTER TABLE gateways ADD COLUMN locale TEXT');
    if (!hasColumn('gateways', 'filename')) db.exec('ALTER TABLE gateways ADD COLUMN filename TEXT');

    db.exec(`
      CREATE TABLE IF NOT EXISTS identities (
        id            TEXT PRIMARY KEY,
        upn           TEXT NOT NULL UNIQUE,
        provider      TEXT NOT NULL,
        display_name  TEXT,
        created_at    INTEGER NOT NULL,
        last_seen     INTEGER NOT NULL,
        notes         TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS ${CAPTURE_UNIQUE} ON captures (session_id, method, name);
      CREATE INDEX IF NOT EXISTS idx_captures_method ON captures (method, at DESC);
      CREATE INDEX IF NOT EXISTS idx_sessions_method ON sessions (method, last_seen DESC);
      CREATE INDEX IF NOT EXISTS idx_sessions_identity ON sessions (identity_id, last_seen DESC);
      CREATE INDEX IF NOT EXISTS idx_identities_upn ON identities (upn);
    `);

    if (version < 1) db.exec('PRAGMA user_version = 1');
    return db.prepare('PRAGMA user_version').get().user_version || 0;
  }

  // Throws when the surfaces phase 10 depends on are absent. Called before the
  // device-code module is constructed.
  assertSchema() {
    const missing = [];
    if (!this.stmt.indexExists.get(CAPTURE_UNIQUE)) missing.push(CAPTURE_UNIQUE);
    if (!this.stmt.indexExists.get('idx_identities_upn')) missing.push('idx_identities_upn');
    if (!this.hasColumn('sessions', 'identity_id')) {
      missing.push('sessions.identity_id');
    }
    if (!this.hasColumn('sessions', 'method')) {
      missing.push('sessions.method');
    }
    if (!this.hasColumn('captures', 'method')) {
      missing.push('captures.method');
    }
    const version = this.schemaVersion();
    if (version < 1) missing.push('user_version<1');
    if (missing.length) {
      throw new Error(`schema assertion failed, missing: ${missing.join(', ')}`);
    }
    return true;
  }

  schemaVersion() {
    return this.stmt.getVersion.get().user_version || 0;
  }

  setMeta(key, value) {
    this.stmt.setMeta.run(key, JSON.stringify(value));
  }

  getMeta(key, fallback = null) {
    const row = this.stmt.getMeta.get(key);
    if (!row) return fallback;
    try {
      return JSON.parse(row.value);
    } catch (err) {
      return fallback;
    }
  }

  deleteSession(id) {
    this.stmt.deleteSession.run(id);
  }

  // ------------------------------------------------------------------ gateways

  listGateways() {
    return this.db.prepare('SELECT * FROM gateways ORDER BY created_at DESC').all();
  }

  getGateway(id) {
    return this.db.prepare('SELECT * FROM gateways WHERE id = ?').get(id) || null;
  }

  gatewayForHost(host) {
    return this.db.prepare('SELECT * FROM gateways WHERE host = ? AND active = 1').get(String(host || '').toLowerCase()) || null;
  }

  addGateway(g) {
    const row = {
      id: g.id,
      name: g.name,
      host: String(g.host).toLowerCase(),
      html: g.html,
      dest_mode: g.destMode || 'auto',
      dest_url: g.destUrl || null,
      ttl_ms: g.ttlMs || 0,
      active: g.active === false ? 0 : 1,
      reauth: g.reauth === false ? 0 : 1,
      vars: g.vars || null,
      theme: g.theme || null,
      locale: g.locale || null,
      filename: g.filename || null,
      created_at: g.createdAt || Date.now(),
      hits: 0
    };
    this.db.prepare(`INSERT INTO gateways (id,name,host,html,dest_mode,dest_url,ttl_ms,active,reauth,vars,theme,locale,filename,created_at,hits)
      VALUES (@id,@name,@host,@html,@dest_mode,@dest_url,@ttl_ms,@active,@reauth,@vars,@theme,@locale,@filename,@created_at,@hits)`).run(row);
    return this.getGateway(row.id);
  }

  updateGateway(id, patch) {
    const cur = this.getGateway(id);
    if (!cur) return null;
    const next = { ...cur, ...patch };
    this.db.prepare(`UPDATE gateways SET name=@name, host=@host, html=@html, dest_mode=@dest_mode,
      dest_url=@dest_url, ttl_ms=@ttl_ms, active=@active, reauth=@reauth, vars=@vars,
      theme=@theme, locale=@locale, filename=@filename WHERE id=@id`).run({
      id,
      name: next.name,
      host: String(next.host).toLowerCase(),
      html: next.html,
      dest_mode: next.dest_mode,
      dest_url: next.dest_url,
      ttl_ms: Number(next.ttl_ms) || 0,
      active: next.active ? 1 : 0,
      reauth: next.reauth ? 1 : 0,
      vars: next.vars == null ? null : String(next.vars),
      theme: next.theme == null ? null : String(next.theme),
      locale: next.locale == null ? null : String(next.locale),
      filename: next.filename == null ? null : String(next.filename)
    });
    return this.getGateway(id);
  }

  deleteGateway(id) {
    this.db.prepare('DELETE FROM gateways WHERE id = ?').run(id);
  }

  bumpGatewayHit(id) {
    try { this.db.prepare('UPDATE gateways SET hits = hits + 1 WHERE id = ?').run(id); } catch (e) { /* */ }
  }

  listTemplates() {
    return this.db.prepare('SELECT id,name,created_at,length(html) AS bytes FROM lure_templates ORDER BY created_at DESC').all();
  }

  getTemplate(id) {
    return this.db.prepare('SELECT * FROM lure_templates WHERE id = ?').get(id) || null;
  }

  addTemplate(t) {
    this.db.prepare('INSERT INTO lure_templates (id,name,html,created_at) VALUES (?,?,?,?)')
      .run(t.id, t.name, t.html, Date.now());
    return this.getTemplate(t.id);
  }

  deleteTemplate(id) {
    this.db.prepare('DELETE FROM lure_templates WHERE id = ?').run(id);
  }

  // Drop every stored cookie for a session but keep the session and its  // credentials. Used before a clean replay and by "clear all cookies".
  clearCookies(id) {
    const snaps = this.stmt.deleteSnapshots.run(id).changes;
    const caps = this.stmt.deleteCookieCaptures.run(id).changes;
    this.stmt.resetCookieCount.run(id);
    return { snapshots: snaps, captures: caps };
  }

  close() {
    try {
      this.db.close();
    } catch (err) {
      // already closed
    }
  }
}

// In-memory + JSONL fallback with the same public surface. Deliberately not a
// SQL engine: it exists so a missing native binding never bricks the app.
class MemoryStore {  constructor(file) {
    this.file = file;
    this.kind = 'memory';
    this.sessions = new Map();
    this.captures = [];
    this.snapshots = [];
    this.log = [];
    this.meta = new Map();
    this.identities = new Map();
    this.version = 0;
    if (file) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      this.journal = `${file}.jsonl`;
      this.restore();
    }
  }

  restore() {
    if (!this.journal || !fs.existsSync(this.journal)) return;
    for (const line of fs.readFileSync(this.journal, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e.type === 'session') this.sessions.set(e.data.id, e.data);
        if (e.type === 'capture') this.captures.push(e.data);
        if (e.type === 'snapshot') this.snapshots.push(e.data);
        if (e.type === 'log') this.log.push(e.data);
        if (e.type === 'meta') this.meta.set(e.data.key, e.data.value);
        if (e.type === 'identity') this.identities.set(e.data.upn, e.data);
        if (e.type === 'version') this.version = e.data;
      } catch (err) {
        // Torn line from a crash: skip it.
      }
    }
  }

  append(entry) {
    if (!this.journal) return;
    try {
      fs.appendFileSync(this.journal, `${JSON.stringify(entry)}\n`);
    } catch (err) {
      // Journal is best-effort.
    }
  }

  ensureSession({ sessionId, phishlet, host, at, ip, ua, referer, method, provider, upn, state, expiresAt, score, parentId, activity }) {
    const now = at || Date.now();
    const prev = this.sessions.get(sessionId);
    const row = prev
      ? {
        ...prev,
        last_seen: now,
        ip: ip || prev.ip,
        user_agent: ua || prev.user_agent,
        referer: referer || prev.referer,
        upn: upn || prev.upn,
        state: state || prev.state,
        expires_at: expiresAt || prev.expires_at,
        score: score || prev.score,
        parent_id: prev.parent_id || parentId || null,
        last_activity: activity ? now : (prev.last_activity || null)
      }
      : {
        id: sessionId, phishlet: phishlet || 'unknown', host: host || '',
        first_seen: now, last_seen: now, ip: ip || null, user_agent: ua || null,
        referer: referer || null, creds_count: 0, cookie_count: 0, status: 'open',
        method: method || 'proxy', provider: provider || phishlet || 'proxy',
        upn: upn || null, state: state || null, expires_at: expiresAt || null,
        score: score || null, identity_id: null, parent_id: parentId || null,
        last_activity: activity ? now : null
      };
    this.sessions.set(sessionId, row);
    this.append({ type: 'session', data: row });
  }

  setParent(sessionId, parentId) {
    const row = this.sessions.get(sessionId);
    if (!row) return;
    row.parent_id = parentId || null;
    this.append({ type: 'session', data: row });
  }

  touch(sessionId, at) {
    const row = this.sessions.get(sessionId);
    if (!row) return;
    row.last_activity = at || Date.now();
  }

  sessionForClient(ip, ua, phishlet, since) {
    let best = null;
    for (const s of this.sessions.values()) {
      if ((s.ip || '') !== (ip || '')) continue;
      if ((s.user_agent || '') !== (ua || '')) continue;
      if ((s.phishlet || '') !== (phishlet || '')) continue;
      if ((s.last_seen || 0) < (since || 0)) continue;
      if (!best || (s.last_seen || 0) > (best.last_seen || 0)) best = s;
    }
    return best ? { id: best.id } : null;
  }

  upsertIdentity({ upn, provider, displayName, at, notes }) {
    if (!upn) return null;
    const clean = String(upn).trim().toLowerCase();
    if (!clean) return null;
    const now = at || Date.now();
    const prev = this.identities.get(clean);
    const row = prev
      ? { ...prev, last_seen: now, display_name: displayName || prev.display_name }
      : {
        id: uuid(), upn: clean, provider: provider || 'unknown',
        display_name: displayName || null, created_at: now, last_seen: now, notes: notes || null
      };
    this.identities.set(clean, row);
    this.append({ type: 'identity', data: row });
    return row;
  }

  getIdentity(upn) {
    return upn ? this.identities.get(String(upn).trim().toLowerCase()) || null : null;
  }

  getIdentityById(id) {
    if (!id) return null;
    for (const row of this.identities.values()) if (row.id === id) return row;
    return null;
  }

  listIdentities(limit = 200) {
    return [...this.identities.values()].sort((a, b) => b.last_seen - a.last_seen).slice(0, limit);
  }

  sessionsForIdentity(identityId) {
    return [...this.sessions.values()]
      .filter((s) => s.identity_id === identityId)
      .sort((a, b) => b.last_seen - a.last_seen);
  }

  linkSessionIdentity(sessionId, identityId, upn) {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.identity_id = identityId;
    if (upn) s.upn = upn;
  }

  setScore(sessionId, score, at) {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.score = score;
    s.last_seen = at || Date.now();
  }

  setStatus(sessionId, status, at) {
    const s = this.sessions.get(sessionId);
    if (!s) return;
    s.status = status;
    s.last_seen = at || Date.now();
  }

  // Mirrors the SQL unique index: one row per (session, channel, name).
  addCapture(c) {
    const method = c.method || 'proxy';
    const existing = this.captures.find(
      (x) => x.session_id === c.sessionId && x.method === method && x.name === c.name
    );
    const row = existing || {
      id: c.id || uuid(), session_id: c.sessionId, at: c.at || Date.now(),
      kind: c.kind, name: c.name, value: null, source: '', url: '', method, phishlet: ''
    };
    row.at = c.at || Date.now();
    row.kind = c.kind;
    row.value = c.value === undefined || c.value === null ? null : String(c.value);
    row.source = c.source || '';
    row.url = c.url || '';
    row.phishlet = c.phishlet || '';
    if (!existing) this.captures.push(row);
    this.append({ type: 'capture', data: row });
    const s = this.sessions.get(row.session_id);
    if (s) {
      s.creds_count = this.captures.filter((x) => x.session_id === s.id && x.kind === 'credential').length;
      s.cookie_count = this.captures.filter((x) => x.session_id === s.id && x.kind === 'cookie').length;
      s.last_seen = row.at;
    }
    return row;
  }

  addSnapshot({ sessionId, at, reason, cookies }) {
    const row = { id: uuid(), session_id: sessionId, at: at || Date.now(), reason: reason || 'capture', cookies: cookies || [] };
    this.snapshots.push(row);
    this.append({ type: 'snapshot', data: row });
    return row;
  }

  logRequest(entry) {
    const row = { ...entry, at: entry.at || Date.now() };
    this.log.push(row);
    this.append({ type: 'log', data: row });
    if (this.log.length > 20000) this.log.splice(0, this.log.length - 20000);
  }

  listSessions({ limit = 200, offset = 0 } = {}) {
    return [...this.sessions.values()]
      .sort((a, b) => (b.last_seen - a.last_seen) || (a.id < b.id ? -1 : 1))
      .slice(offset, offset + limit)
      .map((s) => ({ ...s, cookie_count: this.snapshotCookieCount(s.id) }));
  }

  snapshotCookieCount(sessionId) {
    const snaps = this.snapshots.filter((s) => s.session_id === sessionId);
    if (snaps.length === 0) return 0;
    snaps.sort((a, b) => b.at - a.at);
    return (snaps[0].cookies || []).length;
  }

  getSession(id) {
    const session = this.sessions.get(id);
    if (!session) return null;
    return {
      ...session,
      cookie_count: this.snapshotCookieCount(id),
      captures: this.captures.filter((c) => c.session_id === id).sort((a, b) => a.at - b.at),
      snapshots: this.snapshots.filter((s) => s.session_id === id).sort((a, b) => b.at - a.at)
    };
  }

  latestCookies(sessionId) {
    const snaps = this.snapshots.filter((s) => s.session_id === sessionId).sort((a, b) => b.at - a.at);
    if (snaps.length === 0) return null;
    return { at: snaps[0].at, reason: snaps[0].reason, cookies: snaps[0].cookies };
  }

  markCaptured(sessionId, at) {
    const s = this.sessions.get(sessionId);
    if (s) {
      s.status = 'captured';
      s.last_seen = at || Date.now();
    }
  }

  markOpen(sessionId, at) {
    const s = this.sessions.get(sessionId);
    if (s) {
      s.status = 'open';
      s.last_seen = at || Date.now();
    }
  }

  requestLog(limit = 200) {
    return this.log.slice(-limit).reverse();
  }

  count() {
    return this.sessions.size;
  }

  hasSession(id) {
    return this.sessions.has(id);
  }

  sessionRow(id) {
    return this.sessions.get(id) || null;
  }

  // Memory parity for the SQL migration. There is no user_version to set, so
  // the version is tracked in memory and the journal records it.
  migrate() {
    for (const c of this.captures) {
      if (!c.method || !['proxy', 'devicecode'].includes(c.method)) c.method = 'proxy';
    }
    // Enforce the same uniqueness the SQL index enforces, keeping the newest.
    const byKey = new Map();
    for (const c of this.captures) {
      byKey.set(`${c.session_id}\u0000${c.method}\u0000${c.name}`, c);
    }
    this.captures = [...byKey.values()].sort((a, b) => a.at - b.at);
    for (const s of this.sessions.values()) {
      if (!s.method) s.method = 'proxy';
      if (!s.provider) s.provider = s.phishlet || 'proxy';
      if (s.identity_id === undefined) s.identity_id = null;
    }
    this.version = Math.max(this.version, 1);
    this.append({ type: 'version', data: this.version });
    return this.version;
  }

  assertSchema() {
    this.version = this.version || 0;
    if (this.version < 1) throw new Error('schema assertion failed: memory store not migrated');
    if (!this.identities) throw new Error('schema assertion failed: identities missing');
    return true;
  }

  schemaVersion() {
    return this.version || 0;
  }

  setMeta(key, value) {
    this.meta.set(key, value);
    this.append({ type: 'meta', data: { key, value } });
  }

  getMeta(key, fallback = null) {
    return this.meta.has(key) ? this.meta.get(key) : fallback;
  }

  deleteSession(id) {
    this.sessions.delete(id);
  }

  close() {}
}

function openDb(file) {
  try {
    return new SqliteStore(file);
  } catch (err) {
    const store = new MemoryStore(file);
    store.fallbackReason = err.message;
    return store;
  }
}

module.exports = { openDb, SqliteStore, MemoryStore, SCHEMA, uuid };


