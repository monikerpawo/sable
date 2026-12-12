'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { openDb, MemoryStore, SqliteStore } = require('../src/main/db');

function tmpFile(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-db-'));
  return path.join(dir, name);
}

test('sqlite store creates schema and persists a session', () => {
  const file = tmpFile('t.sqlite');
  const db = openDb(file);
  db.ensureSession({ sessionId: 's1', phishlet: 'microsoft', host: 'login.sable.test', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'username', value: 'a@b.c', source: 'body_form' });
  const got = db.getSession('s1');
  assert.strictEqual(got.captures.length, 1);
  assert.strictEqual(got.captures[0].value, 'a@b.c');
  db.close();

  const reopened = openDb(file);
  const again = reopened.getSession('s1');
  assert.ok(again, 'session survives reopen');
  assert.strictEqual(again.captures.length, 1);
  reopened.close();
});

test('a session can carry a parent capture, and setParent detaches it', () => {
  const file = tmpFile('t.sqlite');
  const db = openDb(file);
  db.ensureSession({ sessionId: 'root', phishlet: 'microsoft', host: 'h', at: 1000 });
  db.ensureSession({ sessionId: 'kid', phishlet: 'microsoft', host: 'h', at: 2000, parentId: 'root' });
  assert.strictEqual(db.getSession('kid').parent_id, 'root');
  assert.strictEqual(db.getSession('root').parent_id, null, 'a root has no parent');
  // The kid captures its own credentials -> it becomes a capture of its own.
  db.setParent('kid', null);
  assert.strictEqual(db.getSession('kid').parent_id, null);
  // Re-upserting keeps the stored parent (COALESCE), it does not wipe it.
  db.ensureSession({ sessionId: 'kid2', phishlet: 'microsoft', host: 'h', at: 3000, parentId: 'root' });
  db.ensureSession({ sessionId: 'kid2', phishlet: 'microsoft', host: 'h', at: 4000 });
  assert.strictEqual(db.getSession('kid2').parent_id, 'root');
  db.close();
});

test('keepalive touches move last_seen but not last_activity', () => {
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'microsoft', host: 'h', at: 1000, activity: true });
  assert.strictEqual(db.getSession('s1').last_activity, 1000);
  // A keepalive re-upsert bumps last_seen only.
  db.ensureSession({ sessionId: 's1', phishlet: 'microsoft', host: 'h', at: 5000 });
  assert.strictEqual(db.getSession('s1').last_seen, 5000);
  assert.strictEqual(db.getSession('s1').last_activity, 1000, 'server-side touch did not look like the victim');
  // A capture (victim activity) moves it.
  db.touch('s1', 9000);
  assert.strictEqual(db.getSession('s1').last_activity, 9000);
  db.close();
});

test('captures are unique per (session, channel, name); the newest wins', () => {  // Phase 10 made this an upsert: one row per (session, channel, name), so a
  // re-captured field updates in place instead of piling up, and the two
  // channels can coexist on one session. The immutable record lives in
  // snapshots; this table is the current value.
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'google', host: 'h', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'password', value: 'one' });
  db.addCapture({ sessionId: 's1', at: 2000, kind: 'credential', name: 'password', value: 'two' });
  const got = db.getSession('s1');
  assert.deepStrictEqual(got.captures.map((c) => c.value), ['two']);
  assert.strictEqual(got.captures[0].at, 2000, 'the newest write is the one kept');

  // A different name, and a different channel, each get their own row.
  db.addCapture({ sessionId: 's1', at: 3000, kind: 'credential', name: 'username', value: 'u' });
  db.addCapture({ sessionId: 's1', at: 4000, kind: 'token', name: 'password', value: 'dc', method: 'devicecode' });
  const rows = db.getSession('s1').captures.map((c) => `${c.method}:${c.name}=${c.value}`);
  assert.deepStrictEqual(rows.sort(), ['devicecode:password=dc', 'proxy:password=two', 'proxy:username=u']);
  db.close();
});

test('captures default to the proxy channel', () => {
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'google', host: 'h', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'u', value: 'v' });
  assert.strictEqual(db.getSession('s1').captures[0].method, 'proxy');
  db.close();
});

test('snapshots keep the jar at capture time', () => {
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'yahoo', host: 'h', at: 1000 });
  db.addSnapshot({ sessionId: 's1', at: 1000, reason: 'credential', cookies: [{ name: 'A1', value: 'x' }] });
  db.addSnapshot({ sessionId: 's1', at: 2000, reason: 'refresh', cookies: [{ name: 'A1', value: 'y' }] });
  const latest = db.latestCookies('s1');
  assert.strictEqual(latest.cookies[0].value, 'y');
  assert.strictEqual(db.getSession('s1').snapshots.length, 2);
  db.close();
});

test('pruning snapshots keeps the newest jar per session', () => {
  const db = openDb(tmpFile('t.sqlite'));
  for (const id of ['s1', 's2']) {
    db.ensureSession({ sessionId: id, phishlet: 'yahoo', host: 'h', at: 1000 });
    db.addSnapshot({ sessionId: id, at: 1000, reason: 'credential', cookies: [{ name: 'A1', value: 'old' }] });
    db.addSnapshot({ sessionId: id, at: 2000, reason: 'refresh', cookies: [{ name: 'A1', value: 'new' }] });
  }
  // Every fixed `at` above is older than the retention window.
  assert.strictEqual(db.pruneSnapshots(3), 2);
  assert.strictEqual(db.getSession('s1').snapshots.length, 1);
  assert.strictEqual(db.latestCookies('s1').cookies[0].value, 'new', 'the newest jar survives');
  assert.strictEqual(db.latestCookies('s2').cookies[0].value, 'new');
  // A recent snapshot is kept; older history for the session goes.
  db.addSnapshot({ sessionId: 's1', at: Date.now(), reason: 'refresh', cookies: [{ name: 'A1', value: 'live' }] });
  assert.strictEqual(db.pruneSnapshots(3), 1);
  assert.strictEqual(db.getSession('s1').snapshots.length, 1);
  assert.strictEqual(db.latestCookies('s1').cookies[0].value, 'live');
  db.close();
});

test('session listing is newest-first and paged', () => {
  const db = openDb(tmpFile('t.sqlite'));
  for (let i = 0; i < 5; i++) {
    db.ensureSession({ sessionId: `s${i}`, phishlet: 'microsoft', host: 'h', at: 1000 + i });
  }
  const page = db.listSessions({ limit: 2, offset: 0 });
  assert.deepStrictEqual(page.map((s) => s.id), ['s4', 's3']);
  const next = db.listSessions({ limit: 2, offset: 2 });
  assert.deepStrictEqual(next.map((s) => s.id), ['s2', 's1']);
  db.close();
});

test('markCaptured flips status and stamps last_seen', () => {
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'microsoft', host: 'h', at: 1000 });
  db.markCaptured('s1', 5000);
  const s = db.getSession('s1');
  assert.strictEqual(s.status, 'captured');
  assert.strictEqual(s.last_seen, 5000);
  db.close();
});

test('request log is capped and newest-first', () => {
  const db = openDb(tmpFile('t.sqlite'));
  for (let i = 0; i < 10; i++) {
    db.logRequest({ at: 1000 + i, method: 'GET', host: 'h', url: `/${i}`, status: 200 });
  }
  const tail = db.requestLog(3);
  assert.strictEqual(tail.length, 3);
  assert.strictEqual(tail[0].url, '/9');
  db.close();
});

test('deleting a session cascades to captures and snapshots', () => {
  const db = openDb(tmpFile('t.sqlite'));
  db.ensureSession({ sessionId: 's1', phishlet: 'microsoft', host: 'h', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'username', value: 'a' });
  db.addSnapshot({ sessionId: 's1', at: 1000, reason: 'credential', cookies: [] });
  db.deleteSession('s1');
  assert.strictEqual(db.getSession('s1'), null);
  assert.strictEqual(db.count(), 0);
  db.close();
});

test('meta key/value survives a reopen (WAL durability)', () => {
  const file = tmpFile('t.sqlite');
  const db = openDb(file);
  db.setMeta('baseDomain', { value: 'sable.example' });
  db.close();
  const reopened = openDb(file);
  assert.deepStrictEqual(reopened.getMeta('baseDomain'), { value: 'sable.example' });
  assert.strictEqual(reopened.getMeta('missing', 'fallback'), 'fallback');
  reopened.close();
});

test('memory store mirrors the sqlite surface', () => {
  const db = new MemoryStore(tmpFile('m.db'));
  db.ensureSession({ sessionId: 's1', phishlet: 'google', host: 'h', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'username', value: 'a@b.c' });
  db.addSnapshot({ sessionId: 's1', at: 1000, reason: 'credential', cookies: [{ name: 'SAPISID', value: 'v' }] });
  db.markCaptured('s1', 1000);
  const s = db.getSession('s1');
  assert.strictEqual(s.status, 'captured');
  assert.strictEqual(s.captures.length, 1);
  assert.strictEqual(db.latestCookies('s1').cookies[0].name, 'SAPISID');
  assert.strictEqual(db.count(), 1);
});

test('memory store journal replays after a restart', () => {
  const file = tmpFile('journal.db');
  const db = new MemoryStore(file);
  db.ensureSession({ sessionId: 's1', phishlet: 'yahoo', host: 'h', at: 1000 });
  db.addCapture({ sessionId: 's1', at: 1000, kind: 'credential', name: 'username', value: 'z' });
  const replayed = new MemoryStore(file);
  assert.ok(replayed.getSession('s1'));
  assert.strictEqual(replayed.getSession('s1').captures[0].value, 'z');
});

test('openDb falls back to memory when the native binding is broken', () => {
  const file = tmpFile('fallback.sqlite');
  const original = require.cache[require.resolve('better-sqlite3')];
  // Simulate an ABI failure without touching the real install.
  const Module = require('node:module');
  const origLoad = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (request === 'better-sqlite3') throw new Error('simulated ABI mismatch');
    return origLoad.call(this, request, parent, isMain);
  };
  try {
    const db = openDb(file);
    assert.strictEqual(db.kind, 'memory');
    assert.match(db.fallbackReason, /ABI/);
    db.close();
  } finally {
    Module._load = origLoad;
    if (original) require.cache[require.resolve('better-sqlite3')] = original;
  }
});

test('migration survives verb-method rows WITH the unique index in place', () => {
  // The real-world case: a database that already has the unique index, and
  // capture rows whose `method` is an HTTP verb. Rewriting them to 'proxy' while
  // the index exists collides, the store constructor throws, and openDb falls
  // back to memory - losing every lure and session on the next boot.
  const Database = require('better-sqlite3');
  const file = tmpFile('legacy-indexed.sqlite');
  const raw = new Database(file);
  raw.exec(`
    CREATE TABLE sessions (id TEXT PRIMARY KEY, phishlet TEXT NOT NULL, host TEXT NOT NULL,
      first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT, user_agent TEXT, referer TEXT,
      creds_count INTEGER NOT NULL DEFAULT 0, cookie_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open');
    CREATE TABLE captures (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL,
      name TEXT NOT NULL, value TEXT, source TEXT, url TEXT, method TEXT, phishlet TEXT);
    CREATE TABLE snapshots (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, at INTEGER NOT NULL, reason TEXT NOT NULL, cookies_json TEXT NOT NULL);
    CREATE TABLE request_log (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, at INTEGER NOT NULL, method TEXT, host TEXT, url TEXT, status INTEGER, upstream TEXT, bytes INTEGER, ms INTEGER, phishlet TEXT, note TEXT);
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    CREATE UNIQUE INDEX idx_captures_channel_name ON captures (session_id, method, name);
    PRAGMA user_version = 1;
  `);
  raw.prepare('INSERT INTO sessions (id,phishlet,host,first_seen,last_seen) VALUES (?,?,?,?,?)').run('s1', 'microsoft', 'h', 1, 1);
  // Two rows, same name, DIFFERENT verb methods - fine while they differ, a
  // collision the moment both become 'proxy'.
  raw.prepare('INSERT INTO captures (id,session_id,at,kind,name,value,method) VALUES (?,?,?,?,?,?,?)').run('c1', 's1', 1, 'credential', 'username', 'old', 'GET');
  raw.prepare('INSERT INTO captures (id,session_id,at,kind,name,value,method) VALUES (?,?,?,?,?,?,?)').run('c2', 's1', 2, 'credential', 'username', 'new', 'POST');
  raw.close();

  const db = openDb(file);
  assert.strictEqual(db.kind, 'sqlite', `fell back to memory: ${db.fallbackReason}`);
  const caps = db.getSession('s1').captures;
  assert.strictEqual(caps.length, 1, 'duplicates must collapse');
  assert.strictEqual(caps[0].method, 'proxy');
  assert.strictEqual(caps[0].value, 'new', 'the newest row survives');
  assert.strictEqual(db.assertSchema(), true);
  db.close();
});

test('SqliteStore uses WAL journal mode', () => {
  const db = openDb(tmpFile('wal.sqlite'));
  assert.strictEqual(db.kind, 'sqlite');
  assert.strictEqual(db.db.pragma('journal_mode', { simple: true }), 'wal');
  db.close();
});

test('migration is idempotent and sets the schema version', () => {
  const file = tmpFile('migrate.sqlite');
  const db = openDb(file);
  assert.strictEqual(db.schemaVersion(), 1);
  assert.strictEqual(db.migrate(), 1, 'a second migration is a no-op');
  assert.strictEqual(db.assertSchema(), true);
  db.close();
  const again = openDb(file);
  assert.strictEqual(again.schemaVersion(), 1, 'version survives a reopen');
  assert.strictEqual(again.migrate(), 1);
  again.close();
});

test('assertSchema throws on an unmigrated store', () => {
  const { MemoryStore } = require('../src/main/db');
  const store = new MemoryStore(tmpFile('assert.db'));
  assert.throws(() => store.assertSchema(), /not migrated/);
  store.migrate();
  assert.strictEqual(store.assertSchema(), true);
});
