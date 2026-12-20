'use strict';

// Nightly database backup with retention.
//
// Runs inside the container (better-sqlite3 is the app's own driver, so the copy
// is a real SQLite online backup, not a file copy that can tear). Intended for a
// systemd timer; see deploy/aitm-backup.*. The output dir is mounted, so it lives
// outside ./data and survives a wipe of the live DB.

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { pipeline } = require('stream');
const Database = require('better-sqlite3');
const { dataDir } = require('../src/main/paths');

const KEEP_DAYS = Number(process.env.SABLE_BACKUP_KEEP_DAYS || process.env.AITM_BACKUP_KEEP_DAYS) || 7;
const OUT = process.env.SABLE_BACKUP_DIR || process.env.AITM_BACKUP_DIR || '/backups';

function stamp(d = new Date()) {
  return d.toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const sources = ['sable.sqlite', 'aitm.sqlite']
    .map((f) => path.join(dataDir(), f))
    .filter((f) => fs.existsSync(f));
  if (!sources.length) {
    console.log(`no database in ${dataDir()} - nothing to back up`);
    return;
  }

  for (const src of sources) {
    const name = `${path.basename(src, '.sqlite')}-${stamp()}.sqlite.gz`;
    const tmp = path.join(OUT, `.${name}.partial`);
    const live = new Database(src, { readonly: true });
    const target = path.join(OUT, name.slice(0, -3));
    await live.backup(target);
    live.close();
    await new Promise((resolve, reject) => {
      pipeline(fs.createReadStream(target), zlib.createGzip({ level: 9 }), fs.createWriteStream(tmp),
        (err) => (err ? reject(err) : resolve()));
    });
    fs.renameSync(tmp, path.join(OUT, name));
    fs.unlinkSync(target);
    console.log(`backed up ${path.basename(src)} -> ${name} (${Math.round(fs.statSync(path.join(OUT, name)).size / 1024)} KiB)`);
  }

  // Retention: drop anything older than KEEP_DAYS, plus stray partials. An entry
  // can be a DIRECTORY (an old `code-*` artifact dump lives in /backups), and
  // unlinkSync on one aborted the prune every night - the backups then piled up
  // until the disk was full.
  const cutoff = Date.now() - KEEP_DAYS * 86400e3;
  for (const f of fs.readdirSync(OUT)) {
    const p = path.join(OUT, f);
    let st;
    try { st = fs.statSync(p); } catch (err) { continue; }
    if (f.endsWith('.partial') || st.mtimeMs < cutoff) {
      fs.rmSync(p, { recursive: true, force: true });
      console.log(`pruned ${f}`);
    }
  }
  const left = fs.readdirSync(OUT).filter((f) => f.endsWith('.sqlite.gz')).length;
  console.log(`${left} backup(s) kept (${KEEP_DAYS} day retention)`);
}

main().catch((err) => {
  console.error('backup failed:', err.message);
  process.exit(1);
});
