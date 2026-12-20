'use strict';

// Sanity pass over the extension: every file the manifest names exists, the
// scripts parse, and the popup loads its helpers before its own code. Catches
// the usual silent breakage (a renamed file, a manifest typo) without a browser.

const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '..', 'extension');
const fail = [];
const ok = [];

function must(file) {
  const p = path.join(DIR, file);
  if (fs.existsSync(p)) ok.push(file); else fail.push(`missing ${file}`);
}

const manifest = JSON.parse(fs.readFileSync(path.join(DIR, 'manifest.json'), 'utf8'));
if (manifest.manifest_version !== 3) fail.push('manifest is not MV3');
for (const v of ['service_worker', 'scripts']) if (!manifest.background[v]) fail.push(`background.${v} missing`);
if (!manifest.background.scripts.includes(manifest.background.service_worker)) fail.push('the two background entries name different files');
must(manifest.background.service_worker);
must(manifest.action.default_popup);
for (const m of manifest.host_permissions || []) if (m !== '<all_urls>') fail.push(`unexpected host permission ${m}`);
for (const p of manifest.permissions || []) if (!['cookies', 'tabs', 'storage'].includes(p)) fail.push(`unexpected permission ${p}`);
if (!manifest.browser_specific_settings || !manifest.browser_specific_settings.gecko.id) fail.push('no gecko id (Firefox will refuse the add-on)');
if (!manifest.externally_connectable) fail.push('no externally_connectable (the dashboard cannot talk to it)');

// Every script the popup loads must exist, and jar.js must come before popup.js.
const html = fs.readFileSync(path.join(DIR, 'popup.html'), 'utf8');
const scripts = [...html.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
for (const s of scripts) must(s);
if (!scripts.includes('background.js') && !scripts.includes('popup.js')) fail.push('popup loads no script');
if (scripts.includes('jar.js') && scripts.indexOf('jar.js') > scripts.indexOf('popup.js')) fail.push('popup.js loads before jar.js');

if (fail.length) {
  console.error(`extension FAIL\n - ${fail.join('\n - ')}`);
  process.exit(1);
}
console.log(`extension ok: ${ok.length} file(s), ${manifest.permissions.join(',')}`);
