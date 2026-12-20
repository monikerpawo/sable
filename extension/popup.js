'use strict';

const STORE = 'sable_settings';
const $ = (id) => document.getElementById(id);
const out = $('out');
let jar = [];
let pendingUrl = ''; // the app URL a loaded plan carries, if any
// jar rows: { name, value, domain?, url?, path, secure, httpOnly, sameSite, expires }

// Minimal stub so the popup can be opened straight from disk for a layout check;
// inside a browser `C` is the real chrome/browser API. Storage is backed by
// localStorage so the whole flow is testable outside an extension too.
const C = (typeof chrome !== 'undefined' && chrome.storage) ? chrome : {
  storage: {
    local: {
      get: (k, cb) => { try { cb(JSON.parse(localStorage.getItem('sable_preview') || '{}')); } catch (e) { cb({}); } },
      set: (o, cb) => { localStorage.setItem('sable_preview', JSON.stringify(o)); if (cb) cb(); }
    }
  },
  runtime: { id: 'preview', getManifest: () => ({ version: 'dev' }), sendMessage: (m, cb) => cb && cb({ ok: false, error: 'no extension runtime' }) }
};
if (typeof browser !== 'undefined' && browser.storage) window.chrome = browser;

function say(text, kind) { out.textContent = text; out.className = kind || ''; }

function renderJar() {
  const body = $('jar');
  body.textContent = '';
  $('jempty').style.display = jar.length ? 'none' : '';
  jar.forEach((c, i) => {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td class="mono"><input type="text" data-f="name" size="1"></td>'
      + '<td><input type="text" data-f="value"></td>'
      + '<td class="mono"><input type="text" data-f="scope"></td>'
      + '<td class="mono"><input type="text" data-f="path"></td>'
      + '<td><input class="ck" type="checkbox" data-f="secure"></td>'
      + '<td><input class="ck" type="checkbox" data-f="httpOnly"></td>'
      + '<td><button class="del" title="Remove">&times;</button></td>';
    const inputs = tr.querySelectorAll('input');
    inputs[0].value = c.name;
    inputs[1].value = c.value;
    inputs[2].value = c.domain || c.url || '';
    inputs[3].value = c.path || '/';
    inputs[4].checked = c.secure !== false;
    inputs[5].checked = Boolean(c.httpOnly);
    inputs[0].addEventListener('input', (e) => { c.name = e.target.value; });
    inputs[1].addEventListener('input', (e) => { c.value = e.target.value; });
    inputs[2].addEventListener('input', (e) => {
      const v = e.target.value.trim();
      c.domain = v.startsWith('.') ? v : '';
      c.url = v && !c.domain ? v : '';
    });
    inputs[3].addEventListener('input', (e) => { c.path = e.target.value || '/'; });
    inputs[4].addEventListener('change', (e) => { c.secure = e.target.checked; });
    inputs[5].addEventListener('change', (e) => { c.httpOnly = e.target.checked; });
    tr.querySelector('.del').addEventListener('click', () => { jar.splice(i, 1); renderJar(); });
    body.appendChild(tr);
  });
}

function addRows(list) {
  for (const c of list) if (c.name && (c.domain || c.url)) jar.push(c);
  renderJar();
}

function basic(user, pass) { return 'Basic ' + btoa(`${user}:${pass}`); }

// The key wins: no Authorization header means Firefox has no Basic challenge to
// answer, which is what used to abort the fetch before it was even sent.
function authHeaders(s) {
  if (s.key) return { 'x-sable-key': s.key };
  return s.user ? { authorization: basic(s.user, s.pass || '') } : {};
}

function explain(err) {
  const text = err && err.name ? `${err.name}: ${err.message}` : String(err);
  if (err && err.name === 'AbortError') return text + ' - check the URL, then use Test in Setup';
  return text;
}

function loadSettings(cb) { C.storage.local.get(STORE, (got) => cb((got && got[STORE]) || {})); }

loadSettings((s) => {
  $('base').value = s.base || '';
  $('user').value = s.user || '';
  $('pass').value = s.pass || '';
  $('key').value = s.key || '';
  $('eid').textContent = C.runtime.id;
  $('ver').textContent = 'v' + C.runtime.getManifest().version;
});

// Tabs
document.querySelectorAll('.tabs button').forEach((b) => {
  b.addEventListener('click', () => {
    document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('on', x === b));
    document.querySelectorAll('.pane').forEach((p) => p.classList.toggle('on', p.id === 'pane-' + b.dataset.tab));
  });
});

$('save').addEventListener('click', () => {
  C.storage.local.set({ [STORE]: { base: $('base').value.trim(), user: $('user').value.trim(), pass: $('pass').value, key: $('key').value.trim() } }, () => say('saved', 'ok'));
});

// Reachability then authorisation, as two steps so the message names the failing
// half. /healthz needs no auth; a probe id on the ticket route proves the key.
$('test').addEventListener('click', async () => {
  const base = String($('base').value.trim()).replace(/\/$/, '');
  if (!base) return say('set the admin URL first', 'bad');
  say('testing…');
  try {
    const h = await fetch(`${base}/healthz`, { cache: 'no-store' });
    if (!h.ok) return say(`URL answers ${h.status} - is that the admin host?`, 'bad');
    const r = await fetch(`${base}/api/replay-ticket/__probe__`, {
      method: 'POST',
      headers: authHeaders({ key: $('key').value.trim(), user: $('user').value.trim(), pass: $('pass').value })
    });
    if (r.status === 401) return say('URL ok, but the key/credentials were rejected', 'bad');
    say(`ok - reachable, authorised (probe answered ${r.status})`, 'ok');
  } catch (err) { say(explain(err), 'bad'); }
});

// Mint a ticket with the operator's credentials, then reuse the same replay path
// the dashboard uses. The popup never sees cookie values, only the ticket.
$('go').addEventListener('click', () => {
  loadSettings((s) => {
    const sid = $('sid').value.trim();
    if (!s.base) return say('set the admin URL in Setup first', 'bad');
    if (!sid) return say('paste a session id', 'bad');
    $('go').disabled = true;
    fetch(`${String(s.base).replace(/\/$/, '')}/api/replay-ticket/${encodeURIComponent(sid)}`, {
      method: 'POST',
      headers: authHeaders(s)
    }).then((res) => res.json().catch(() => ({})).then((b) => {
      if (!res.ok || !b.ticket) throw new Error(b.error || `ticket answered ${res.status}`);
      return b;
    })).then((b) => {
      C.runtime.sendMessage({ type: 'sable-replay', ticket: b.ticket, api: s.base }, (r) => {
        $('go').disabled = false;
        if (!r || !r.ok) return say((r && r.error) || 'replay failed', 'bad');
        say(`planted ${r.planted} cookie(s)${r.failed.length ? `, ${r.failed.length} failed` : ''}\n${r.url}`, 'ok');
      });
    }).catch((err) => { $('go').disabled = false; say(explain(err), 'bad'); });
  });
});

$('load').addEventListener('click', () => {
  loadSettings((s) => {
    const sid = $('sid').value.trim();
    if (!s.base || !sid) return say('need the admin URL and a session id', 'bad');
    fetch(`${String(s.base).replace(/\/$/, '')}/api/replay-ticket/${encodeURIComponent(sid)}`, { method: 'POST', headers: authHeaders(s) })
      .then((res) => res.json())
      .then((b) => {
        if (!b.ticket) throw new Error(b.error || 'no ticket');
        return fetch(`${String(s.base).replace(/\/$/, '')}/rt/${b.ticket}.json`);
      })
      .then((res) => res.json())
      .then((plan) => {
        jar = (plan.cookies || []).map((c) => ({ ...c, sameSite: JAR.normSame(c.sameSite) }));
        pendingUrl = plan.url || '';
        renderJar();
        say(`${jar.length} cookie(s) loaded${pendingUrl ? ' for ' + pendingUrl : ''} - plant to open`, 'ok');
      })
      .catch((err) => say(explain(err), 'bad'));
  });
});

$('import').addEventListener('click', () => {
  const text = $('paste').value.trim();
  if (!text) return;
  try {
    const list = text.startsWith('{') || text.startsWith('[') ? JAR.parseJson(text) : JAR.parseHeader(text, $('host').value);
    addRows(list);
    say(`imported ${list.length} - check the scopes, then plant`, 'ok');
  } catch (err) { say(String(err.message || err), 'bad'); }
});

$('add').addEventListener('click', () => { jar.push({ name: '', value: '', path: '/', secure: true, httpOnly: false, sameSite: '' }); renderJar(); });
$('preset').addEventListener('change', (e) => { if (e.target.value) $('host').value = e.target.value; });
$('clear').addEventListener('click', () => { jar = []; pendingUrl = ''; renderJar(); say('cleared', 'ok'); });

$('plant').addEventListener('click', () => {
  const list = jar.filter((c) => c.name && (c.domain || c.url));
  if (!list.length) return say('nothing to plant - each cookie needs a name and a domain or url', 'bad');
  C.runtime.sendMessage({ type: 'sable-plant', cookies: list, url: pendingUrl }, (r) => {
    if (!r || !r.ok) return say((r && r.error) || 'plant failed', 'bad');
    const opened = pendingUrl ? `\nopened ${pendingUrl}` : '';
    say(`planted ${r.planted}${r.failed.length ? `, failed ${r.failed.length}: ${r.failed.join(', ')}` : ''}${opened}`, r.failed.length ? 'bad' : 'ok');
  });
});
