'use strict';

const STORE = 'sable_settings';
const $ = (id) => document.getElementById(id);
const out = $('out');

function say(text, kind) {
  out.textContent = text;
  out.className = kind || '';
}

function basic(user, pass) {
  return 'Basic ' + btoa(`${user}:${pass}`);
}

async function load() {
  const got = await chrome.storage.local.get(STORE);
  const s = got[STORE] || {};
  $('base').value = s.base || '';
  $('user').value = s.user || '';
  $('pass').value = s.pass || '';
  $('eid').textContent = chrome.runtime.id;
}

$('save').addEventListener('click', async () => {
  const s = { base: $('base').value.trim(), user: $('user').value.trim(), pass: $('pass').value };
  await chrome.storage.local.set({ [STORE]: s });
  say('saved', 'ok');
});

// Mint a ticket with the operator's own credentials, then hand it to the same
// replay path the dashboard uses. The popup never sees cookie values, only the
// ticket, so a stale jar never sits in extension storage.
$('go').addEventListener('click', async () => {
  const got = await chrome.storage.local.get(STORE);
  const s = got[STORE] || {};
  const sid = $('sid').value.trim();
  if (!s.base) return say('set the admin URL and save first', 'bad');
  if (!sid) return say('paste a session id', 'bad');
  $('go').disabled = true;
  try {
    const res = await fetch(`${String(s.base).replace(/\/$/, '')}/api/replay-ticket/${encodeURIComponent(sid)}`, {
      method: 'POST',
      headers: s.user ? { authorization: basic(s.user, s.pass || '') } : {}
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !body.ticket) throw new Error(body.error || `ticket answered ${res.status}`);
    const r = await chrome.runtime.sendMessage({ type: 'sable-replay', ticket: body.ticket, api: s.base });
    if (!r || !r.ok) throw new Error((r && r.error) || 'replay failed');
    say(`planted ${r.planted} cookie(s)${r.failed.length ? `, ${r.failed.length} failed` : ''}\n${r.url}`, 'ok');
  } catch (err) {
    say(String(err && err.message || err), 'bad');
  } finally {
    $('go').disabled = false;
  }
});

load();
