'use strict';

// Sable Replay - background page (Chrome service worker and Firefox event page
// share this file; everything here is callback-style so it runs under chrome.*
// in both browsers).
//
// Three entry points, one implementation:
//   * a ticket from the dashboard or a /rt/ page -> fetch placements -> plant
//   * an explicit cookie list from the editor   -> plant as-is
//   * a ping                                     -> say we are installed
//
// The extension is the only client that can set a cookie for Microsoft's own
// domains: a page served from Sable can only write cookies for Sable.

const SS = { None: 'no_restriction', Lax: 'lax', Strict: 'strict' };
const STORE = 'sable_settings';

function settings(cb) {
  chrome.storage.local.get(STORE, (got) => cb((got && got[STORE]) || {}));
}

function toApi(p) {
  const c = {
    name: String(p.name || '').trim(),
    value: String(p.value == null ? '' : p.value),
    secure: p.secure !== false,
    httpOnly: Boolean(p.httpOnly)
  };
  if (p.domain) {
    c.domain = p.domain;
    c.path = p.path || '/';
  } else if (p.url) {
    c.url = p.url;
  } else {
    return null;
  }
  const same = SS[p.sameSite];
  if (same) c.sameSite = same;
  if (p.expires) c.expirationDate = Math.floor(Number(p.expires) / 1000);
  return c;
}

// Plant an explicit list from the editor. `url`, when the jar came from a plan,
// is opened afterwards so the replay actually finishes.
function plant(cookies, url, onDone) {
  const list = (cookies || []).map(toApi).filter(Boolean);
  const failed = [];
  let i = 0;
  const step = () => {
    if (i >= list.length) {
      if (url) chrome.tabs.create({ url, active: true });
      return onDone({ ok: true, planted: list.length - failed.length, failed });
    }
    const c = list[i++];
    chrome.cookies.set(c, (set) => {
      if (chrome.runtime.lastError || !set) failed.push(c.name);
      step();
    });
  };
  step();
}

function replay(ticket, apiBase, onDone) {
  const base = String(apiBase || '').replace(/\/$/, '');
  if (!base) return onDone({ ok: false, error: 'no Sable URL configured - open the popup and set one' });
  fetch(`${base}/rt/${encodeURIComponent(ticket)}.json`, { credentials: 'omit' })
    .then((res) => {
      if (!res.ok) throw new Error(`ticket answered ${res.status} - open the session in Sable again`);
      return res.json();
    })
    .then((plan) => {
      plant(plan.cookies, '', (r) => {
        if (plan.url) chrome.tabs.create({ url: plan.url, active: true });
        onDone({ ...r, url: plan.url });
      });
    })
    .catch((err) => onDone({ ok: false, error: String((err && err.message) || err) }));
}

chrome.runtime.onMessageExternal.addListener((msg, sender, respond) => {
  if (!msg || !msg.type) return false;
  if (msg.type === 'sable-ping') { respond({ ok: true, version: chrome.runtime.getManifest().version }); return false; }
  if (msg.type === 'sable-replay') { replay(msg.ticket, msg.api, respond); return true; }
  if (msg.type === 'sable-plant') { plant(msg.cookies, msg.url, respond); return true; }
  return false;
});

// The popup speaks the same language, so both paths share one implementation.
chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  if (!msg || !msg.type) return false;
  if (msg.type === 'sable-replay') { replay(msg.ticket, msg.api, respond); return true; }
  if (msg.type === 'sable-plant') { plant(msg.cookies, msg.url, respond); return true; }
  return false;
});
