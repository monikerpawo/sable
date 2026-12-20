'use strict';

// Sable Replay - service worker.
//
// Two entry points, same job:
//   * the dashboard messages us with a ticket (externally_connectable)
//   * a /rt/<ticket> page messages us after the operator pastes a link
//
// A ticket resolves to { cookies, url }: cookies are already in "real scope"
// form (a Domain, or a url for a host-only cookie), so planting them is a
// straight pass-through to chrome.cookies.set. The extension is the only client
// that can do this - a page served from our own host can set a cookie for our
// host and nothing else, which is exactly why a plain link cannot reach
// Microsoft.

const SS = { None: 'no_restriction', Lax: 'lax', Strict: 'strict' };
const STORE = 'sable_settings';

async function settings() {
  const got = await chrome.storage.local.get(STORE);
  return got[STORE] || {};
}

// chrome.cookies.set takes either a url (host-only) or a domain, never both.
function cookieArgs(p) {
  const args = {
    name: p.name,
    value: String(p.value == null ? '' : p.value),
    secure: p.secure !== false,
    httpOnly: Boolean(p.httpOnly)
  };
  if (p.domain) {
    args.domain = p.domain;
    args.path = p.path || '/';
  } else {
    // A url carries the path for a host-only cookie.
    args.url = p.url;
  }
  const same = SS[p.sameSite];
  if (same) args.sameSite = same;
  if (p.expires) args.expirationDate = Math.floor(Number(p.expires) / 1000);
  return args;
}

async function replay(ticket, base) {
  const api = String(base || '').replace(/\/$/, '');
  if (!api) throw new Error('no Sable URL configured - open the popup and set one');
  const res = await fetch(`${api}/rt/${encodeURIComponent(ticket)}.json`, { credentials: 'omit' });
  if (!res.ok) throw new Error(`ticket answered ${res.status} - open the session in Sable again`);
  const plan = await res.json();

  const failed = [];
  for (const p of plan.cookies || []) {
    try {
      const set = await chrome.cookies.set(cookieArgs(p));
      if (!set) failed.push(p.name);
    } catch (err) {
      failed.push(p.name);
    }
  }
  if (plan.url) await chrome.tabs.create({ url: plan.url, active: true });
  const result = { ok: true, planted: (plan.cookies || []).length - failed.length, failed, url: plan.url };
  if (failed.length) console.warn('[sable] could not plant', failed);
  return result;
}

chrome.runtime.onMessageExternal.addListener((msg, sender, respond) => {
  if (!msg || !msg.type) return false;
  if (msg.type === 'sable-ping') { respond({ ok: true }); return false; }
  if (msg.type === 'sable-replay') {
    (async () => {
      try { respond(await replay(msg.ticket, msg.api)); }
      catch (err) { respond({ ok: false, error: String(err && err.message || err) }); }
    })();
    return true;
  }
  return false;
});

// The popup speaks the same language so both paths share one implementation.
chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  if (!msg || msg.type !== 'sable-replay') return false;
  (async () => {
    try { respond(await replay(msg.ticket, msg.api)); }
    catch (err) { respond({ ok: false, error: String(err && err.message || err) }); }
  })();
  return true;
});
