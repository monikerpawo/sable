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

// Firefox loads this from manifest `background.scripts`; Chrome's worker has
// neither, so pull it in here.
if (typeof importScripts === 'function') importScripts('rules.js');

const SS = { None: 'no_restriction', Lax: 'lax', Strict: 'strict' };
const STORE = 'sable_settings';

function settings(cb) {
  chrome.storage.local.get(STORE, (got) => cb((got && got[STORE]) || {}));
}

// cookies.set needs a `url`; a plan only carries a scope. Build it from the
// domain/path so a host-only row (no url) still plants. `__Host-` must have no
// Domain, so its scope is dropped and the url alone carries the host.
function cookieUrl(p) {
  if (p.url) return String(p.url);
  if (!p.domain) return '';
  const host = String(p.domain).replace(/^\./, '');
  const path = String(p.path || '/');
  return `${p.secure === false ? 'http' : 'https'}://${host}${path.startsWith('/') ? path : '/' + path}`;
}

function toApi(p) {
  const name = String(p.name || '').trim();
  const url = cookieUrl(p);
  if (!url) return null;
  const c = {
    name,
    value: String(p.value == null ? '' : p.value),
    secure: p.secure !== false,
    httpOnly: Boolean(p.httpOnly),
    url
  };
  if (p.domain && !name.startsWith('__Host-')) c.domain = p.domain;
  if (p.path) c.path = p.path;
  const same = SS[p.sameSite];
  if (same) c.sameSite = same;
  if (p.expires) c.expirationDate = Math.floor(Number(p.expires) / 1000);
  return c;
}

// ---------------------------------------------------------------------------
// AAD authority rules for a consumer replay.
//
// The app's own OWA token call asks for the work-only `organizations` tenant
// with `prompt=select_account`; on a real MSA jar that paints the account
// picker. The proxy already folds a personal phishlet onto `/consumers/` and
// drops the prompt (authorityMode/consumerAuthorityPath in proxy/server.js);
// origin replay has no proxy, so the same two edits ride in the tab instead.
// Scoped by tabIds so a work replay in another tab keeps its `organizations`.
const RULE_IDS = [101, 102, 103];

// Session rules, not dynamic ones: `tabIds` is refused on dynamic rules because
// a persistent rule may outlive the tab it names.
function clearConsumerRules() {
  try {
    chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: RULE_IDS }, () => void chrome.runtime.lastError);
  } catch (e) { /* no DNR (older Firefox): open plainly */ }
}

function installReplayRules(tabId, consumer, done) {
  const rules = buildReplayRules(tabId, consumer);
  try {
    chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: RULE_IDS, addRules: rules }, () => void chrome.runtime.lastError);
  } catch (e) { /* fall through */ }
  done();
}

function isConsumerUrl(url) {
  try { return /(^|\.)live\.com$/i.test(new URL(url).host); } catch (e) { return false; }
}

// The cold-boot token shim is a static MAIN-world content script declared in
// the manifest (shim.js): it needs to be installed before the page's first
// script, so there is nothing to register per replay.

// Open the replay tab: about:blank so the rules can be scoped by its id before
// the app issues its first authorize. Without DNR it just opens the URL.
function openReplay(url, done) {
  chrome.tabs.create({ url: 'about:blank', active: true }, (tab) => {
    if (!tab || tab.id == null) return done();
    if (!chrome.declarativeNetRequest) return finish(tab.id, url, done);
    clearConsumerRules();
    const consumer = isConsumerUrl(url);
    installReplayRules(tab.id, consumer, () => finish(tab.id, url, done));
  });
}

function finish(tabId, url, done) {
  chrome.tabs.update(tabId, { url }, () => done());
}

// Plant an explicit list from the editor. `url`, when the jar came from a plan,
// is opened afterwards so the replay actually finishes.
function plant(cookies, url, onDone) {
  const list = (cookies || []).map(toApi).filter(Boolean);
  const failed = [];
  let i = 0;
  const step = () => {
    if (i >= list.length) {
      const result = { ok: true, planted: list.length - failed.length, failed };
      if (!url) return onDone(result);
      clearConsumerRules();
      return openReplay(url, () => onDone(result));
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
      plant(plan.cookies, plan.url, (r) => onDone({ ...r, url: plan.url }));
    })
    .catch((err) => onDone({ ok: false, error: String((err && err.message) || err) }));
}

// Keeps the event page alive long enough to finish wiring on install/reload. A
// `test.json` beside this file ({ticket, base}) makes the fresh install run one
// replay immediately: the harnesses use it because Firefox never starts the
// event page for a popup that is not the real browser-action popup.
chrome.runtime.onInstalled.addListener(() => {
  fetch(chrome.runtime.getURL('test.json'))
    .then((r) => (r.ok ? r.json() : null))
    .then((t) => {
      if (!t || !t.ticket) return;
      const base = String(t.base || '');
      if (!base) return replay(t.ticket, base, () => {});
      chrome.storage.local.set({ [STORE]: { ...(t.settings || {}), base } }, () => replay(t.ticket, base, () => {}));
    })
    .catch(() => { /* no test.json */ });
});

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
