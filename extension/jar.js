'use strict';

// Jar helpers shared by the popup: turning operator input into cookies that
// chrome.cookies.set will take. Kept out of popup.js so they can be tested
// without a browser.

// "--abc" -> "abc". Accepts the chrome.cookies spelling too.
function normSame(s) {
  const k = String(s || '').toLowerCase();
  if (k === 'no_restriction' || k === 'none') return 'None';
  return ({ lax: 'Lax', strict: 'Strict' })[k] || '';
}

function hostOf(c) {
  if (c.domain) return String(c.domain).replace(/^\./, '');
  if (!c.url) return '';
  try { return new URL(c.url).host; } catch (e) { return ''; }
}

// A `name=value; name=value` header carries no attributes, so every cookie lands
// on the host the operator typed: a leading dot makes it a Domain cookie, else
// host-only.
function parseHeader(text, host) {
  const h = String(host || '').trim();
  const domain = h.startsWith('.') ? h : '';
  const url = h && !domain ? `https://${h}/` : '';
  const list = [];
  for (const pair of String(text).split(';')) {
    const seg = pair.trim();
    if (!seg) continue;
    const eq = seg.indexOf('=');
    if (eq < 1) continue;
    list.push({ name: seg.slice(0, eq).trim(), value: seg.slice(eq + 1).trim(), domain, url, path: '/', secure: true, httpOnly: false, sameSite: '' });
  }
  return list;
}

// The /rt plan shape (or an array of it), so a copied plan pastes straight in.
function parseJson(text) {
  const data = JSON.parse(text);
  const cookies = Array.isArray(data) ? data : (data.cookies || []);
  return cookies.filter((c) => c && c.name).map((c) => ({
    name: c.name,
    value: c.value == null ? '' : String(c.value),
    domain: c.domain ? (String(c.domain).startsWith('.') ? c.domain : `.${c.domain}`) : '',
    url: c.url || (c.domain ? '' : `https://${hostOf(c)}/`),
    path: c.path || '/',
    secure: c.secure !== false,
    httpOnly: Boolean(c.httpOnly),
    sameSite: normSame(c.sameSite),
    expires: c.expires || 0
  }));
}

const JAR = { normSame, hostOf, parseHeader, parseJson };
if (typeof module !== 'undefined' && module.exports) module.exports = JAR;
