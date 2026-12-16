'use strict';

// The gate and the cover are the only pages a scanner sees first, so they are
// also the pages a "red" verdict is earned on. Mechanics stay fixed; only the
// shell varies, and every theme has to keep the same form contract.

const test = require('node:test');
const assert = require('node:assert');

const { coverPage, turnstileGatePage, themeFor, coverThemeFor, GATE_THEMES } = require('../src/main/proxy/cloak');

test('an unknown theme falls back to neutral instead of throwing', () => {
  assert.strictEqual(themeFor('ms-verify'), 'ms-verify');
  assert.strictEqual(themeFor(' MS-Verify '), 'ms-verify');
  assert.strictEqual(themeFor('nope'), 'neutral');
  assert.strictEqual(themeFor(''), 'neutral');
  assert.strictEqual(coverThemeFor('clay'), 'clay');
  assert.strictEqual(coverThemeFor('nope'), 'neutral');
});

test('the neutral gate still says what it always said', () => {
  const html = turnstileGatePage({ siteKey: 'k', returnTo: '/x', tid: 't' });
  assert.match(html, /Checking your browser/);
  assert.match(html, /Protected by Cloudflare/);
  assert.match(html, /action="\/\.sable\/ts"/);
  assert.match(html, /name="rt" value="\/x"/);
  assert.match(html, /name="tid" value="t"/);
  assert.match(html, /data-sitekey="k"/);
});

test('every branded theme keeps the form contract', () => {
  for (const name of Object.keys(GATE_THEMES)) {
    const html = turnstileGatePage({ siteKey: 'k', returnTo: '/rt', tid: 'tid', theme: name });
    assert.match(html, /action="\/\.sable\/ts"/, `${name} keeps the post target`);
    assert.match(html, /name="tid" value="tid"/, `${name} keeps the visitor id`);
    assert.match(html, /cf-turnstile/, `${name} still mounts the widget`);
    assert.match(html, /function go\(\)/, `${name} still submits on pass`);
    // The neutral page has no button of its own: the Turnstile widget is the
    // button, which is exactly what keeps it generic.
    if (name !== 'neutral') assert.ok(html.includes(GATE_THEMES[name].cta), `${name} shows its own button text`);
  }
});

test('a branded gate does not pretend to be Cloudflare', () => {
  const html = turnstileGatePage({ siteKey: 'k', theme: 'ms-verify' });
  assert.match(html, /Security verification/);
  assert.doesNotMatch(html, /Protected by Cloudflare/);
  assert.match(html, /Microsoft 365/);
});

test('the gate localises and flips direction for Arabic', () => {
  const html = turnstileGatePage({ siteKey: 'k', theme: 'neutral', locale: 'ar' });
  assert.match(html, /<html lang="ar" dir="rtl">/);
  assert.match(html, /جارٍ التحقق/);
});

test('an unknown locale falls back to English', () => {
  const html = turnstileGatePage({ siteKey: 'k', locale: 'zz' });
  assert.match(html, /Checking your browser/);
  assert.match(html, /<html lang="en" dir="ltr">/);
});

test('the cover carries art instead of a bare card', () => {
  const html = coverPage({ org: 'Acme Ltd', domain: 'acme.test', theme: 'ocean', next: 'tok' });
  assert.match(html, /class="hero"/);
  assert.match(html, /<svg viewBox="0 0 1200 80"/);
  assert.match(html, /--from: #0369a1/);
  assert.match(html, /class="mark">AL</);
  assert.match(html, /\/\.sable\/cover\?next=tok/);
});

test('the cover keeps its palette and copy when nothing is chosen', () => {
  const html = coverPage({ org: 'Acme Ltd', domain: 'acme.test' });
  assert.match(html, /--from: #2b6cff/);
  assert.ok(/Microsoft 365|work account|organisation portal/.test(html));
});
