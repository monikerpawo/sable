'use strict';

// Anti-bot gates, evaluated in a fixed order. Each gate returns either a
// decision to stop (`decoy`, `block`, `challenge`) or `pass`, and every
// outcome carries a machine-readable reason that lands in the request log.
//
// Order matters and is the order from the spec:
//   1. UA allow/deny         cheap, catches scanners before any crypto
//   2. JS challenge           signed cookie + self redirect + JS proof
//   3. fingerprint            canvas/WebGL/plugins/tz/webdriver scoring
//   4. referrer               first hit must come from a lure token
//   5. delay + rate limit     last, so it only costs real visitors time
//
// The decoy is a plausible 404 that shares the target's look (plain document,
// generic copy, no "phishing detected" tell).

const crypto = require('crypto');

// Known crawlers, previewers and headless markers. Deliberately conservative:
// a false positive costs a lead, and a missed crawler only pollutes the log.
const DEFAULT_UA_DENY = [
  'bot\\b', 'crawler', 'spider', 'slurp', 'curl/', 'wget/', 'python-requests',
  'python-urllib', 'go-http-client', 'java/', 'okhttp', 'axios/', 'node-fetch',
  // NB: `headlesschrome` is NOT in the deny list: headless Chrome is a real
  // Chrome and users/tooling hit the lab with it. It is only score-penalised
  // below. The deny list decoys before the challenge ever runs.
  'phantomjs', 'selenium', 'puppeteer', 'playwright',
  'lighthouse', 'pagespeed', 'gtmetrix', 'pingdom', 'uptimerobot',
  'facebookexternalhit', 'twitterbot', 'linkedinbot', 'slackbot', 'discordbot',
  'whatsapp', 'telegrambot', 'bingpreview', 'applebot', 'yandexbot', 'baiduspider',
  'semrushbot', 'ahrefsbot', 'mj12bot', 'dotbot', 'petalbot', 'bytespider'
];

const HEADLESS_MARKERS = [
  // -10, not -100: with the 50 threshold a -100 dropped a headless Chrome below
  // the line and every asset decoyed. It still ranks slightly under a headed one.
  { re: /headlesschrome/i, score: -10, reason: 'UA advertises HeadlessChrome' },
  { re: /\bElectron\//i, score: -10, reason: 'UA advertises Electron' },
  { re: /^Mozilla\/5\.0 \(X11; Linux x86_64\) AppleWebKit\/537\.36 \(KHTML, like Gecko\) Chrome\/[\d.]+ Safari\/537\.36$/i, score: 5, reason: 'bare Linux Chrome UA' }
];

const DEFAULT_CONFIG = {
  enabled: true,
  ua: { enabled: true, deny: DEFAULT_UA_DENY, allow: [] },
  js_challenge: { enabled: true, max_attempts: 3, cookie: '__sable_chal' },
  fingerprint: { enabled: true, threshold: 50, cookie: '__sable_fp', max_age_ms: 12 * 3600 * 1000 },
  referrer: { enabled: true, require_lure: true, allow_referers: [] },
  // Generous by default: a real Microsoft/Google page pulls 30-60 subresources,
  // so a 40/min ceiling decoyed the tail of the page. Worth keeping as a gate
  // because the UA check already excludes scanners.
  rate_limit: { enabled: true, per_minute: 120, burst: 60 },
  delay_ms: 0,
  decoy_status: 404,
  decoy_title: 'Page not found',
  // A plausible business landing page served to (a) bare-domain visitors with
  // no lure, (b) known scanners/crawlers, (c) anyone the gates would otherwise
  // 404. A scanner that indexes a real-looking site reads as less suspicious
  // than one that hits a 404, and a human who types the domain sees a portal
  // instead of "not found". 200, not the 404 decoy.
  cover: {
    enabled: true,
    org: '',
    tagline: '',
    // Shell variation. `theme` picks the cover palette; `gate_theme` picks the
    // interstitial's copy when Turnstile runs in 'gate' mode. Both fall back to
    // the unbranded default, so an install that changes nothing looks unchanged.
    theme: 'neutral',
    gate_theme: 'neutral',
    locale: 'en',
    // Bare host, no lure, no session: bounce to a real, high-reputation site
    // instead of showing a portal nobody asked for. A link-checker that strips
    // the query string lands somewhere plausible and indexes nothing of ours.
    // '' disables it. The Turnstile gate, when configured, wins over this.
    bare_redirect: 'https://www.allbusiness.com/'
  },
  // Cloudflare Turnstile (optional): set siteKey+secret. `mode` decides where
  // the human check sits:
  //   'cover' - as a widget on the cover's sign-in form (the old behaviour)
  //   'gate'  - on its own interstitial served *before* the cover, so a visitor
  //             never sees branded copy until Cloudflare has cleared them
  turnstile: { siteKey: '', secret: '', mode: 'cover' }
};

// Cover copy variants. The kit this came from regenerated class names and a
// five-character title on every hit; for a page whose *content* is what a
// scanner scores, varying the text is the half worth keeping. One variant is
// picked per render, so a body-hash signature never matches twice.
const COVER_COPY = [
  { sub: 'Sign in to your account.', cta: 'Sign in with Microsoft 365', foot: 'Use your work account to continue.', li: ['Microsoft 365 and business apps', 'Single sign-on for staff'] },
  { sub: 'Use your work account to continue.', cta: 'Continue to Microsoft 365', foot: 'Corporate sign-in for staff.', li: ['Microsoft 365, Outlook and Teams', 'One account for every app'] },
  { sub: 'Continue to your organisation portal.', cta: 'Open Microsoft 365', foot: 'Accounts are managed by your organisation.', li: ['Single sign-on for staff', 'Managed by IT'] },
  { sub: 'Sign in with your work email.', cta: 'Sign in to continue', foot: 'Use the address your organisation issued.', li: ['Microsoft 365 and business apps', 'Support from your IT desk'] }
];

function pickCoverCopy(seed) {
  const n = Number.parseInt(seed, 10);
  const i = Number.isFinite(n) ? Math.abs(n) : Math.floor(Math.random() * COVER_COPY.length);
  return COVER_COPY[i % COVER_COPY.length];
}

// ------------------------------------------------------------------ themes
//
// The gate and the cover are the only pages a scanner - or a suspicious victim
// - sees before everything else, so they decide most of whether a link reads as
// "flagged". The mechanics stay constant (one form post, one button, optional
// Turnstile, no captcha to solve); only the shell varies, so a visitor gets a
// step that matches the mail that carried them.
//
// `neutral` is the original unbranded Cloudflare-ish check and stays the
// default: it reveals nothing about the organisation to a crawler that only
// grabs one document. The branded themes are for lured traffic that already
// knows what it clicked.
const GATE_THEMES = {
  neutral: {
    title: 'Checking your browser', sub: 'This step keeps automated traffic off the site.',
    cta: 'Continue', fine: 'Protected by Cloudflare',
    accent: '#334155', bg: 'radial-gradient(circle at top right,#f1f5f9,#f8fafc)', mark: 'shield'
  },
  'ms-verify': {
    title: 'Security verification', sub: 'Confirm it is you to continue to your mailbox.',
    cta: 'I am human', fine: 'Microsoft 365 &middot; security check',
    accent: '#0078d4', bg: 'linear-gradient(160deg,#eef4fb,#dfe9f5)', mark: 'ms'
  },
  'ms-access': {
    title: 'Access granted', sub: 'Your document is ready. Verify to open it.',
    cta: 'Verify identity', fine: 'Verified by your organisation',
    accent: '#107c10', bg: 'linear-gradient(160deg,#f2f8f2,#e3efe3)', mark: 'check'
  },
  onedrive: {
    title: 'OneDrive', sub: 'A shared file was sent to you. Verify to open it.',
    cta: 'Open file', fine: 'Microsoft OneDrive',
    accent: '#0078d4', bg: 'linear-gradient(160deg,#e8f1fb,#d3e5f8)', mark: 'drive'
  },
  sharepoint: {
    title: 'SharePoint', sub: 'You have been given access to a site. Verify to continue.',
    cta: 'Open site', fine: 'Microsoft SharePoint',
    accent: '#036c70', bg: 'linear-gradient(160deg,#e9f5f6,#d5eaec)', mark: 'site'
  },
  dropbox: {
    title: 'Dropbox', sub: 'A file was shared with you. Verify to open it.',
    cta: 'View file', fine: 'Dropbox',
    accent: '#0061ff', bg: 'linear-gradient(160deg,#eef3ff,#dde7ff)', mark: 'box'
  },
  docusign: {
    title: 'DocuSign', sub: 'A document is waiting for your review.',
    cta: 'Review document', fine: 'DocuSign',
    accent: '#ffc820', bg: 'linear-gradient(160deg,#fffdf0,#fff6d1)', mark: 'sign'
  }
};

const THEME_NAMES = Object.keys(GATE_THEMES);
const DEFAULT_THEME = 'neutral';

function themeFor(name) {
  const key = String(name || '').trim().toLowerCase();
  return THEME_NAMES.includes(key) ? key : DEFAULT_THEME;
}

// Locale only changes the gate's few fixed strings and the document `lang`.
// Arabic is the only RTL one; the page flips direction for it.
const LOCALE_TEXT = {
  en: { title: 'Checking your browser', sub: 'This step keeps automated traffic off the site.', cta: 'Continue', fine: 'Protected by Cloudflare', dir: 'ltr' },
  fr: { title: 'Vérification du navigateur', sub: 'Cette étape filtre le trafic automatisé.', cta: 'Continuer', fine: 'Protégé par Cloudflare', dir: 'ltr' },
  de: { title: 'Browser wird überprüft', sub: 'Dieser Schritt hält automatisierten Verkehr fern.', cta: 'Weiter', fine: 'Geschützt durch Cloudflare', dir: 'ltr' },
  es: { title: 'Comprobando el navegador', sub: 'Este paso mantiene fuera el tráfico automatizado.', cta: 'Continuar', fine: 'Protegido por Cloudflare', dir: 'ltr' },
  it: { title: 'Verifica del browser', sub: 'Questo passaggio esclude il traffico automatico.', cta: 'Continua', fine: 'Protetto da Cloudflare', dir: 'ltr' },
  pt: { title: 'Verificando o navegador', sub: 'Esta etapa mantém o tráfego automatizado fora.', cta: 'Continuar', fine: 'Protegido pela Cloudflare', dir: 'ltr' },
  ar: { title: 'جارٍ التحقق من المتصفح', sub: 'هذه الخطوة تمنع حركة المرور الآلية.', cta: 'متابعة', fine: 'محمي بواسطة Cloudflare', dir: 'rtl' }
};

const LOCALE_NAMES = Object.keys(LOCALE_TEXT);

function localeFor(name) {
  const key = String(name || '').trim().toLowerCase().slice(0, 2);
  return LOCALE_NAMES.includes(key) ? key : 'en';
}

// Inline marks, so a themed page needs no image request and no cache busting.
const THEME_MARK = {
  shield: '<path d="M12 2 4 5v7c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V5l-8-3Z" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="m8.6 11.8 2.5 2.4 4.4-4.6" fill="none" stroke="currentColor" stroke-width="1.7"/>',
  ms: '<rect x="3" y="3" width="7.5" height="7.5" fill="#f25022"/><rect x="13.5" y="3" width="7.5" height="7.5" fill="#7fba00"/><rect x="3" y="13.5" width="7.5" height="7.5" fill="#00a4ef"/><rect x="13.5" y="13.5" width="7.5" height="7.5" fill="#ffb900"/>',
  check: '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="m8 12.2 2.8 2.7 5.2-5.4" fill="none" stroke="currentColor" stroke-width="1.9"/>',
  drive: '<path d="M9 4h6l5 9h-6l-5-9Z" fill="#0364b8"/><path d="M9 4 4 13l3 5 5-9-3-5Z" fill="#0078d4"/><path d="M7 18h11l3-5H10l-3 5Z" fill="#28a8ea"/>',
  site: '<circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M12 3.5v17M4 12h16" stroke="currentColor" stroke-width="1.4"/>',
  box: '<path d="m12 3 8 4.3v9.4L12 21l-8-4.3V7.3L12 3Z" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M12 8.4 8 10.6v3l4 2.2 4-2.2v-3L12 8.4Z" fill="currentColor"/>',
  sign: '<path d="M4 17.5c4-1 5.5-7.5 8-7.5 1.6 0 2 1.8.6 2.7-1.6 1-2.4 2.8-1 3.6 1.5.8 3.6-.6 5-1.3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'
};

// Palette per cover theme, so the portal page has art instead of a lone card.
// It stays abstract on purpose: no logo file to keep in sync with a rebrand.
const COVER_THEMES = {
  neutral: { from: '#2b6cff', to: '#6aa1ff', ink: '#1b1b1f', tint: '#f7f8fa' },
  slate: { from: '#334155', to: '#64748b', ink: '#0f172a', tint: '#f4f6f8' },
  ocean: { from: '#0369a1', to: '#38bdf8', ink: '#0b2136', tint: '#f2f8fc' },
  moss: { from: '#166534', to: '#4ade80', ink: '#102415', tint: '#f4f9f5' },
  clay: { from: '#9a3412', to: '#fb923c', ink: '#2b160c', tint: '#fbf6f2' }
};

const COVER_THEME_NAMES = Object.keys(COVER_THEMES);

function coverThemeFor(name) {
  const key = String(name || '').trim().toLowerCase();
  return COVER_THEME_NAMES.includes(key) ? key : 'neutral';
}


function mergeConfig(base, override) {
  const out = JSON.parse(JSON.stringify(base));
  if (!override || typeof override !== 'object') return out;
  for (const [k, v] of Object.entries(override)) {
    if (v && typeof v === 'object' && !Array.isArray(v) && out[k] && typeof out[k] === 'object') {
      out[k] = mergeConfig(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

// ---------------------------------------------------------------- signature

function sign(secret, payload) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}

function signedValue(secret, payload) {
  return `${Buffer.from(payload, 'utf8').toString('base64url')}.${sign(secret, payload)}`;
}

function verifySigned(secret, value) {
  if (typeof value !== 'string' || !value.includes('.')) return null;
  const [encoded, mac] = value.split('.');
  let payload;
  try {
    payload = Buffer.from(encoded, 'base64url').toString('utf8');
  } catch (err) {
    return null;
  }
  const expected = sign(secret, payload);
  // timingSafeEqual needs equal lengths.
  const a = Buffer.from(mac);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return payload;
}

// ------------------------------------------------------------------ decoy

function decoyPage(options = {}) {
  const title = options.title || DEFAULT_CONFIG.decoy_title;
  const host = options.host || '';
  // A 404 that looks like a 404 from a real site: no branding, no joke, no
  // "suspicious activity" language. Just a heading and a sentence.
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  :root { color-scheme: light; }
  body { margin: 0; font: 15px/1.6 "Segoe UI", system-ui, -apple-system, sans-serif; color: #222; background: #fff; }
  main { max-width: 34rem; margin: 18vh auto 0; padding: 0 1.5rem; }
  h1 { font-size: 1.5rem; font-weight: 500; margin: 0 0 .6rem; letter-spacing: -.01em; }
  p { margin: 0 0 .5rem; color: #555; }
  .path { font-family: ui-monospace, Consolas, monospace; font-size: .85rem; color: #777; }
  hr { border: 0; border-top: 1px solid #eee; margin: 1.6rem 0; }
  small { color: #999; }
</style>
</head>
<body>
<main>
  <h1>${title}</h1>
  <p>We could not find the page you were looking for.</p>
  <p class="path">${host ? `${host}` : ''}</p>
  <hr>
  <small>Check the address for typos, or go back and try again.</small>
</main>
</body>
</html>`;
}

// ------------------------------------------------------------------ cover

function prettify(domain) {
  const base = String(domain || '').replace(/^www\./, '').split('.').slice(0, -1).join(' ') || domain || 'Company';
  return base.split(/[.\-\s]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join(' ') || 'Company';
}

// A bland, plausible SME landing page. Served with 200 so scanners index a real
// site. The button carries a stable "cover" lure token, so a bare visit that
// turns into a real login still gets captured.
function coverPage(options = {}) {
  const org = options.org || prettify(options.domain) || 'Company';
  const copy = pickCoverCopy(options.variant);
  const sub = options.tagline ? `${options.tagline}.` : copy.sub;
  const next = options.next || '';
  const turnstile = options.turnstile && options.turnstile.siteKey ? options.turnstile : null;
  const action = next ? `/.sable/cover?next=${encodeURIComponent(next)}` : '/';
  const locale = localeFor(options.locale);
  const theme = coverThemeFor(options.theme);
  const pal = COVER_THEMES[theme];
  const dir = LOCALE_TEXT[locale].dir;
  const initials = org.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join('').toUpperCase() || 'C';
  return `<!DOCTYPE html>
<html lang="${locale}" dir="${dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${org}</title>
<meta name="description" content="${org} — company portal">
${turnstile ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>' : ''}
<style>
  :root { color-scheme: light; --from: ${pal.from}; --to: ${pal.to}; --tint: ${pal.tint}; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 16px/1.6 "Segoe UI", system-ui, -apple-system, sans-serif; color: #1b1b1f; background: var(--tint); }
  header { padding: 18px 28px; border-bottom: 1px solid #e7e9ee; background: #fff; display: flex; align-items: center; gap: 10px; }
  .mark { width: 28px; height: 28px; border-radius: 7px; display: grid; place-items: center; color: #fff;
          font: 600 12px/1 "Segoe UI", system-ui, sans-serif; letter-spacing: .02em;
          background: linear-gradient(135deg, var(--from), var(--to)); }
  header b { font-weight: 600; letter-spacing: -.01em; }
  .hero { position: relative; overflow: hidden; background: linear-gradient(120deg, var(--from), var(--to)); color: #fff; }
  .hero svg { position: absolute; left: 0; right: 0; bottom: -1px; width: 100%; height: 80px; opacity: .2; }
  .hero .wrap { max-width: 46rem; margin: 0 auto; padding: 32px 1.5rem 38px; position: relative; }
  .hero h1 { font-size: 1.5rem; font-weight: 600; margin: 0 0 .3rem; letter-spacing: -.015em; }
  .hero p { margin: 0; font-size: .92rem; opacity: .85; max-width: 30rem; }
  .pill { display: inline-block; margin-bottom: .8rem; padding: 3px 10px; border-radius: 999px;
          background: rgb(255 255 255 / .18); font-size: .7rem; font-weight: 600;
          letter-spacing: .05em; text-transform: uppercase; }
  main { max-width: 46rem; margin: -24px auto 0; padding: 0 1.5rem; position: relative; }
  .card { background: #fff; border: 1px solid #e7e9ee; border-radius: 12px; padding: 24px 28px; max-width: 30rem;
          box-shadow: 0 14px 30px -20px rgb(15 23 42 / .4); }
  h1, .card h2 { font-size: 1.05rem; font-weight: 600; margin: 0 0 .3rem; letter-spacing: -.01em; }
  p.sub { margin: 0 0 1.2rem; color: #5b6270; font-size: .94rem; }
  form { margin: 0; }
  button { width: 100%; padding: 11px 16px; font: inherit; font-weight: 600; color: #fff; border: 0; border-radius: 8px;
           cursor: pointer; background: linear-gradient(120deg, var(--from), var(--to)); }
  button:disabled { opacity: .55; cursor: default; }
  .feat { display: grid; grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); gap: 12px;
          margin: 22px 0 0; padding: 0; list-style: none; }
  .feat li { background: #fff; border: 1px solid #e7e9ee; border-radius: 10px; padding: 12px 14px;
             font-size: .84rem; color: #47505f; }
  .feat b { display: block; color: #1b1b1f; font-size: .87rem; margin-bottom: .15rem; }
  footer { max-width: 46rem; margin: 26px auto 3rem; padding: 0 1.5rem; color: #8a90a0; font-size: .8rem; }
</style>
</head>
<body>
<header><span class="mark">${initials}</span><b>${org}</b></header>
<section class="hero">
  <div class="wrap">
    <span class="pill">${copy.foot}</span>
    <h1>${org}</h1>
    <p>${sub}</p>
  </div>
  <svg viewBox="0 0 1200 80" preserveAspectRatio="none" aria-hidden="true">
    <path d="M0 56c170-32 310 18 470 4s286-42 424-14 210 30 306 8v30H0Z" fill="#fff"/>
  </svg>
</section>
<main>
  <div class="card">
    <h2>Sign in</h2>
    <p class="sub">${copy.sub}</p>
    <form method="post" action="${action}">
      ${turnstile ? `<div class="cf-turnstile" data-sitekey="${turnstile.siteKey}" data-callback="tsOk" data-size="flexible"></div>` : ''}
      <button type="submit" id="go" ${turnstile ? 'disabled' : ''}>${copy.cta}</button>
    </form>
  </div>
  <ul class="feat">
    <li><b>Sign-in</b>${copy.li[0]}</li>
    <li><b>Access</b>${copy.li[1]}</li>
    <li><b>Accounts</b>Managed by your organisation</li>
  </ul>
</main>
<footer><b>${org}</b> — internal systems</footer>
${turnstile ? `<script>function tsOk(){var b=document.getElementById('go'); if(b) b.disabled=false;}</script>` : ''}
</body>
</html>`;
}

// ------------------------------------------------------------ turnstile gate

// A checked-before-anything interstitial. The neutral theme is deliberately
// unbranded: the visitor sees a bot check, not the organisation's name, until
// Cloudflare has cleared them - so a scanner that only grabs the first document
// gets a WAF page and no branding to match on. A lured visitor can be given a
// branded theme instead (`?t=`), which is the click that matches the mail.
function turnstileGatePage(options = {}) {
  const siteKey = options.siteKey || '';
  const returnTo = options.returnTo || '/';
  const tid = options.tid || '';
  const error = options.error || '';
  const theme = themeFor(options.theme);
  const locale = localeFor(options.locale);
  const t = GATE_THEMES[theme];
  const words = GATE_THEMES[theme].title === GATE_THEMES.neutral.title && locale !== 'en'
    ? LOCALE_TEXT[locale]
    : { title: t.title, sub: t.sub, cta: t.cta, fine: t.fine, dir: LOCALE_TEXT[locale].dir };
  return `<!DOCTYPE html>
<html lang="${locale}" dir="${words.dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeText(words.title)}</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
  :root { color-scheme: light; --accent: ${t.accent}; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: ${t.bg};
         font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #1e293b; padding: 24px; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 20px; padding: 36px 32px;
          box-shadow: 0 10px 25px -5px rgba(0,0,0,.06); max-width: 400px; width: 100%; text-align: center; }
  .mk { width: 42px; height: 42px; margin: 0 auto 14px; display: grid; place-items: center; color: var(--accent); }
  .mk svg { width: 34px; height: 34px; }
  h1 { font-size: 1.3rem; font-weight: 600; margin: 0 0 .4rem; }
  p { margin: 0 0 1.5rem; color: #64748b; font-size: .94rem; }
  .slot { min-height: 66px; display: flex; justify-content: center; }
  .go { width: 100%; margin-top: 4px; padding: 10px 16px; font: inherit; font-weight: 600; color: #fff;
        border: 0; border-radius: 9px; background: var(--accent); cursor: pointer; }
  .go:active { transform: translateY(1px); }
  .err { color: #dc2626; font-size: .85rem; margin-top: 1rem; min-height: 1.2em; }
  .fine { margin-top: 1.3rem; font-size: .76rem; color: #94a3b8; }
  .fine b { color: var(--accent); font-weight: 600; }
</style>
</head>
<body>
<div class="card">
  ${theme === DEFAULT_THEME ? '<div class="mk"><svg viewBox="0 0 24 24" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2 4 5v7c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V5l-8-3Z"/><path d="m8.6 11.8 2.5 2.4 4.4-4.6"/></g></svg></div>' : `<div class="mk"><svg viewBox="0 0 24 24" aria-hidden="true">${THEME_MARK[t.mark] || ''}</svg></div>`}
  <h1>${escapeText(words.title)}</h1>
  <p>${escapeText(words.sub)}</p>
  <form method="post" action="/.sable/ts" id="f">
    <input type="hidden" name="rt" value="${escapeAttr(returnTo)}">
    <input type="hidden" name="tid" value="${escapeAttr(tid)}">
    <div class="slot"><div class="cf-turnstile" data-sitekey="${escapeAttr(siteKey)}" data-callback="go" data-size="flexible" data-theme="light"></div></div>
    <button type="button" class="go" onclick="go()">${escapeText(words.cta)}</button>
  </form>
  <div class="err">${error ? escapeText(error) : ''}</div>
  <div class="fine">${theme === DEFAULT_THEME ? escapeText(words.fine) : '<b>' + escapeText(words.fine) + '</b>'}</div>
</div>
<script>
  function go() { var f = document.getElementById('f'); if (f) f.submit(); }
</script>
</body>
</html>`;
}

function escapeAttr(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function escapeText(v) {
  return escapeAttr(v);
}

// -------------------------------------------------------------- lure tokens

// Lure tokens are what a real campaign links with: `?l=<token>`. They let the
// referrer gate distinguish "clicked a link" from "guessed the host".
class LureStore {
  constructor(options = {}) {
    this.tokens = new Map();
    // The signing secret is supplied by the caller and PERSISTED, so cookies
    // and tokens survive an app restart. A random-per-boot secret silently
    // invalidated every previously issued token and challenge cookie.
    this.secret = options.secret || crypto.randomBytes(32).toString('hex');
    this.clock = options.clock || (() => Date.now());
  }

  // Persistence: plain data, no secrets beyond the token itself.
  toJSON() {
    return [...this.tokens.values()].map((l) => ({ ...l }));
  }

  load(list) {
    for (const l of list || []) {
      if (!l || !l.token) continue;
      this.tokens.set(l.token, {
        token: l.token,
        label: l.label || '',
        target: l.target || '/',
        maxUses: l.maxUses || 0,
        uses: l.uses || 0,
        createdAt: l.createdAt || this.clock(),
        ttlMs: l.ttlMs || 0,
        lastUsed: l.lastUsed || null,
        phishlet: l.phishlet || '',
        email: l.email || ''
      });
    }
    return this;
  }

  create({ label = '', target = '', maxUses = 0, ttlMs = 0, phishlet = '', email = '' } = {}) {
    // 9 bytes = 12 base64url chars: comfortably above brute-force range for a
    // short-lived lure, and short enough that a table cell is far less likely
    // to clip it. (A 15-of-16 token copy once cost an operator an afternoon.)
    const token = crypto.randomBytes(9).toString('base64url');
    this.tokens.set(token, {
      token,
      label,
      target,
      maxUses,
      uses: 0,
      createdAt: this.clock(),
      ttlMs,
      lastUsed: null,
      phishlet,
      email
    });
    return token;
  }

  // A lure is valid if it exists, is unexpired, and has uses left. `uses` is
  // consumed per qualifying session, exactly like a ticket.
  check(token) {
    if (!token) return { ok: false, reason: 'no lure token' };
    const lure = this.tokens.get(token);
    if (!lure) return { ok: false, reason: 'unknown lure token' };
    const now = this.clock();
    if (lure.ttlMs && now - lure.createdAt > lure.ttlMs) {
      return { ok: false, reason: 'lure token expired' };
    }
    if (lure.maxUses && lure.uses >= lure.maxUses) {
      return { ok: false, reason: 'lure token exhausted' };
    }
    lure.uses++;
    lure.lastUsed = now;
    return { ok: true, lure };
  }

  // Non-consuming validity check, for the challenge gate which runs before the
  // referrer gate and must not double-count a use.
  peek(token) {
    if (!token) return false;
    const lure = this.tokens.get(token);
    if (!lure) return false;
    if (lure.ttlMs && this.clock() - lure.createdAt > lure.ttlMs) return false;
    if (lure.maxUses && lure.uses >= lure.maxUses) return false;
    return true;
  }

  list() {
    return [...this.tokens.values()].map((l) => ({ ...l }));
  }

  revoke(token) {
    return this.tokens.delete(token);
  }
}

// --------------------------------------------------------------- fingerprint

// Scoring weights are additive and deliberately transparent: an operator can
// read a score and know which signal dragged it down.
const FINGERPRINT_WEIGHTS = {
  canvas: 20,
  webgl: 15,
  plugins: 10,
  timezone: 10,
  webdriver: 15,
  languages: 5,
  hardware: 5,
  memory: 5,
  noWebdriverFlag: 15
};

const GENERIC_GPU = /swiftshader|llvmpipe|mesa|brian paul|vmware|virtualbox|microsoft basic render|software/i;

function scoreFingerprint(fp) {
  const reasons = [];
  let score = 0;
  const f = fp && typeof fp === 'object' ? fp : {};

  if (typeof f.canvas === 'string' && f.canvas.length >= 8) {
    score += FINGERPRINT_WEIGHTS.canvas;
    reasons.push('canvas hash present');
  } else {
    reasons.push('no canvas hash');
  }

  if (typeof f.webglVendor === 'string' && f.webglVendor.trim()) {
    score += FINGERPRINT_WEIGHTS.webgl;
    if (GENERIC_GPU.test(f.webglVendor) || GENERIC_GPU.test(String(f.webglRenderer || ''))) {
      score -= 10;
      reasons.push(`software GPU (${f.webglVendor})`);
    } else {
      reasons.push('hardware GPU reported');
    }
  } else {
    reasons.push('no WebGL vendor');
  }

  const plugins = Number(f.pluginCount);
  if (Number.isFinite(plugins) && plugins > 0) {
    score += FINGERPRINT_WEIGHTS.plugins;
    reasons.push(`${plugins} plugins`);
  } else {
    reasons.push('zero plugins');
  }

  const tz = Number(f.timezoneOffset);
  if (Number.isFinite(tz) && tz >= -840 && tz <= 840) {
    score += FINGERPRINT_WEIGHTS.timezone;
    reasons.push('timezone reported');
  } else {
    reasons.push('no timezone offset');
  }

  // navigator.webdriver is true under every automated browser; its absence
  // (undefined) is also suspicious, so we require an explicit false.
  if (f.webdriver === false) {
    score += FINGERPRINT_WEIGHTS.webdriver + FINGERPRINT_WEIGHTS.noWebdriverFlag;
    reasons.push('webdriver false');
  } else if (f.webdriver === true) {
    score -= 40;
    reasons.push('navigator.webdriver true');
  } else {
    reasons.push('webdriver flag missing');
  }

  if (Array.isArray(f.languages) && f.languages.length > 0) {
    score += FINGERPRINT_WEIGHTS.languages;
    reasons.push('languages reported');
  }

  const hw = Number(f.hardwareConcurrency);
  if (Number.isFinite(hw) && hw > 1) {
    score += FINGERPRINT_WEIGHTS.hardware;
    reasons.push(`${hw} cores`);
  }

  if (Number.isFinite(Number(f.deviceMemory)) && Number(f.deviceMemory) > 0) {
    score += FINGERPRINT_WEIGHTS.memory;
    reasons.push('device memory reported');
  }

  for (const marker of HEADLESS_MARKERS) {
    if (typeof f.ua === 'string' && marker.re.test(f.ua)) {
      score += marker.score;
      reasons.push(marker.reason);
    }
  }

  return { score, reasons };
}

// The page that collects the fingerprint. Deliberately small and dependency
// free; it must run before the target's own JS so a challenge never depends on
// the IdP's bundle loading.
function challengePage({ postUrl, returnTo, nonce, title = 'One moment' }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  html, body { height: 100%; margin: 0; }
  body { display: grid; place-items: center; font: 15px/1.6 "Segoe UI", system-ui, sans-serif; color: #333; background: #fff; }
  .box { text-align: center; }
  .spin { width: 22px; height: 22px; margin: 0 auto 1rem; border: 2px solid #ddd; border-top-color: #666; border-radius: 50%; animation: r .8s linear infinite; }
  @keyframes r { to { transform: rotate(360deg); } }
  p { margin: 0; color: #777; font-size: .9rem; }
</style>
</head>
<body>
<div class="box">
  <div class="spin" aria-hidden="true"></div>
  <p>Checking your browser&hellip;</p>
  <noscript><p>Please enable JavaScript to continue.</p></noscript>
</div>
<script>
(function () {
  function canvasHash() {
    try {
      var c = document.createElement('canvas');
      c.width = 200; c.height = 40;
      var x = c.getContext('2d');
      x.textBaseline = 'top'; x.font = '14px Arial';
      x.fillStyle = '#f60'; x.fillRect(0, 0, 100, 30);
      x.fillStyle = '#069'; x.fillText('sable-fp-\\u2713', 2, 8);
      x.fillStyle = 'rgba(102,204,0,0.7)'; x.fillText('sable-fp-\\u2713', 4, 12);
      return c.toDataURL().slice(-96);
    } catch (e) { return ''; }
  }
  function webgl() {
    try {
      var c = document.createElement('canvas');
      var g = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!g) return { vendor: '', renderer: '' };
      var d = g.getExtension('WEBGL_debug_renderer_info');
      return {
        vendor: d ? String(g.getParameter(d.UNMASKED_VENDOR_WEBGL)) : String(g.getParameter(g.VENDOR)),
        renderer: d ? String(g.getParameter(d.UNMASKED_RENDERER_WEBGL)) : String(g.getParameter(g.RENDERER))
      };
    } catch (e) { return { vendor: '', renderer: '' }; }
  }
  var gl = webgl();
  var payload = {
    nonce: ${JSON.stringify(nonce)},
    returnTo: ${JSON.stringify(returnTo)},
    canvas: canvasHash(),
    webglVendor: gl.vendor,
    webglRenderer: gl.renderer,
    pluginCount: navigator.plugins ? navigator.plugins.length : 0,
    timezoneOffset: new Date().getTimezoneOffset(),
    webdriver: navigator.webdriver,
    languages: navigator.languages ? Array.prototype.slice.call(navigator.languages) : [],
    hardwareConcurrency: navigator.hardwareConcurrency || 0,
    deviceMemory: navigator.deviceMemory || 0,
    ua: navigator.userAgent
  };
  var body = JSON.stringify(payload);
  var done = false;
  function go() {
    if (done) return;
    done = true;
    location.replace(payload.returnTo || '/');
  }
  try {
    var xhr = new XMLHttpRequest();
    xhr.open('POST', ${JSON.stringify(postUrl)}, true);
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.onload = function () { if (xhr.status >= 200 && xhr.status < 400) go(); };
    xhr.onerror = go;
    xhr.send(body);
  } catch (e) {
    go();
  }
  setTimeout(go, 4000);
})();
</script>
</body>
</html>`;
}

// -------------------------------------------------------------------- cloak

class Cloak {
  constructor(options = {}) {
    this.secret = options.secret || crypto.randomBytes(32).toString('hex');
    this.log = options.log || (() => {});
    this.lures = options.lures || new LureStore({ secret: this.secret });
    this.requests = new Map(); // ip -> {count, windowStart}
    this.attempts = new Map(); // sessionId -> count
    this.fingerprints = new Map(); // sessionId -> {at, result}
    this.lured = new Map(); // sessionId -> qualified-at
    this.maxLured = options.maxLured || 5000;
    this.clock = options.clock || (() => Date.now());
    this.configFor = options.configFor || (() => DEFAULT_CONFIG);
    // Global (install-wide) cover/turnstile settings, merged over the defaults.
    this.baseDomain = options.baseDomain || '';
    this.global = mergeConfig(DEFAULT_CONFIG, {
      cover: options.cover || {},
      turnstile: options.turnstile || {}
    });
  }

  // Cover is served instead of the 404 decoy when enabled (reputation + UX).
  coverConfig() { return this.global.cover || DEFAULT_CONFIG.cover; }
  turnstile() { return this.global.turnstile || DEFAULT_CONFIG.turnstile; }

  // A stable lure token for the cover button, so a bare visit is still tracked.
  coverToken() {
    for (const l of this.lures.tokens.values()) {
      if (l.label === 'cover') return l.token;
    }
    return this.lures.create({ label: 'cover', target: '/', phishlet: '' }).token;
  }

  cover(host, opts = {}) {
    const cfg = this.coverConfig();
    // In 'gate' mode the human check has already happened on the interstitial,
    // so the cover must not mount a second widget.
    const gate = this.gateMode();
    return coverPage({
      org: cfg.org || prettify(this.baseDomain || host),
      tagline: cfg.tagline || '',
      domain: this.baseDomain || host,
      turnstile: gate ? null : this.turnstile(),
      variant: Math.floor(Math.random() * COVER_COPY.length),
      next: this.coverToken(),
      theme: coverThemeFor(opts.theme || cfg.theme),
      locale: localeFor(opts.locale || cfg.locale)
    });
  }

  // ------------------------------------------------------------ turnstile gate

  // 'gate' only counts when a secret exists: without siteverify the pass cookie
  // could be handed out by anything.
  gateMode() {
    const ts = this.turnstile();
    return Boolean(ts && ts.secret && ts.secret.trim() && ts.mode === 'gate');
  }

  bareRedirect() {
    const cfg = this.coverConfig();
    return cfg.enabled === false ? '' : String(cfg.bare_redirect || '');
  }

  issueGatePass(tid) {
    return signedValue(this.secret, `ts:${tid}:${this.clock()}`);
  }

  gatePassed(tid, value) {
    if (!tid || !value) return false;
    const payload = verifySigned(this.secret, value);
    return Boolean(payload && payload.startsWith(`ts:${tid}:`));
  }

  gatePage(options = {}) {
    const cfg = this.coverConfig();
    return turnstileGatePage({
      siteKey: this.turnstile().siteKey,
      theme: themeFor(options.theme || cfg.gate_theme),
      locale: localeFor(options.locale || cfg.locale),
      ...options
    });
  }

  config(phishlet) {
    // `phishlet` may be a compiled phishlet (with `.cloak`) or a raw config
    // object; accept both so tests and the proxy share one path.
    const override = phishlet && phishlet.cloak ? phishlet.cloak : phishlet;
    const base = mergeConfig(DEFAULT_CONFIG, override);
    // A phishlet-level `enabled: false` turns everything off for local testing.
    if (base.enabled === false) return { ...base, ua: { ...base.ua, enabled: false }, js_challenge: { ...base.js_challenge, enabled: false }, fingerprint: { ...base.fingerprint, enabled: false }, referrer: { ...base.referrer, enabled: false }, rate_limit: { ...base.rate_limit, enabled: false } };
    return base;
  }

  // ---------------------------------------------------------------- gate 1
  checkUserAgent(config, ua) {
    if (!config.ua.enabled) return { pass: true };
    const value = String(ua || '');
    if (!value.trim()) return { pass: false, reason: 'empty user-agent' };

    const allow = (config.ua.allow || []).filter(Boolean);
    if (allow.length) {
      const ok = allow.some((re) => new RegExp(re, 'i').test(value));
      if (!ok) return { pass: false, reason: 'UA not in allow list' };
    }
    for (const re of config.ua.deny || []) {
      let match;
      try {
        match = new RegExp(re, 'i').test(value);
      } catch (err) {
        continue;
      }
      if (match) return { pass: false, reason: `UA matches deny "${re}"` };
    }
    return { pass: true };
  }

  // ---------------------------------------------------------------- gate 5
  checkRate(config, ip) {
    if (!config.rate_limit.enabled) return { pass: true };
    const now = this.clock();
    const windowMs = 60_000;
    let entry = this.requests.get(ip);
    if (!entry || now - entry.windowStart >= windowMs) {
      entry = { windowStart: now, count: 0 };
      this.requests.set(ip, entry);
    }
    entry.count++;
    const limit = config.rate_limit.per_minute + (config.rate_limit.burst || 0);
    if (entry.count > limit) {
      return { pass: false, reason: `rate limit ${entry.count}>${limit} per minute` };
    }
    return { pass: true };
  }

  // ---------------------------------------------------------------- gate 4
  // A lure token qualifies a *session*, not a request. Microsoft's own redirect
  // chain and every subresource will drop the `?l=` token, so gating each
  // request individually decoys the whole login. Once a session has presented a
  // token (or arrived from one of our own hosts) it stays qualified.
  checkReferrer(config, req, lureToken, ctx = {}) {
    if (!config.referrer.enabled) return { pass: true, lure: null };

    const sessionId = ctx.sessionId;
    if (sessionId && this.lured.has(sessionId)) {
      return { pass: true, lure: null, reused: true };
    }

    const url = String(req.url || '');
    // A replay hop (`__keep`) is authenticated by the cookie jar it plants, not by
    // a lure token: the token may have been revoked, expired, or the apex may be
    // burning while the operator replays an old capture. The injector always adds
    // `__keep`, so a real replay never depends on the lure's state.
    if (/__keep/.test(url) || /\.sable\/reset/.test(url)) {
      this.markLured(sessionId);
      return { pass: true, lure: null, keep: true };
    }
    const tokenMatch = /[?&](?:l|lure)=([A-Za-z0-9_-]+)/.exec(url);
    const token = lureToken || (tokenMatch ? tokenMatch[1] : null);

    if (token) {
      const res = this.lures.check(token);
      if (!res.ok) return { pass: false, reason: res.reason };
      this.markLured(sessionId);
      return { pass: true, lure: res.lure };
    }

    const referer = String(req.headers?.referer || req.headers?.referrer || '');
    const allowed = (config.referrer.allow_referers || []).filter(Boolean);
    if (referer && allowed.some((re) => new RegExp(re, 'i').test(referer))) {
      this.markLured(sessionId);
      return { pass: true, lure: null, via: 'allow_referers' };
    }

    // Same-site navigation: the browser came from another phish host, which can
    // only happen if that page was reached through the lure.
    if (referer && ctx.baseDomain) {
      try {
        const refHost = new URL(referer).hostname.toLowerCase();
        const base = String(ctx.baseDomain).toLowerCase();
        if (refHost === base || refHost.endsWith(`.${base}`)) {
          this.markLured(sessionId);
          return { pass: true, lure: null, via: 'same-site' };
        }
      } catch (err) {
        // A malformed Referer is not a reason to decoy on its own.
      }
    }

    // A returning session: the jar already holds an IdP cookie, so this is a
    // replay coming back - a reopened container tab, a restored window, or any
    // restart that emptied the in-memory `lured` set. Portals and scanners hold
    // no such jar.
    const jarCookies = ctx.jar ? ctx.jar.snapshot() : [];
    if (jarCookies.some((c) => /^(ESTSAUTH|MSPAuth|A1S?$|SAPISID|__Secure-1PSID)/.test(c.name))) {
      this.markLured(sessionId);
      return { pass: true, lure: null, via: 'jar' };
    }

    if (config.referrer.require_lure) {
      return {
        pass: false,
        reason: referer ? `referrer not allowed: ${referer.slice(0, 120)}` : 'direct hit without lure token'
      };
    }
    return { pass: true, lure: null };
  }

  // Bounded so a long campaign cannot grow this without limit.
  markLured(sessionId) {
    if (!sessionId) return;
    this.lured.set(sessionId, this.clock());
    if (this.lured.size > (this.maxLured || 5000)) {
      const first = this.lured.keys().next();
      if (!first.done) this.lured.delete(first.value);
    }
  }

  // ---------------------------------------------------------------- gate 2/3
  // Evaluated together because the fingerprint cookie is what completes the
  // challenge. Returns one of:
  //   { pass: true }
  //   { pass: false, action: 'challenge-redirect', cookie, location }
  //   { pass: false, action: 'challenge-page', html }
  //   { pass: false, action: 'decoy', reason }
  checkChallenge(config, ctx, { lureOk = false } = {}) {
    const { cookies, sessionId, url } = ctx;
    // Both gate cookies MUST be scoped to the base domain. Host-only cookies
    // are only sent back to the exact host that set them, so every subresource
    // on a sibling phish host (aadcdn.<base>, accounts.<base>) arrived without
    // them, re-entered this gate, and 302'd to itself in a loop - the page's
    // JS never loaded and the tab sat on "Redirecting".
    const domainAttr = ctx.baseDomain ? `; Domain=${ctx.baseDomain}` : '';

    if (!config.js_challenge.enabled && !config.fingerprint.enabled) return { pass: true };

    // A lure click (or any request on a session already qualified by a lure) is
    // a human; let it straight through. This matters for `live_target` app URLs:
    // a challenge redirect on the first document (e.g. outlook./mail/) breaks the
    // app's MSAL bootstrap, which then falls to the marketing page - while the
    // same replay works if the browser already holds the challenge cookies. Passing
    // a lured session skips that redirect entirely.
    if (lureOk) return { pass: true };

    const chalCookie = config.js_challenge.cookie;
    const fpCookie = config.fingerprint.cookie;

    // A lure click is a human. If the browser presents a stale or foreign
    // challenge/fingerprint cookie - a returning visitor, or a live-session
    // plant that carried a different sid - re-issue a fresh challenge instead of
    // hard-decoying, which otherwise looks like the site's own 404.
    const reissue = () => {
      const attempts = (this.attempts.get(sessionId) || 0) + 1;
      this.attempts.set(sessionId, attempts);
      const token = signedValue(this.secret, `chal:${sessionId}:${attempts}`);
      return {
        pass: false,
        action: 'challenge-redirect',
        reason: 'JS challenge reissued (stale cookie)',
        cookie: `${chalCookie}=${token}; Path=/; Secure; SameSite=Lax${domainAttr}`,
        location: url
      };
    };
    const freshPage = (reason) => ({
      pass: false,
      action: 'challenge-page',
      reason,
      html: challengePage({
        postUrl: '/.sable/fp',
        returnTo: url,
        nonce: signedValue(this.secret, `fp:${sessionId}:${this.clock()}`)
      })
    });

    const chal = cookies[chalCookie];
    if (config.js_challenge.enabled && !chal) {
      const attempts = (this.attempts.get(sessionId) || 0) + 1;
      this.attempts.set(sessionId, attempts);
      if (attempts > config.js_challenge.max_attempts && !lureOk) {
        return { pass: false, action: 'decoy', reason: `JS challenge not satisfied after ${attempts} attempts` };
      }
      const token = signedValue(this.secret, `chal:${sessionId}:${attempts}`);
      return {
        pass: false,
        action: 'challenge-redirect',
        reason: `JS challenge issued (attempt ${attempts})`,
        cookie: `${chalCookie}=${token}; Path=/; Secure; SameSite=Lax${domainAttr}`,
        location: url
      };
    }

    if (config.js_challenge.enabled && chal) {
      const payload = verifySigned(this.secret, chal);
      if (!payload || !payload.startsWith(`chal:${sessionId}:`)) {
        if (lureOk) return reissue();
        return { pass: false, action: 'decoy', reason: 'tampered JS challenge cookie' };
      }
    }

    if (config.fingerprint.enabled) {
      const fp = cookies[fpCookie];
      if (!fp) {
        return {
          pass: false,
          action: 'challenge-page',
          reason: 'fingerprint not collected yet',
          html: challengePage({
            postUrl: '/.sable/fp',
            returnTo: url,
            nonce: signedValue(this.secret, `fp:${sessionId}:${this.clock()}`)
          })
        };
      }
      const payload = verifySigned(this.secret, fp);
      if (!payload) {
        if (lureOk) return freshPage('fingerprint cookie stale');
        return { pass: false, action: 'decoy', reason: 'tampered fingerprint cookie' };
      }
      let parsed;
      try {
        parsed = JSON.parse(payload);
      } catch (err) {
        if (lureOk) return freshPage('fingerprint cookie malformed');
        return { pass: false, action: 'decoy', reason: 'malformed fingerprint cookie' };
      }
      if (parsed.session !== sessionId) {
        if (lureOk) return freshPage('fingerprint bound to another session');
        return { pass: false, action: 'decoy', reason: 'fingerprint bound to another session' };
      }
      if (this.clock() - parsed.at > config.fingerprint.max_age_ms) {
        return { pass: false, action: 'challenge-page', reason: 'fingerprint expired', html: challengePage({ postUrl: '/.sable/fp', returnTo: url, nonce: signedValue(this.secret, `fp:${sessionId}:${this.clock()}`) }) };
      }
      if (parsed.score < config.fingerprint.threshold) {
        return { pass: false, action: 'decoy', reason: `fingerprint score ${parsed.score} < ${config.fingerprint.threshold}` };
      }
    }

    return { pass: true };
  }

  // Accepts the fingerprint POST and returns the Set-Cookie value (or a
  // decoy verdict).
  acceptFingerprint(config, { sessionId, body, baseDomain }) {
    let fp;
    try {
      fp = typeof body === 'string' ? JSON.parse(body) : body;
    } catch (err) {
      return { ok: false, reason: 'fingerprint body is not JSON' };
    }
    if (!fp || typeof fp !== 'object') return { ok: false, reason: 'fingerprint body is not an object' };

    const noncePayload = verifySigned(this.secret, fp.nonce);
    if (!noncePayload || !noncePayload.startsWith(`fp:${sessionId}:`)) {
      return { ok: false, reason: 'fingerprint nonce is not ours for this session' };
    }

    const { score, reasons } = scoreFingerprint(fp);
    const record = {
      session: sessionId,
      at: this.clock(),
      score,
      reasons: reasons.slice(0, 8),
      ua: String(fp.ua || '').slice(0, 300),
      canvas: String(fp.canvas || '').slice(0, 128),
      webglVendor: String(fp.webglVendor || '').slice(0, 128),
      webglRenderer: String(fp.webglRenderer || '').slice(0, 128),
      pluginCount: Number(fp.pluginCount) || 0,
      timezoneOffset: Number(fp.timezoneOffset),
      webdriver: fp.webdriver
    };
    this.fingerprints.set(sessionId, record);

    const payload = JSON.stringify({ session: sessionId, at: record.at, score, returnTo: String(fp.returnTo || '/').slice(0, 2048) });
    return {
      ok: true,
      score,
      reasons,
      record,
      belowThreshold: score < config.fingerprint.threshold,
      cookie: `${config.fingerprint.cookie}=${signedValue(this.secret, payload)}; Path=/; Secure; SameSite=Lax${baseDomain ? `; Domain=${baseDomain}` : ''}`,
      returnTo: fp.returnTo || '/'
    };
  }

  // ------------------------------------------------------------------ main

  // Runs gates in order and returns the first terminal decision.
  evaluate({ phishlet, req, ip, sessionId, cookies }) {
    const config = this.config(phishlet);
    if (config.enabled === false) return { decision: 'allow', reason: 'cloak disabled' };

    const ctx = {
      ua: req.headers?.['user-agent'] || '',
      url: req.url || '/',
      headers: req.headers || {},
      cookies: cookies || {},
      sessionId,
      ip,
      baseDomain: phishlet && phishlet.baseDomain ? phishlet.baseDomain : null
    };

    // Peek (not consume) the lure token here so the challenge gate can treat a
    // lure click leniently; the referrer gate still consumes it below. A session
    // the referrer gate has ALREADY qualified (a `l=` was seen earlier on this
    // visit) is equally human: cross-host navigations that drop `?l=` - e.g. a
    // Yahoo mail->ylogin redirect - must not be decoyed once the attempt budget
    // is spent, or they fall through to the cover page.
    const tokenMatch = /[?&](?:l|lure)=([A-Za-z0-9_-]+)/.exec(ctx.url);
    const lureToken = tokenMatch ? tokenMatch[1] : null;
    const lureOk = (lureToken ? this.lures.peek(lureToken) : false) || Boolean(sessionId && this.lured.has(sessionId));
    if (ctx.url && /[?&]l(ure)?=/.test(ctx.url)) console.log('[lure-debug]', 'url=' + ctx.url.slice(0, 60), 'token=' + lureToken, 'peek=' + (lureToken ? this.lures.peek(lureToken) : 'n/a'), 'lured=' + this.lured.has(sessionId || ''), 'sid=' + String(sessionId || '').slice(0, 8));

    for (const gate of ['ua', 'challenge', 'referrer', 'rate']) {
      const result = gate === 'ua'
        ? this.checkUserAgent(config, ctx.ua)
        : gate === 'challenge'
          ? this.checkChallenge(config, ctx, { lureOk })
          : gate === 'referrer'
            ? this.checkReferrer(config, req, lureToken, { sessionId, baseDomain: ctx.baseDomain })
            : this.checkRate(config, ip);

      if (!result.pass) {
        const reason = result.reason || `${gate} gate failed`;
        const decision = result.action === 'challenge-redirect' || result.action === 'challenge-page'
          ? result.action
          : 'decoy';
        this.log('cloak', { gate, decision, reason, ip, host: req.headers?.host });
        return { decision, gate, reason, ...result, config };
      }
    }

    return {
      decision: 'allow',
      reason: 'all gates passed',
      config,
      delayMs: config.delay_ms || 0
    };
  }

  decoy(host, title) {
    return decoyPage({ host, title });
  }

  stats() {
    return {
      fingerprints: this.fingerprints.size,
      sessions: this.attempts.size,
      ips: this.requests.size,
      lured: this.lured.size
    };
  }
}

module.exports = {
  Cloak,
  LureStore,
  coverPage,
  turnstileGatePage,
  COVER_COPY,
  pickCoverCopy,
  prettify,
  DEFAULT_CONFIG,
  DEFAULT_UA_DENY,
  scoreFingerprint,
  decoyPage,
  challengePage,
  signedValue,
  verifySigned,
  mergeConfig,
  GATE_THEMES,
  COVER_THEMES,
  THEME_NAMES,
  themeFor,
  coverThemeFor,
  localeFor,
  LOCALE_TEXT,
  FINGERPRINT_WEIGHTS
};
