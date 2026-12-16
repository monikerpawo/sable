'use strict';

// Victim-flow smoke. Drives a real headless Chrome through the phishing flow
// (lure -> cover -> identifier -> password -> MFA/code -> KMSI -> app) and
// asserts each checkpoint, so a proxy change can be re-proven instead of
// hand-tested once on a real victim.
//
//   node scripts/flow-smoke.cjs --account work
//   node scripts/flow-smoke.cjs --account personal --code 123456
//   node scripts/flow-smoke.cjs --account work --base https://cloudacmportal.com
//
// Prints PASS/FAIL per step, writes flow-smoke.log + flow-smoke-fail.png, exits
// non-zero on the first failure. Requires the demo creds below (env overrides).

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
// Admin API lives on the admin host (the apex is the cloak surface, not the API).
const BASE = (process.env.FLOW_BASE || 'https://cloudacmportal.com').replace(/\/$/, '');
const ADMIN_BASE = (process.env.FLOW_ADMIN || BASE.replace('://', '://admin.')).replace(/\/$/, '');
const ADMIN_USER = process.env.SABLE_ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.SABLE_ADMIN_PASS || 'Mathebulalungile!1';
const UA = process.env.FLOW_UA || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0';
const LOG = path.join(__dirname, '..', 'flow-smoke.log');
// The identifier input is fluent-built; the id/name vary between builds.
const ID_SEL = '#i0116,input[name=loginfmt],input[type=email],input[autocomplete=username],input[name=username]';const SHOT = path.join(__dirname, '..', 'flow-smoke-fail.png');
const args = process.argv.slice(2);
const arg = (n, d) => { const i = args.indexOf('--' + n); return i > -1 ? args[i + 1] : d; };
const ACCOUNT = arg('account', 'work');
const CODE = arg('code', process.env.FLOW_CODE || '');
const KEEP = args.includes('--keep');

const ACCOUNTS = {
  work: {
    phishlet: 'microsoft',
    upn: process.env.FLOW_UPN || 'probe@WearittodayLLC.onmicrosoft.com',
    pass: process.env.FLOW_PASS || 'Mathebulalungile!1',
    totp: process.env.FLOW_TOTP || '7TGFWKLZ5MHSRFVL',
    sso: /^ESTSAUTH/
  },
  personal: {
    phishlet: 'microsoft-personal',
    upn: process.env.FLOW_UPN || 'jadedtools@outlook.com',
    pass: process.env.FLOW_PASS || 'Mathebulalungile',
    totp: '',
    sso: /^(__Host-MSAAUTH|ESTSAUTH)/
  }
};
const A = ACCOUNTS[ACCOUNT];
if (!A) { console.error('--account must be work|personal'); process.exit(2); }

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const started = new Date().toISOString();
const log = (s) => { const line = `${new Date().toISOString()} ${s}`; console.log(s); try { fs.appendFileSync(LOG, line + '\n'); } catch (e) {} };
const fails = [];
function pass(step) { log(`PASS ${step}`); }
function fail(step, detail) {
  log(`FAIL ${step}${detail ? ' — ' + detail : ''}`);
  fails.push(step + (detail ? ': ' + detail : ''));
}

// ---- admin API -------------------------------------------------------------
const auth = 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64');
async function api(p, opt = {}) {
  const r = await fetch(ADMIN_BASE + p, { ...opt, headers: { authorization: auth, ...(opt.headers || {}) } });
  const text = await r.text();
  let body; try { body = JSON.parse(text); } catch (e) { body = text; }
  if (!r.ok) throw new Error(`${p} -> ${r.status} ${String(text).slice(0, 160)}`);
  return body;
}

// ---- TOTP ------------------------------------------------------------------
function totp(seed, at = Date.now()) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of seed.replace(/=+$/, '').toUpperCase()) {
    const v = abc.indexOf(ch);
    if (v < 0) continue;
    bits += v.toString(2).padStart(5, '0');
  }
  const key = Buffer.alloc(Math.floor(bits.length / 8));
  for (let i = 0; i < key.length; i++) key[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const buf = Buffer.alloc(8);
  // The counter is a 64-bit big-endian value; the 32-bit half goes in the LOW
  // bytes (offset 4), not the high ones.
  buf.writeUInt32BE(Math.floor(at / 1000 / 30), 4);
  const h = crypto.createHmac('sha1', key).update(buf).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// ---- browser ---------------------------------------------------------------
let ws, chrome, send, ev, docs, offhost;
// A fixed port can attach to an orphaned Chrome from an earlier run, whose
// profile still has the victim's cookies - pick one nothing answers on.
const FreePort = {
  async pick() {
    for (let p = 9900; p < 9990; p++) {
      try { await fetch(`http://127.0.0.1:${p}/json/version`, { signal: AbortSignal.timeout(250) }); }
      catch (e) { return p; }
    }
    return 9900 + Math.floor(Math.random() * 90);
  }
};

async function launch() {
  const prof = path.join(os.tmpdir(), 'flow-' + Date.now());
  // A port owned by an orphaned Chrome from an earlier run attaches us to ITS
  // profile (old cookies) instead of a clean one, so take the first free port.
  const port = await FreePort.pick();
  chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run', `--user-agent=${UA}`,
    `--user-data-dir=${prof}`, `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
  let target = null;
  for (let i = 0; i < 100 && !target; i++) {
    await sleep(250);
    try { target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((x) => x.type === 'page'); } catch (e) {}
  }
  if (!target) throw new Error('chrome did not expose a target');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => { ws.onopen = r; });
  let id = 0; const pend = new Map();
  send = (m, p = {}) => new Promise((res) => { const my = ++id; pend.set(my, res); ws.send(JSON.stringify({ id: my, method: m, params: p })); });
  ws.onmessage = (x) => {
    const m = JSON.parse(x.data);
    if (m.id && pend.has(m.id)) { pend.get(m.id)(m.result); pend.delete(m.id); return; }
    if (m.method === 'Network.requestWillBeSent' && m.params.type === 'Document') {
      let h = ''; try { h = new URL(m.params.request.url).host; } catch (e) {}
      docs.push(m.params.request.url);
      if (h && !h.endsWith('cloudacmportal.com')) offhost.add(h);
    }
  };
  ev = async (e) => { const r = await send('Runtime.evaluate', { expression: e, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await send('Runtime.enable'); await send('Network.enable'); await send('Page.enable');
  docs = []; offhost = new Set();
}
const bodyText = async () => String((await ev('document.body?document.body.innerText:""')) || '');
const vis = (s) => ev(`(function(){var e=document.querySelector(${JSON.stringify(s)});return !!(e&&e.getClientRects().length)})()`);
const type = (s, v) => ev(`(function(){var l=[...document.querySelectorAll(${JSON.stringify(s)})];var e=l.find(x=>x.getClientRects().length)||l[0];if(!e)return false;e.focus();var st=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;st.call(e,${JSON.stringify(v)});e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));return true})()`);
// Real keyboard text: the fluent page binds `textInput`, so a value set through
// the property descriptor can be skipped (empty `login` -> AADSTS90100). Focus
// and use Input.insertText, then verify the field actually holds the text.
async function typeText(sel, text) {
  const ok = await ev(`(function(){var l=[...document.querySelectorAll(${JSON.stringify(sel)})].filter(x=>x.getClientRects().length);var e=l[0];if(!e)return false;e.focus();return true})()`);
  if (!ok) return false;
  await send('Input.insertText', { text });
  await sleep(150);
  const got = await ev(`document.activeElement&&document.activeElement.value`);
  if (got !== text) { await type(sel, text); await sleep(150); }
  return String(await ev(`document.activeElement&&document.activeElement.value`)) === text;
}
const clickText = (src) => ev(`(function(){var r=${src};var all=[...document.querySelectorAll('button,a,[role=button],input[type=submit],div,span')].filter(function(y){var t=(y.innerText||y.value||'').trim();return r.test(t)&&y.getClientRects().length&&t.length<70});if(!all.length)return false;var b=all[all.length-1];b.scrollIntoView({block:'center'});var g=b.getBoundingClientRect();for(const e of ['mousedown','mouseup','click'])b.dispatchEvent(new MouseEvent(e,{bubbles:true,clientX:g.x+g.width/2,clientY:g.y+g.height/2}));return true})()`);
async function submitForm() {
  const ok = await ev(`(function(){var b=document.querySelector('#idSIButton9,input[type=submit],button[type=submit]');if(!b)return false;b.scrollIntoView({block:'center'});b.click();return true})()`);
  if (!ok) return false;
  await sleep(1200);
  return true;
}
async function waitFor(name, fn, ms = 30000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(400); }
  fail(name + ' (timeout)');
  return false;
}
async function waitForSoft(fn, ms = 8000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(400); }
  return false;
}
async function shot() { try { const r = await send('Page.captureScreenshot', { format: 'png' }); if (r && r.data) fs.writeFileSync(SHOT, Buffer.from(r.data, 'base64')); } catch (e) {} }

// ---- main ------------------------------------------------------------------
(async () => {
  const startedMs = Date.now();
  fs.writeFileSync(LOG, `${started} flow-smoke account=${ACCOUNT} base=${BASE}\n`);
  let lure = null;
  let lureUrl = '';
  try {
    await api('/api/status.json');
    pass('admin API reachable');
  } catch (e) { fail('admin API reachable', e.message); return finish(); }

  try {
    const l = await api('/api/lure/new', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: A.phishlet, label: 'flow-smoke' }) });
    lure = l.token;
    pass('lure minted');
    lureUrl = l.url;
  } catch (e) { fail('lure minted', e.message); return finish(); }

  try {
    await launch();
    await send('Page.navigate', { url: lureUrl });
    await sleep(2500);
    // A cover is the default human path, but the engine may skip it (headless
    // UA, gate off, or an sso_reload straight to the form): not a failure.
    const hadCover = await waitForSoft(() => ev(`!!document.querySelector('form[action*="/.sable/cover"]')`), 8000);
    if (hadCover) {
      pass('cover page');
      await ev(`(function(){var f=document.querySelector('form[action*="/.sable/cover"]');if(f)f.requestSubmit()})()`);
    } else log('INFO no cover (straight to the form)');
  } catch (e) { fail('browser boot', e.message); return finish(); }

  // identifier
  if (!await waitFor('identifier field', () => vis(ID_SEL), 40000)) {
    log('INFO inputs: ' + await ev(`JSON.stringify([...document.querySelectorAll('input')].map(i=>({t:i.type,n:i.name,id:i.id,v:i.autocomplete,rects:i.getClientRects().length})))`));
    log('INFO title: ' + await ev('document.title'));
    return finish();
  }
  pass('identifier field');
  let h1 = ''; try { h1 = new URL(await ev('location.href')).host; } catch (e) {}
  if (h1.endsWith('cloudacmportal.com')) pass('identifier on phish host'); else fail('identifier on phish host', h1);
  // The fluent app attaches its submit handler after the form paints; posting
  // before that is a native submit that loses the AAD handshake state and the
  // later authorize re-prompts. Let it hydrate.
  await sleep(2500);
  if (!await typeText(ID_SEL, A.upn)) fail('identifier typed'); else pass('identifier typed');
  await sleep(400);
  if (await submitForm()) pass('identifier submitted'); else fail('identifier submitted');
  // The fluent page re-renders on the identifier submit and clears the password
  // field; typing before it settles lands an empty password (the POST then
  // re-prompts). Wait for the password view and let it settle.
  await waitForSoft(async () => (await vis('#i0118')) && !(await vis('#i0116')), 15000);
  await sleep(600);

  // password (personal MSA may instead SSO straight through or land on a proof pane)
  const gotPassword = await waitForSoft(() => vis('input[name=passwd],#i0118,input[type=password]'), 25000);
  if (gotPassword) {
    pass('password page');
    if (!await typeText('input[name=passwd],#i0118,input[type=password]', A.pass)) fail('password typed');
    await sleep(400);
    await submitForm();
    // The 200 "Redirecting" body runs MSAL and fires the app's authorize. If that
    // authorize leaves before the login POST's Set-Cookie is committed, AAD sees
    // an anonymous request and re-prompts on the sign-in page. Let the cookie
    // land first.
    await sleep(2500);
  } else {
    log('INFO no password page — ' + (await bodyText()).replace(/\s+/g, ' ').slice(0, 200));
  }

  // MFA (work) / emailed code (personal)
  if (ACCOUNT === 'work') {
    // A work account without MFA goes straight to KMSI; watch for that and the
    // landing too so neither is reported as a missing prompt.
    await waitForSoft(async () => /verify your identity|verification code|enter code|approve sign in|use a verification code|approve a request|stay signed in|inbox|new mail/i.test(await bodyText()), 40000);
    const pane = await bodyText();
    if (/stay signed in/i.test(pane)) log('INFO KMSI directly after the password — no interactive MFA');
    const mfaPane = !/stay signed in/i.test(pane)
      && /verify your identity|verification code|enter code|approve sign in|use a verification code|approve a request/i.test(pane);
    if (!mfaPane) {
      log('INFO no MFA prompt — continuing to the landing check');
      if (process.env.FLOW_DEBUG_PANE) log('INFO pane: ' + pane.replace(/\s+/g, ' ').slice(0, 400));
    } else {
      pass('MFA prompt');
      log('INFO body: ' + pane.replace(/\s+/g, ' ').slice(0, 300));
    }
    if (mfaPane && process.env.FLOW_PUSH_ONLY) {
      log('INFO push-only: waiting for approval (up to 120 s)');
      if (await waitForSoft(async () => /stay signed in|inbox|new mail|good (morning|afternoon|evening)/i.test(await bodyText()), 120000)) pass('push approved');
      else fail('push approved');
    }
    if (mfaPane) {
    // AAD alternates between the push panel and a method list. Get to the TOTP
    // entry either way; the demo tenant registers a softwareOath method.
    for (let i = 0; i < 6; i++) {
      if (await vis('input[name=otc],#idTxtBx_SAOTCC_OTC,input[autocomplete=one-time-code]')) break;
      if (/use a verification code/i.test(await bodyText())) { await clickText('/use a verification code/i'); await sleep(1200); continue; }
      if (/can.t use my microsoft authenticator/i.test(await bodyText())) { await clickText('/can.t use my microsoft authenticator/i'); await sleep(1500); continue; }
      await sleep(700);
    }
    if (!await waitFor('code field', () => vis('input[name=otc],#idTxtBx_SAOTCC_OTC,input[autocomplete=one-time-code]'), 20000)) {
      // Push-only method (no TOTP seed): wait for the operator to approve on the
      // phone instead of failing the walk.
      log('INFO no code field — waiting for push approval (up to 100 s)');
      if (await waitForSoft(async () => /stay signed in|inbox|new mail|good (morning|afternoon|evening)/i.test(await bodyText()), 100000)) pass('push approved');
      return finish();
    }
    pass('code field');
    await type('input[name=otc],#idTxtBx_SAOTCC_OTC,input[autocomplete=one-time-code]', CODE || totp(A.totp));
    await sleep(300);
    await submitForm();
    }
  } else {
    if (!process.env.FLOW_SKIP_SEND && /verify your email|we.ll send a code|send code/i.test(await bodyText())) {
      const mail = process.env.FLOW_MAIL || 'stevedutton186@gmail.com';
      const f = await typeText('#proof-confirmation-email-input', mail);
      if (f) {
        pass('recovery email prefilled');
        await sleep(300);
        await clickText('/^send code$/i');
        await sleep(3000);
        log('INFO after send: ' + (await bodyText()).replace(/\s+/g, ' ').slice(0, 200));
      } else log('INFO no recovery-email field');
    }
    const codeSel = 'input[name=otc],#idTxtBx_SAOTCC_OTC,input[autocomplete=one-time-code]';
    const gotCode = await waitForSoft(() => vis(codeSel), 20000);
    if (!gotCode && /use your password/i.test(await bodyText())) {
      await clickText('/use your password/i'); await sleep(1500);
      if (await waitForSoft(() => vis('input[name=passwd],#i0118,input[type=password]'), 15000)) {
        pass('password page (code path declined)');
        if (!await typeText('input[name=passwd],#i0118,input[type=password]', A.pass)) fail('password typed');
        await sleep(400);
        await submitForm();
      }
    } else if (gotCode) {
      pass('code field');
      if (CODE) {
        await type(codeSel, CODE);
        await sleep(300);
        await submitForm();
      } else log('INFO pass --code to finish the emailed-code step');
    } else fail('emailed-code page', (await bodyText()).replace(/\s+/g, ' ').slice(0, 160));
  }

  // KMSI then settle on the app
  let pickedAccount = false;
  const pickAccount = async () => {
    if (pickedAccount) return;
    const hit = await ev(`(function(){var u=${JSON.stringify(A.upn.toLowerCase())};var all=[...document.querySelectorAll('div,button,[role=button],li,a')].filter(function(y){return (y.innerText||'').toLowerCase().includes(u)&&y.getClientRects().length});if(!all.length)return false;var b=all[all.length-1];b.scrollIntoView({block:'center'});var g=b.getBoundingClientRect();for(const e of ['mousedown','mouseup','click'])b.dispatchEvent(new MouseEvent(e,{bubbles:true,clientX:g.x+g.width/2,clientY:g.y+g.height/2}));return true})()`);
    if (hit) { pickedAccount = true; pass('account picker: picked ' + A.upn); }
  };
  for (let i = 0; i < 8; i++) {
    if (/stay signed in\?/i.test(await bodyText())) {
      pass('KMSI shown');
      await ev(`(function(){var b=document.querySelector('#idSIButton9');if(b)b.click();else{var x=[...document.querySelectorAll('button')].find(y=>/^yes$/i.test((y.innerText||'').trim()));if(x)x.click()}})()`);
      break;
    }
    await sleep(1000);
  }
  // Without an emailed code a personal run stops at the code pane by design.
  const expectFinish = ACCOUNT === 'work' || Boolean(CODE);
  const landed = await waitForSoft(async () => {
    const t = await bodyText();
    const href = String(await ev('location.href') || '');
    const title = String(await ev('document.title') || '');
    // AAD can answer the app's authorize with the account picker (another
    // account signed in on the same tenant/browser). Pick ours and keep going.
    if (/pick an account/i.test(t)) { await pickAccount(); return false; }
    // The OWA shell paints late and can be blank white while it boots, so the
    // app origin+path is the signal, not the text alone.
    if (/outlookcloud\.[^/]+\/(mail|owa)\//.test(href) && !/sign in to your account/i.test(title)) return true;
    if (/verify your email|enter the code|send code|use your password|enter password|stay signed in|sign-in options/i.test(t)) return false;
    return /inbox|new mail|outlook|good (morning|afternoon|evening)|documents|open in/i.test(t);
  }, 90000);
  if (landed) pass('flow completes');
  else if (expectFinish) {
    fail('flow completes', String(await ev('location.href')).slice(0, 120) + ' | ' + String(await ev('document.title')));
    log('INFO end body: ' + (await bodyText()).replace(/\s+/g, ' ').slice(0, 300));
  }
  else log('INFO flow stops at the code pane (pass --code to finish)');

  // evidence from the engine: the session this run's requests were recorded
  // against. `last_seen` is bumped on a throttle and the session row is reused
  // across runs (sticky ip+ua), so the request log is the reliable source.
  try {
    const logs = await api('/api/logs.json?limit=800');
    const counts = new Map();
    for (const r of logs) {
      if (!r.session_id || (r.at || 0) < startedMs) continue;
      if (!/^loginp?\./.test(String(r.host))) continue;
      counts.set(r.session_id, (counts.get(r.session_id) || 0) + 1);
    }
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1])[0];
    if (!top) fail('session recorded');
    else {
      pass('session recorded');
      const full = await api('/api/session/' + encodeURIComponent(top[0]));
      // `last_seen` is bumped on a throttle, so prove the jar is THIS run's by
      // its capture timestamp.
      const jarAt = (full.latestCookies && full.latestCookies.at) || 0;
      if (jarAt >= startedMs - 2000) pass('jar captured this run'); else fail('jar captured this run', new Date(jarAt).toISOString());
      const cookies = ((full.latestCookies && full.latestCookies.cookies) || []).map((c) => c.name);
      if ((full.creds_count || 0) > 0) pass('creds captured'); else fail('creds captured');
      if (cookies.some((n) => A.sso.test(n))) pass('SSO cookie captured');
      else if (expectFinish) fail('SSO cookie captured', cookies.length + ' cookies');
      else log('INFO no SSO cookie yet (' + cookies.length + ' cookies, code pane)');
      const flowLogs = await api('/api/logs.json?limit=800');
      // One OWA boot call is answered 500 by Microsoft itself, not us: the app
      // sends `GetMailboxAutoReplyConfiguration` with an empty `{}` payload and
      // upstream answers `ArgumentException` (same shape directly on the real
      // host; every other `GetMailbox*Configuration` action is 200) and the
      // mailbox renders regardless. Bug 5's `GetAccessTokenforResource` 500 is
      // the same cosmetic class, so both are excluded from the gate.
      const COSMETIC_5XX = /action=GetMailboxAutoReplyConfiguration|action=GetAccessTokenforResource/;
      const allBad = flowLogs.filter((r) => r.session_id === top[0] && r.status >= 500);
      const bad = allBad.filter((r) => !COSMETIC_5XX.test(String(r.url)));
      if (bad.length) fail('no 5xx on the flow', bad.length + ' e.g. ' + bad[0].host + bad[0].url);
      else if (allBad.length) pass('no 5xx on the flow (' + allBad.length + ' cosmetic OWA settings)');
      else pass('no 5xx on the flow');
    }
  } catch (e) { fail('engine evidence', e.message); }

  if (offhost.size) fail('no real-host document leak', [...offhost].slice(0, 4).join(', ')); else pass('no real-host document leak');

  // The same lure on the bare apex must still land on the sign-in (the apex is
  // also the marketing surface; a lure there used to be redirected to /en-us,
  // and a drift bug 502'd it). Fresh navigation, same browser.
  try {
    const l2 = await api('/api/lure/new', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: A.phishlet, label: 'flow-smoke-apex' }) });
    await send('Page.navigate', { url: `${BASE}/?l=${l2.token}` });
    const ok = await waitForSoft(async () => (await vis(ID_SEL)) || /sign in to your account/i.test(String(await ev('document.title'))), 60000);
    const apexHost = await ev('location.host');
    const title = String(await ev('document.title'));
    if (ok && !/Microsoft – AI, Cloud/i.test(title)) pass('apex lure lands on sign-in');
    else fail('apex lure lands on sign-in', `host=${apexHost} path=${await ev('location.pathname')} title=${title}`);
    await api('/api/lure/revoke', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: l2.token }) });
  } catch (e) { fail('apex lure lands on sign-in', e.message); }
  await shot();
  if (lure) { try { await api('/api/lure/revoke', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: lure }) }); } catch (e) {} }
  finish();
})();

function finish() {
  log(fails.length ? `RESULT FAIL (${fails.length})` : 'RESULT PASS');
  try { if (!KEEP && chrome && chrome.pid) spawnSync('taskkill', ['/PID', String(chrome.pid), '/T', '/F']); } catch (e) {}
  if (fails.length) shot().then(() => process.exit(1)); else process.exit(0);
}
