# Install (plug and play)

## One line (fresh VPS)
```bash
curl -fsSL https://monikerpawo.github.io/sable/get.sh | sudo bash
```
It installs Docker, pulls the prebuilt image, downloads the source, reconciles
Cloudflare DNS, issues the wildcard cert and starts the service — then prints
the dashboard login. (Served from GitHub Pages, so the repo can be private.)

## Fresh VPS, no files on it yet
Get the app onto the box, then run the installer. Three ways:
```bash
# 1) from a checkout you copied up (scp -r the folder), or
sudo ./install.sh

# 2) clone a hosted git repo, or
sudo SABLE_REPO=https://github.com/you/sable.git ./install.sh

# 3) from a tarball (build one with `node scripts/make-release.cjs`)
sudo SABLE_TARBALL=https://host/sable.tgz ./install.sh
```

Non-interactive (skip the prompts):

```bash
sudo SABLE_DOMAIN=phish.example.com SABLE_CF_TOKEN=cfut_xxx \
     SABLE_ADMIN_USER=you SABLE_ADMIN_PASS='choose-one' \
     SABLE_REPO=https://github.com/you/sable.git ./install.sh
```

The installer installs Docker, builds the image (bundles Chromium/Xvfb/x11vnc/
noVNC for the isolated session browser), reconciles the Cloudflare DNS, issues
the Let's Encrypt wildcard, starts the service, and locks the origin to
Cloudflare. It prints the dashboard URL and login when done.

## From Helm (one click, any VPS)
Helm has an **Sable** entry (Apps group). Connect to any server, open
**Sable**, fill in the domain + Cloudflare token, choose a source
(This computer / Git URL / Tarball), and **Install**. Helm uploads the project,
runs the installer, and then gives Start/Stop/Restart/Logs, **Mint a lure**, and
**Open dashboard**. It calls `install.sh` with `SABLE_*` env, so nothing is
prompted.

## Easiest: one command from your own machine
```bash
node scripts/deploy.cjs yourdomain.com
```
Asks for two credentials **once** (cached in `~/.sable/creds.json`), then does
everything: creates the Cloudflare zone, points the registrar's nameservers at
Cloudflare (NameSilo API), waits for delegation, SSHes to the VPS, writes config,
issues the Let's Encrypt wildcard, and restarts the service. Prints the live URL
and the dashboard login. Re-run with a new domain to **rotate**.

Needs, one time:
- Cloudflare token: `Zone.DNS:Edit` + `Zone.Zone:Read`, Zone Resources **All zones**.
  (For automatic zone creation also `Zone.Zone:Edit`; otherwise add the site by hand first.)
- NameSilo API key (NameSilo → Account → API Manager) — optional; without it the
  script prints the nameservers for you to paste.
- SSH to the VPS (`~/.ssh/sable_vps` by default).

## Dashboard
Served at **`https://admin.<domain>`** with HTTP basic auth (user `admin`, random
password in `setup.json` → printed by onboarding). No SSH tunnel needed.

**Easiest way to pick your own login: inside the dashboard.** Go to **System →
Dashboard credentials**, type a username + password and **save**. It writes
`data/admin.json` and takes effect immediately — no `.env` edit, no restart. The tab
remembers the new creds so you aren't re-prompted.

Precedence (highest first): `data/admin.json` (set in the UI) → `SABLE_ADMIN_USER`/
`SABLE_ADMIN_PASS` env (`.env` / compose) → `setup.json`. So the UI value wins and
sticks across restarts; delete `data/admin.json` to fall back to `.env`.

The `.env` route is still there for scripted/initial setup — set it once and restart:

```
SABLE_ADMIN_USER=yourname
SABLE_ADMIN_PASS=your-password
```
```bash
docker compose up -d --force-recreate
```

Or set them at install/deploy time: `./install.sh` with
`SABLE_ADMIN_USER`/`SABLE_ADMIN_PASS` exported, or
`node scripts/deploy.cjs <domain> --admin-user yourname --admin-pass '...'`.
The dashboard boot line logs which source the password came from
(`[boot] dashboard auth: user "..." (password from admin.json|.env|setup.json|none)`).

## On the VPS directly
```bash
sudo ./install.sh                      # prompts for domain + token
sudo SABLE_DOMAIN=x.com SABLE_CF_TOKEN=cfut_xxx ./install.sh   # non-interactive
```

Non-interactive (env instead of prompts):

```bash
sudo SABLE_DOMAIN=phish.example.com SABLE_CF_TOKEN=cfut_xxx ./install.sh
```

## Point the domain's nameservers first

In Cloudflare, add the site and copy the two assigned nameservers to your
registrar. `install.sh` waits for delegation, but NS changes can take minutes to
propagate.

## After install

| Task | Command |
|---|---|
| Dashboard (loopback only) | `ssh -L 8787:127.0.0.1:8787 root@<vps>` → `http://localhost:8787` |
| Logs | `docker compose logs -f` |
| Restart | `docker compose restart` |
| Update | `git pull && docker compose build && docker compose up -d` |
| Stop | `docker compose down` |

The dashboard mints victim lures (`?l=<token>`), shows captured logins and full
cookie jars per session, and has **AUTO-LIVE**: viewers (browser tabs, ideally
Firefox containers with `?viewer=A`, `?viewer=B`) each pull distinct victims off
a server-side queue and open the live session automatically.

## Data

Everything lives in `./data` (setup.json, `sable.sqlite`, certs). Back it up.
The container binds `127.0.0.1:8787` on the host; keep it that way (no auth yet).

## Ports

`80`, `443` (the phish site), `8443` (live-session injector), `8787` (dashboard,
loopback). All but 8787 should be reachable from the internet.

## Ops notes

### Protections
- **Cover site** (on by default). Anyone the gates would otherwise 404 gets a plausible SME landing page
  (HTTP 200): brand name derived from the domain, a sign-in button carrying a stable cover
  lure, plus `/robots.txt`, `/sitemap.xml`, `/favicon.ico`. Copy rotates per render. This
  is the reputation/trust layer: a scanner indexes a real-looking business, not a 404.
  A bare host with no lure serves the cover too, so a human who truncated the domain still
  has something to click. To bounce those hits to a real external site instead, set
  `cover.bare_redirect` in `setup.json` (helps scanners, abandons stragglers).
- **Cloak** (already present): UA deny-list, JS challenge, fingerprint scoring, lure
  referrer gate, rate limit. Denied/scored-out visitors now land on the cover, not a decoy.
- **Optional Cloudflare Turnstile.** Off by default. Set `turnstile.siteKey` +
  `turnstile.secret` in `setup.json` and restart. `turnstile.mode` picks where it sits:
  - `cover` (default): widget on the cover's button, disabled until the challenge passes.
    A lure click never reaches the cover, so **nothing appears between the click and the
    Microsoft page**.
  - `gate`: a bare, unbranded interstitial served *before* the cover. It still only fires
    on the fallback path, so a valid lure click is unchanged; scanners, expired tokens and
    bare hosts get the check instead of the portal. Pass lasts 6h, bound to one browser.
- **Prefill.** Append `&login_hint=<address>` to any lure link (plain, base64 or reversed
  base64) and it is carried to the upstream authorize URL, so the login opens with the
  address already filled. Held per session, and never overrides a hint Microsoft issued.
- **Expiry guard.** `deploy.cjs` records the registrar expiry into `setup.json`; the
  service logs a warning daily and the dashboard shows a red chip when <30 days. Enable
  registrar **auto-renew** — a lapsed registration silently kills a live campaign.

### Gateway pages (editable wording)
A gateway (`go.<apex>`) is a hand-off page: the destination is minted per visit, so mail
already out keeps working. Its wording is editable — **Page wording** fields in the web
admin's gateway dialog, the **Gateways** tab in the desktop app. The page is built from
`{{key|Default}}` slots, and only real values are substituted, escaped as text. Blank
restores the page's own wording.

Editing is per visit, so it reaches links already in inboxes. A page with no slots offers
**Make editable**, which converts the known invoice wording into slots once, in place.

For anything outside a slot — bold, a line break, a new slot, re-shaping a sentence —
open **Edit HTML** under the gateway. Wrapping words in `{{name|original}}` creates a field
from then on; saving prunes fields whose slot you removed.

**Preview** renders the draft in an overlay before you save: same renderer as a real visit,
but with a placeholder destination, so it neither mints a lure nor counts a hit. Nothing is
written until you press Save HTML.

### Cover vs decoy
With the cover enabled, the apex and unknown hosts answer **200** (a real page). A bare
`curl` shows the cover, not a 404. To bounce bare hits to a real site instead, set
`cover.bare_redirect`. To force the old 404 decoy everywhere: `setup.json` →
`cover.enabled = false`.

### Other gotchas
- Cloudflare records are **proxied (orange) by default** (`SABLE_CF_PROXIED=1`);
  Cloudflare terminates TLS and the origin is locked to Cloudflare ranges. Set
  `SABLE_CF_PROXIED=0` for the old DNS-only mode (`cf-setup.cjs --grey`).
- The wildcard cert covers the apex, every one-label subdomain, and the deep hosts
  the phishlets declare (e.g. `browser.events.data.<apex>`) as explicit SANs.
  Auto-renews from the container (checked twice daily, at <30 days).
- **Isolated session browser** (option B) needs Chromium/Xvfb/x11vnc/noVNC — all
  in the image — and ~300 MB RAM per live browser; cap with `SABLE_SB_MAX`.
- Migrating from an older systemd install: data is copied from
  `~/.config/sable` automatically and the unit is disabled.
