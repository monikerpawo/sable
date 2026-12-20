# Sable Replay (browser extension)

The extension that makes "replay into the real site" genuinely one click. A page
served from Sable **cannot** set a cookie for `microsoft.com`; an extension can.
So this is the only client that replays without either noVNC or a manual paste.

It does exactly three things: take a ticket, plant the jar on the real hosts,
open the app.

## Install (once per browser profile)

One manifest serves both browsers (`service_worker` for Chrome, `scripts` for
Firefox's event page).

**Chrome / Edge / Brave**

1. `chrome://extensions` → **Developer mode** → **Load unpacked** → pick this
   `extension/` folder.
2. Copy the extension id it shows.
3. Open the dashboard once as `https://admin.<apex>/?ext=<extension id>` — Sable
   stores it.
4. In the extension popup → **Setup**: set the admin URL and credentials, Save.

**Firefox**

1. `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → pick
   `extension/manifest.json`.
2. Follow steps 2-4 above; the id is in `about:debugging`, not `about:addons`.

Temporary add-ons vanish on restart. To keep it, set
`xpinstall.signatures.required` to `false` in `about:config` and use
`about:addons` → gear → **Install Add-on From File** with a zip of this folder.
Note that Firefox hides the credential fields' autofill less than Chrome does -
the popup stores them in extension storage either way.

The popup credentials are only used when the popup itself mints a ticket. The
dashboard path uses its own logged-in session and never exposes the password to
the extension.

## The cookie editor

The **Cookies** tab is a jar editor, for when a ticket is not the right shape:

- paste a `name=value; name=value` header (fills the *host* above it), or paste a
  `/rt/<token>.json` plan for full scopes
- edit name, value, scope, path, `secure` and `httpOnly` on any row, add or
  remove rows
- **Plant on the real site** writes them with `cookies.set`

Imports are normalised: a bare `live.com` becomes `.live.com` (a bare domain
would be read as host-only), and `sameSite` accepts both `no_restriction` and
`none`. Nothing is planted until you say so, and the result reports per-cookie
failures rather than claiming success.

`cookies.set` requires a `url`, so planting derives one from each row's scope
(`https://<domain><path>`). A row may carry a `url` instead of a domain; then it
is used verbatim. `__Host-` rows are written host-only: the Domain is dropped,
because the prefix forbids it.

## Why a ticket at all

Set the dashboard toggle to **Extension**. Then:

- **Live / Real** on a row → mints a ticket, the extension plants the jar in your
  own browser and opens the app in a new tab.
- **Copy link** → copies `/rt/<ticket>`. Opening that link in any browser with
  the extension installed replays there too (the page just messages the
  extension; no credentials travel in the link).

Tickets live 15 minutes, are random and are not tied to a browser.

## Why a ticket at all

`/rt/` sits outside the admin password so the paste target does not need
credentials, and the ticket is the authorisation. It only ever yields the one
session's placements — never the whole jar store.

## Consumer (personal-account) replays

The replay tab gets two things the proxy normally does. Both are session-scoped
and removed before the next replay, so a work tab in another window is untouched.

- **No needless picker**: the app's own OWA token call asks with
  `prompt=select_account`, and a reused operator profile keeps other accounts'
  cookies, so AAD paints a picker with nobody to click it. A session
  `declarativeNetRequest` rule drops that prompt (any other prompt mode survives).
  For a personal plan the authority also folds `organizations`→`/consumers/`
  (MSA-only), the same edits `authorityMode()`/`consumerAuthorityPath()` make in
  `proxy/server.js`. Work plans keep `organizations` for their ESTSAUTH.
- **Boot token**: the app's cold boot has no MSAL `getAuthToken`, so its first
  `POST /owa/startupdata.ashx` 401s and the app parks on "Something went wrong".
  `shim.js` is a static **MAIN world, `document_start`** content script for the
  Outlook origin; it attaches the MSAL token to same-origin `/owa/` `/ows/`
  calls, waiting briefly when MSAL has not minted it yet. It is the auth half of
  the phishlet's `inject_js`. It runs on every visit to the app, which is a no-op
  unless an MSAL token exists.

`wake.js` pings the background from any page so Firefox starts the MV3 event
page (it otherwise waits for a real event). Loading any page with `#sable-popup`
opens the popup as a tab, for when the toolbar button is hidden.

For harnesses: a `test.json` in this folder (`{ "ticket": …, "base": … }`) makes
a fresh install replay that ticket immediately, because Firefox never starts the
event page for a popup that is not the real browser-action popup. It is ignored
by git.

Without the extension (`plant` from the editor on a non-`live.com` URL, or an
unsupported browser) the page still opens, it just behaves like a plain tab. The
`world` option requires **Firefox 128** or newer.

## Failure behaviour

The dashboard falls back to the isolated browser when the extension is missing,
unpaired or refuses, so a broken extension never blocks a replay.

**Use the admin URL, not the apex.** `https://cloudacmportal.com` is the phish
site and answers every path with its 200 cover page; only
`https://admin.cloudacmportal.com` is Sable. Because both answer 200, the popup
now rejects a non-JSON reply, says the URL is the public one, and names the
`admin.` equivalent in Setup, Test, Replay and Load jar.

## Permissions

- `cookies` — planting the jar
- `tabs` — opening the app
- `storage` — the admin URL and credentials
- `<all_urls>` — the cookie hosts vary by phishlet, so this is narrower in
  practice than listing every IdP

The extension only ever *writes* cookies it is handed; it does not read or
upload the operator's existing ones.

## Differences between the browsers

| | Chrome (MV3 service worker) | Firefox (MV3 event page) |
|---|---|---|
| background | `service_worker` | `scripts` (same file) |
| install prompt | `<all_urls>` warning | same warning, plus "temporary add-on" on restart |
| popup | unchanged | unchanged |

Only one manifest is needed: it declares both `service_worker` and `scripts`, so
each browser picks the one it understands.
