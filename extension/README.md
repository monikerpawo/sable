# Sable Replay (browser extension)

The extension that makes "replay into the real site" genuinely one click. A page
served from Sable **cannot** set a cookie for `microsoft.com`; an extension can.
So this is the only client that replays without either noVNC or a manual paste.

It does exactly three things: take a ticket, plant the jar on the real hosts,
open the app.

## Install (once per browser profile)

1. `chrome://extensions` → **Developer mode** → **Load unpacked** → pick this
   `extension/` folder.
2. Copy the extension id it shows.
3. Open the dashboard once as
   `https://admin.<apex>/?ext=<extension id>` — Sable stores it.
4. In the extension popup, set the admin URL and admin credentials, **Save**.

Note the popup credentials are only used when the popup itself mints a ticket.
The dashboard path uses its own logged-in session and never exposes the password
to the extension.

## Modes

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

## Failure behaviour

The dashboard falls back to the isolated browser when the extension is missing,
unpaired or refuses, so a broken extension never blocks a replay.

## Permissions

- `cookies` — planting the jar
- `tabs` — opening the app
- `storage` — the admin URL and credentials
- `<all_urls>` — the cookie hosts vary by phishlet, so this is narrower in
  practice than listing every IdP

The extension only ever *writes* cookies it is handed; it does not read or
upload the operator's existing ones.
