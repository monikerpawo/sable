# Pre-change backup — MS/global cookie-domain scope

Snapshot of the three proxy files **before** the cookie-scope fix that stops Yahoo's
`AS=COOKIECLEANER` from deleting the live `AS`.

## What changed
`rewriteSetCookie` used to re-point **every** "ours" Domain attribute at the phish
apex (`<base>`). Now:
- Domain == the origin host  -> that host's phish host (e.g. `login.yahoo.com` -> `ylogin.<base>`)
- broad/parent Domain        -> apex `<base>`

This is shared code, so it also affects newly captured Microsoft cookies that the
origin scoped to a specific host (e.g. `.login.microsoftonline.com`).

## What this backup is for
Reverting the **previous (apex-collapsing) scope** if the new scoping ever breaks
Microsoft replay. Existing MS sessions are unaffected either way (their jars were
already stored); only *new* captures differ.

## Restore
From the repo root:

```bash
cp backups/pre-ms-scope-2026-12-02/src_main_proxy_cookies.js.orig  src/main/proxy/cookies.js
cp backups/pre-ms-scope-2026-12-02/src_main_proxy_server.js.orig   src/main/proxy/server.js
cp backups/pre-ms-scope-2026-12-02/src_main_proxy_rewrite.js.orig  src/main/proxy/rewrite.js
```

`ms-scope.patch` is the forward diff (`git apply -R` reverts the scope change).
The `.orig` files are the exact `HEAD` (pre-change) bytes.

On the VPS the same three files are hot-patched into the container:

```bash
docker cp src/main/proxy/cookies.js aitm-phisher:/app/src/main/proxy/cookies.js
docker cp src/main/proxy/server.js  aitm-phisher:/app/src/main/proxy/server.js
docker cp src/main/proxy/rewrite.js aitm-phisher:/app/src/main/proxy/rewrite.js
docker compose restart
```
