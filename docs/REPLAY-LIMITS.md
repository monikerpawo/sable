# Replay persistence — what can break

The resync/keepalive stack keeps an operator replay alive across cookie expiry and
tab closes. It cannot beat Microsoft's own session policy. This is the honest
failure list, how to spot each one, and what to do.

## Hard stops (expected; nothing in the app fixes these)

- **Password change / admin reset.** The captured session is revoked.
- **"Sign out everywhere" / revoke sessions.** Same.
- **MFA step-up or CA re-auth** (risk, new country, non-compliant device). The
  walk lands on an interactive prompt and the jar goes stale.
- **Tenant session policy.** A `Persistent browser session` control, sign-in
  frequency, or KMSI disabled caps the jar regardless of what we plant.
- **`ESTSAUTHPERSISTENT` lifetime (90 days default).** Once Microsoft's persistent
  token is gone, no cookie can be re-minted without a login.
- **Username-only captures.** No `ESTSAUTH` was ever issued, so nothing replays.
- **Domain burn / rotation.** Old links and cookies are for the old apex.

## Soft breaks (recoverable; watch for these)

| Break | Signal | Mitigation |
|---|---|---|
| Tab discarded/frozen (Chrome Memory Saver, phone backgrounding) | timer stops; tab returns logged out, then recovers after a focus resync + reload | visibility/pageshow/focus wake the resync; re-copy the link if it does not recover |
| Box down longer than the ESTSAUTH life | keepalive stops; jars go stale | watchdog/restart unit; refresh after boot; re-copy the link |
| Keepalive off (`AITM_KEEPALIVE_MS=0`) | only tabs walk; closed tabs die at ~24 h | keep it on (prod: 30 min) |
| Resync off (`AITM_RESYNC_MS=0`) | no `/.sable/resync` rows | set it back to `600000` |
| DB error / disk full / WAL growth | 204s with no `Set-Cookie`, `/api/status` errors, `quick_check` | `sqlite3 … 'pragma quick_check'`, backups, free space |
| Clock skew | planted expiries wrong; cookies dropped early | NTP on the box |
| Microsoft 417/401/429 on walks | `[keepalive] … failed`, refresh status | 4 h refresh threshold already limits walks; back off by raising `AITM_RESYNC_REFRESH_MS` |
| Giant/odd jar | header truncation (rare) | resync caps at 32 cookies / 24 KB and puts auth first |
| Service worker intercept | `/resync` 204 with no network row | already `cache: no-store`; check `request_log` if it stops |
| Replay row merged with a fresh victim login (same IP+UA) | operator tab flips account after a refresh | re-copy the link for the row you want |
| Temporary Firefox container | jar gone on close | use a permanent container |
| Certificate expiry / Cloudflare misconfig | TLS errors, 526/525 | cert auto-renew checks, `cf-setup --proxied` |
| Dashboard exposure | `/api/*` reachable without auth | basic auth + `admin.json`, loopback/allowlist |

## What "fool proof" means here

- Resync is replay-only; a victim session is never rewritten by it.
- Every failure path still answers **204**; the worst case is "no cookies this
  time", never a broken page.
- `handleResync` walks only when the browser-held ESTSAUTH is missing or has
  <4 h left, so a healthy jar is re-planted without touching Microsoft.
- Cookies are scoped (host-only stays host-only, `__Host-` gets `Path=/`),
  auth cookies are sent first, and the batch is size-capped.
- The endpoint and the timer are throttled (10 min tab-side, 20 min walk-side).

## Operator checklist when a replay goes dead

1. Reload, wait ~2 s, reload again. A load fires a resync immediately
   (`pageshow`/`focus`; the fetch is `keepalive` so a redirect cannot cancel it),
   but the first load has usually already rendered the login page — the second
   one lands with the restored cookie.
2. Still dead? Re-copy the live link (mints from the current jar, bypasses the
   response throttle).
3. If it still fails: `ready` badge, `warnings` (no-PRT / no-persistent), last
   `[keepalive]` result, `/api/status`, `quick_check`.
4. If Microsoft revoked it (password/sign-out/policy), only a new login helps.
