# Origin replay (real site, no wrapper)

Replaying a captured jar **into Microsoft itself** instead of into our own
rewritten copy of it. The whole field does this (evilginx 2 hands you a cookie
string for Cookie-Editor and you go to the real office.com); this is the
automated, isolated-browser form of it.

## Why

On the real origin there is no rewrite, no RSC handling, no CSP work, no 401
healer and no drift loop. Compose, attachments, password resets and every other
app feature are native, so they work by construction. Nothing of the session
touches the operator's own browser either (it is still a noVNC browser on the
box).

What it costs:

- the apex is not in the path, so the page is Microsoft's, not the lure's. Use
  the **wrapper** mode to see what a victim saw or to test a lure.
- our `__sable_sid` means nothing upstream. Attribution is the replay row.
- a challenge on first load has no rewrite layer to soften it.

Both modes stay. Per session: origin for work, wrapper for diagnosis and for a
jar that will not take on the real site.

## The gate

Never ship a campaign on an unproved path. On the box:

1. `npm run probe:origin <session-id>` - verdict must be `GO`. `MAYBE` means the
   auth cookies only reach the sign-in host (a fresh sign-in is needed, the
   session is fine). `NO` means the jar predates `origDomain` and has no scope
   left: replay the wrapper and re-capture instead.
2. **Probe on your own account first.** Never step 3 on a victim jar.
3. Open **Real** on the drawer row (or
   `POST /api/session-browser/<id>?mode=origin`) and check all five:
   - the mailbox loads and stays loaded for 10 minutes
   - a send lands
   - an attachment send lands
   - the session survives a refresh
   - no "unusual activity" challenge
4. Only then send from the replayed mailbox.

Step 3 is the real risk and it cannot be reasoned about: a fresh jar, a
datacenter IP and a different device are what the risk engine looks for. If it
challenges or the session is unstable, ship the campaign on wrapper replay and
switch afterwards.

## What the code does

- `engine.buildOriginContext(id)` reuses every filter of `buildLiveContext`
  (realm split, cascade stripping, OIDC markers) and then puts each cookie back
  on its captured scope via `cookies.originPlacement`: `__Host-` host-only on
  the host that set it, a real `origDomain` verbatim, otherwise the recording
  `origHost` host-only. A record with no scope at all is dropped.
- `cookies.chromeCookie()` is the same placement in extension terms
  (`chrome.cookies.set`): a Domain cookie carries `domain` + `path`, a host-only
  one carries `url`. A replay ticket hands the extension these, never the raw jar.
- `sessionbrowser` spawns chromium with `--user-agent=<captured UA>` (a CDP
  override dies when the debugger session closes), plants over
  `Network.setCookie`, navigates the real `live_target`, and logs
  `sb off-origin` whenever Microsoft bounces us off the app host.
- `scripts/probe-origin.cjs` is the dry run behind step 1. Read-only.
- A keepalive walk now preserves `origDomain` (`BUGS 40`), so a captured jar
  keeps its real scope for about as long as the jar lives. Jars captured before
  that fix still only have the recording host - hence `MAYBE`/`NO`.

## Three ways to land on the real site

| Mode | How | Use it for |
|---|---|---|
| Wrapper | our injector page | seeing what the victim saw, lure testing |
| Real site (isolated) | noVNC browser on the box | work when the operator's own browser must stay clean |
| Extension | the jar is planted in the operator's own browser | the normal case - your own session, extensions and password manager come along |

Only the wrapper is a plain tab; the other two need a client that can set cookies
for Microsoft's domains. `Live` and the mode toggle decide which.

## Known limits

- Host-only cookies for hosts that are never visited are simply lost.
- `__Host-` cookies need Secure, `Path=/`, no Domain - `originPlacement` always
  emits exactly that.
- UA mismatch invalidates the session on the first request; the captured UA must
  be present (the probe says when it is not).
- Same-IP and geo mismatch are unchanged by either mode: a datacenter replay can
  still trip CA or a new-location challenge.
- Yahoo is the same job and fixes the send/crumb problem for free, because
  compose becomes native. Do it only if Yahoo stays on the target list.
