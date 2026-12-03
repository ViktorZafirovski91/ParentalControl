# ADR-0006: Dashboard foundation and auth client (D1)

- Status: **Proposed** (2026-12-01). Becomes Accepted after the D1 QA and security-privacy gates.
- Date: 2026-12-01
- Deciders: dashboard developer (senior-software-developer skill); review pending (qa-engineer, security-privacy-reviewer)
- Related: brief 07 (dashboard, UX rules, CSP), brief 08 (auth and session); ADR-0001 (tokens, refresh cookie, CSRF header, error codes, CSP requirement), ADR-0002 (enrollment flow, recovery codes), ADR-0005 (S8, proposed: 503 `service_busy`); `docs/decisions/auth-slice-plan.md` (D1, D-CSP, D2, D3)
- **Amended by ADR-0008** (dashboard session state machine, applied in slice D1-R5, 2026-12-01): "Session
  generation", "Sign-out in flight", the start-up timeouts and "Try again", the persisted flag, the orphaned
  session after a late confirm, the sign-in page notices and one consequence. The amended passages below say so;
  where this ADR and ADR-0008 differ, ADR-0008 wins.

## Context

D1 creates `dashboard/` with registration, sign-in and mandatory TOTP enrollment against the S4–S7 backend.
ADR-0001 makes the dashboard responsible for three things: keeping the access token in memory only, sending the
CSRF header on `/api/auth` calls, and shipping a strict CSP (in memory, XSS means token theft). ADR-0002
requires routing to enrollment before anything else is shown, rendering the QR code on the client, and showing
the recovery codes exactly once.

## Decisions

### Tooling
- **Angular 22.3** (CLI 22.3.0), standalone components, zoneless change detection (the v22 default), `OnPush`
  everywhere, strict TypeScript (`strict`, `strictTemplates`), TypeScript 6.0, RxJS 7.8.
- **Unit tests: Vitest 5 with jsdom** through `@angular/build:unit-test`. This is the CLI default for new
  projects; Karma is deprecated.
- **Lint: angular-eslint 22.8** (`ng add angular-eslint`), with the template accessibility rule set and a
  project rule `no-console: error`.
- **Forms: typed Reactive Forms**. Signal Forms were not used because they are still marked experimental.
- Routes are lazy (`loadComponent`), except sign-in: every sign-out lands there, including one while offline,
  when a lazy chunk cannot be fetched (found in the D1 gate-fix smoke: the parent was left on the previous page
  with no message). No SSR, because the dashboard is behind sign-in and SSR would add a server that sees tokens.
- **Dev-only QR decoder: `jsqr` 1.4.0** (pinned exactly, Apache-2.0, no dependencies). Used only in
  `qr-code.spec.ts` to decode the rendered SVG back to the otpauth URI, so the test proves the symbol is
  scannable by an independent reader. It is not in the application bundle.

### QR library: `qrcode-generator` 2.0.4 (pinned exactly)
- Candidates: `qrcode` 1.5.4 (has three runtime dependencies, including `yargs` for its CLI); `uqr` 0.1.3 (no
  dependencies, but still 0.x); `lean-qr` 2.7.4 (no dependencies, smaller user base);
  `qrcode-generator` 2.0.4 (no runtime dependencies, MIT, maintained since 2009, ships ESM and type definitions,
  last release 2025).
- We use only `addData/make/getModuleCount/isDark` and draw the symbol ourselves as one SVG `<path>` through
  attribute bindings. No `innerHTML`, no `bypassSecurityTrust*`, no data URL, no canvas, so it works under the
  strict CSP.
- The otpauth URI (which contains the secret) never leaves the page. No external QR service.

### Same origin through a dev proxy
- The dashboard calls relative `/api/...` URLs. `proxy.conf.json` forwards `/api` to the backend at
  `http://localhost:5153` (the `http` launch profile), with `changeOrigin: false`.
- Reason: the refresh cookie is `__Secure-fs_rt; HttpOnly; Secure; SameSite=Strict; Path=/api/auth`.
  ADR-0001 recommends one origin behind a reverse proxy. The dev proxy reproduces that topology, so the
  backend needs no CORS entry for development. Chrome accepts the `Secure` cookie on `http://localhost`
  (verified in the D1 smoke). `ng serve --ssl` is the documented fallback.
- Production: serve `dist/dashboard/browser` and `/api` from the same origin behind one reverse proxy.

### Token handling (memory only)
- `AuthSession` (root service) holds `{ accessToken, accessTokenExpiresAt, mfaSatisfied, mfaEnrollmentRequired }`
  and the account's `userId` (S-UID, ADR-0008 section 8) in its private machine model. It copies only these
  fields from an `AuthenticatedResponse`, so recovery codes are never retained in it. `userId` is accepted only
  in the lower-case GUID format and compared as an exact string; it never goes into the URL, Web Storage, a
  BroadcastChannel message, a log or an error report. No token, secret or account data is written to Web Storage, IndexedDB or `document.cookie`. A
  reload loses the token on purpose. The one Web Storage entry the dashboard writes is the non-secret
  sign-out-pending flag (see Sign-out).
- `authInterceptor` attaches `Authorization: Bearer` only to same-origin `/api/` calls. It never attaches it to
  `register`, `login`, `login/mfa` or `token/refresh`, and never to another origin.
- `withCredentials` is set on the cookie-bearing calls to state the intent. The browser already sends the
  same-origin cookie without it; it does not mean cross-origin hosting is supported (it is not, ADR-0001).
- `csrfInterceptor` adds `X-Requested-With: fs-dashboard` to every `/api/auth` and `/api/auth/*` URL. That is
  more than the backend requires; sending it on bearer-only endpoints is harmless.
- Interceptor order is `[csrf, auth]`, so a retried request keeps the header.

### Refresh strategy (D1 part; D3 completes it)
- **Terminal vs temporary.** The session is cleared only on an answer that proves it is over: 401
  `invalid_refresh_token`, `refresh_token_reused`, `session_expired`, a bare 401 with no body, or
  `refresh_token_superseded` after its one retry. Everything else (status 0 / offline, 429, 5xx, 503
  `service_busy`, a 401 with an unknown code) is temporary: the session is kept as it was and the caller gets
  a distinct result. `AuthSession.refresh(seenEpoch, seenTokenVersion)` never rejects; it resolves `refreshed`,
  `ended`, `unavailable` (temporary) or `discarded` (ADR-0008: the command no longer applies). A refresh whose
  `userId` differs from the signed-in parent's ends this tab's session with the `other-account` notice and sends
  no logout (ADR-0008 F3, S-UID).
- **Bearer rejection.** JwtBearer's `OnChallenge` suppresses status-code pages, so an expired or invalid access
  token gets a **bare 401 with no body** (verified against the committed backend: `Content-Length: 0`). A 401
  tagged `unauthorized` is treated the same. Endpoint-specific 401 codes (`invalid_credentials`,
  `invalid_mfa_code`, `session_expired`) go to the calling component, so a wrong code never triggers a refresh.
- **On a bearer rejection** the interceptor:
  - retries once with the current token, without refreshing, if the request was sent with an older token and a
    refresh has already produced a newer one;
  - otherwise refreshes once (single flight) and retries once with the new token.
  - Refresh `ended`: the session runner (not the interceptor) navigates, to `/login?notice=session-ended`
    (amended by ADR-0008 rule 5.8: one layer navigates for session changes). Refresh `unavailable`: the original
    error goes to the caller, no navigation, the session is kept. Refresh `discarded`: no navigation (the sign-out
    or phase change that discarded it owns the outcome).
  - Session commands (register, login, login/mfa, refresh, confirm, logout; `SESSION_COMMAND`) get no 401/403
    handling from the interceptor and only the bearer the session chose (`EXPLICIT_BEARER`). Errors of the
    logout request are never refreshed or routed.
- **`RETRIED_AFTER_REFRESH` (defence in depth).** The retry is marked with an `HttpContextToken`, and a marked
  request is never refreshed or retried again. A loop is already structurally impossible (the retry is sent
  with `next()` and never re-enters this interceptor's `catchError`); the flag stays so that a future change (a
  retry through `HttpClient`, reordered interceptors) cannot turn a persistent 401 into a loop.
- **Session epoch and sign-out in flight: replaced by ADR-0008** (sections 2, 4 and rules 5.2–5.4). In short:
  the session is a serialized state machine (`core/auth/session-machine.ts`) run by `AuthSession`. Every phase
  entry gets a new **epoch** (not a refresh or confirm of the same parent). A reply from an older epoch never
  changes state: commands accept only the answer of the running request; the interceptor records the epoch at
  send and returns a later error untouched (no refresh, no retry, no navigation, also not for a late 403
  `mfa_required`). A sign-out **preempts** the running command at once: rotation-only requests (refresh, restore)
  are aborted; session-creating requests (confirm, login, register, login/mfa) are **detached, not aborted**, and
  a cookie-only logout follows their settlement (ADR-0008 rule 5.3).
  - **Rule for every data service (D2 and later):** drop values **and** errors from an older epoch through the
    shared operator `takeWhileEpoch(session)` (`core/auth/session-epoch.ts`, used by `loadMe()` and enrollment
    setup), placed before anything that stores or reacts to the answer.
  - The session service owns every session HTTP subscription, so no component can cancel a session command by
    being destroyed. Components tear down their data requests with `takeUntilDestroyed`.
- **Start-up** (`provideAppInitializer(restoreSessionOnStart)`, never rejects; amended by ADR-0008): it calls
  `session.start()`.
  - If the sign-out bit is set (see Sign-out), it sends a cookie-only `POST /api/auth/logout` **instead of** the
    refresh. Confirmed: the bit is removed and the first page is "You have signed out". Not confirmed: the app
    stays signed out with the "could not confirm" notice. Never the "cannot reach the server, try again" state,
    because that would offer to restore the session the parent tried to end.
  - Otherwise a restore (`POST /api/auth/token/refresh` with credentials). `refreshed`: the session is resumed.
    A terminal 401: the app starts signed out (only then may a known `?notice=` from the URL be shown).
    Temporary: the app shows "We cannot reach the Family Safety server right now ... try again" instead of the
    sign-in page, because the parent may well still be signed in. Its "Try again" target is the URL the page was
    loaded with (a deep link survives a slow or failed restore; D1-R5 fix round).
  - **Timeouts** (ADR-0008 rule 5.7): after a **soft 15 s** (`RESTORE_SOFT_TIMEOUT_MS`) the "cannot reach" state
    is shown and the initializer stops waiting, but the restore request **keeps running**; a late success adopts
    the session, dismisses the problem and continues to its URL. The request is aborted at the **hard 30 s**
    (`COMMAND_HARD_TIMEOUT_MS`). Every logout times out after 15 s (`LOGOUT_TIMEOUT_MS`): it is cancelled, counted
    unconfirmed, and the bit stays set.
  - **"Try again" joins the open restore**, so one tab never sends two refreshes with the same cookie. The 5 s
    abandoned-refresh wait of round 4 and its residual are removed. "Try again" is disabled (and `restore()` is
    rejected `busy` with nothing sent) while a detached request of this tab is open (`detachedOpen()`, ADR-0008
    rule 5.3), with "Finishing the previous request…".
  - The bit is re-read from storage before every command that reads it. The `online` listener is registered only
    after `start()` has settled; an `online` sign-out queued behind or during another sign-out is a no-op.
- **Single flight (per tab)**: a refresh for the current epoch joins the running refresh (ADR-0008 section 4); a
  refresh asked for an older token version sends nothing (a newer token already exists).
- **Superseded**: on `refresh_token_superseded` the refresh is retried once after 300 ms, inside the same command.
  A sign-out cancels the pending retry timer (ADR-0008 F4).
- **Left for D3** (ADR-0008 section 6.2): Web Locks through the runner's `exclusive()` hook, BroadcastChannel
  messages without tokens or identifiers, proactive refresh before `accessTokenExpiresAt`, logout-everywhere.

### Sign-out
- `POST /api/auth/logout` (anonymous at the bearer level, cookie-identified, idempotent 204). Amended by ADR-0008:
  the local session ends **at once** when the sign-out starts (the tab enters SigningOut, the shell shows no
  features and no "Sign out", and the sign-in page shows "Signing out…" with sign-in and registration disabled);
  the logout carries the bearer captured at that moment.
- Confirmed: `/login?notice=signed-out`, "You have signed out." only when ADR-0008 rule 5.3 holds: no detached
  request of this tab is open, a logout sent after the last 'possibly-cookie' settlement returned 2xx, and the
  bit is still this tab's to clear.
- Not confirmed (offline, 429, 5xx, anything else): `/login?notice=signout-unconfirmed`, "We could not
  confirm sign-out with the server. Your session may still be active in this browser, and reloading or closing
  this page does not end it. On a shared computer, try again as soon as possible." with a "Try signing out
  again" button. It never says "You have signed out", and it does not say "when you are online" (a 429 or 5xx
  is not an offline problem). The sign-in page shows this notice whenever the bit below is set, also without
  the query parameter, and never takes it from the URL. The registration page shows the same notice and button
  whenever the bit is set (D1-R5 fix round; ADR-0008 section 7), and no other notice.
- **Other sign-in page notices** (added by ADR-0008 section 7): `other-account` ("A different account was signed
  in to Family Safety in this browser, so you were signed out on this page. Sign in again to continue.") after a
  refresh answered for another parent; `signed-out-elsewhere` ("You were signed out on this page because a
  sign-out was started in another tab or window."). Statuses: "Signing out…" while a sign-out runs, and
  "Finishing the previous request…" while a detached request of this tab is open. Notice derivation: the bit
  set always shows "could not confirm"; a phase notice of "could not confirm" that the bit no longer backs is
  dropped (another tab confirmed or signed in); `?notice=` from the URL is used only after a page load whose
  restore ended with a terminal 401, and `signed-out` / `signout-unconfirmed` are never taken from the URL.
- **Persisted sign-out bit** (round 3, security condition 1; **meaning amended by ADR-0008 section 3**).
  `localStorage` `fs.signout-pending` = `"1"` and nothing else (no email, user id, timestamp or token). It now
  means "a sign-out started in this browser and has not been confirmed" (pessimistic).
  - **Set** synchronously when any sign-out starts, before any abort, detach or logout request. **Never set on a
    failure** (a failure leaves the bit as it is, so another tab's clear stands; ADR-0008 F5).
  - **Cleared** only by a 2xx logout of this tab that meets ADR-0008 rule 5.3, or by an explicit sign-in or
    registration (`authenticated`; the server revoked the replaced cookie's session). `mfa_required` does not
    clear it.
  - While it is set: no silent refresh at start (the start-up sends the logout instead), `restore()` sends nothing
    (`ended`), and no tab refreshes (a set bit signs a signed-in tab out first).
  - **Other tabs** (window `storage` event): a removal is authoritative, also when this tab's copy is memory-only
    (ADR-0008 F6), and a `storage` event with `key === null` (storage cleared) counts as a removal. A set by
    another tab signs a signed-in tab out locally with no request (`signed-out-elsewhere`). The bit is re-read
    from storage before any command whose guard reads it, so a missed event cannot revoke a session another tab
    started since.
  - Sign-in and registration are rejected while a sign-out is running and while a detached request is open.
  - The deferred clear and failure counting of the round-4 orphan discard are removed (ADR-0008: no counters).
  - **Why this does not break ADR-0001's memory-only rule:** that rule is about tokens and secrets, which XSS
    could steal from storage. The flag is a constant that carries no secret and no account data; reading it
    gains an attacker nothing, and the worst a forged or deleted flag can do is one extra logout call or the
    pre-round-3 behaviour (a silent refresh). `sessionStorage` was rejected because it is per tab and does not
    survive closing the tab, which is exactly the case it must cover. If storage is blocked, the flag still
    works in memory for the current tab only (see Consequences: a reload then restores the session).
  - Tests assert that Web Storage only ever holds exactly this key and value.
  - A sign-out in one tab signs out the other open tabs of this browser locally through the `storage` event
    (pulled forward from D3 by ADR-0008). BroadcastChannel is still D3.
- **A confirm in flight when the parent signs out** (security condition 2; **replaced by ADR-0008 rules 5.2,
  5.3**). The sign-out **detaches** the in-flight confirm: it is not aborted (cancelling does not stop the browser
  from storing its cookie) and its result is never adopted; the enrollment page gets `superseded`. After the
  confirm settles with a possible cookie (2xx or status 0), one cookie-only logout (`OMIT_BEARER`) is sent, and
  "You have signed out" is shown only after it returns 2xx. If the confirm is still open after 15 s
  (`SIGNOUT_WRITER_WAIT_MS`), it is aborted, the cookie-only logout is still sent, and the sign-out ends
  **unconfirmed** with the bit kept. Meanwhile sign-in, registration and "Try again" are rejected (the detached
  gate, "Finishing the previous request…"). The **recovery codes from that response are lost**: the parent
  regenerates them after signing in again (`mfa/recovery-codes/regenerate`, a later dashboard slice). Setup
  creates no session, so a late setup answer is only dropped (`takeWhileEpoch`).

### Routing and enrollment enforcement
- `signedOutGuard` (`/login`, `/register`): a signed-in parent is sent to `/enroll` or `/`.
- `enrollmentGuard` (`/enroll`): needs a session. A session that is already MFA-satisfied goes to `/`.
- `enrolledGuard` (`/` and every future feature route): it reads the token snapshot first, then asks
  `GET /api/me` on every activation. `mfaEnrollmentRequired: true` routes to `/enroll`. On failure one layer
  navigates, with one harmless exception: for a 403 `mfa_required` the interceptor and the guard both target
  `/enroll`, and the router settles there. Otherwise: if the session is already gone (a refresh ended it, or a sign-out did), the guard only
  cancels; a terminal 401 the interceptor does not refresh on (`session_expired`) ends the session locally
  (`endLocally`; the session runner navigates to `/login?notice=session-ended`, ADR-0008 rule 5.8) and the guard
  cancels; anything temporary keeps the session, cancels the navigation and shows
  "This page could not be loaded ... You are still signed in" with "Try again". The session runner dismisses
  that message on every session end and sign-out start, so it never claims "still signed in" afterwards (D1-R5
  fix round).
- A 403 `mfa_required` from **any** call marks enrollment as required and routes to `/enroll` (interceptor).
- No feature is rendered before enrollment. The app shell shows only the product name and "Sign out".
- If login returns `MfaRequiredResponse`, the login screen shows a plain placeholder ("not available in this
  version yet") and discards the `mfaToken`. D2 builds the challenge screen.

### Enrollment UI
- Step 1: re-enter the password (`mfa/totp/setup`). The form also holds a hidden, read-only
  `autocomplete="username"` field with the account email, so password managers offer the right entry. The
  email comes from `/api/me` or from what the parent typed at sign-in or registration (kept in memory in
  `AuthSession`), never from the URL; without it the field is left out. Step 2: QR code, the secret as text in groups of four, the
  expiry time, and the code (`mfa/totp/confirm`; spaces are stripped). Step 3: the recovery codes, with copy
  (Clipboard API) and download (a local `Blob` text file; no network). "Continue" is disabled until "I have
  saved these recovery codes" is checked.
- Download appends a hidden anchor to the document (Firefox needs it), clicks it, then removes it and revokes
  the object URL in a `setTimeout` (revoking in the same task can cancel the download). The copy confirmation
  says that clipboard history or clipboard sync may keep a copy. The clipboard is not cleared automatically: that
  could wipe something else the parent copied, and it cannot reach history or sync anyway.
- The secret and the otpauth URI are dropped when confirm succeeds. The codes are dropped on "Continue" and on
  destroy. None of them is persisted or logged.
- Confirm adopts the new MFA session from the response (enrollment replaces the session, ADR-0002), after
  checking that its `userId` is the signed-in parent's (S-UID); otherwise it is never adopted and an integrity
  sign-out (cookie-only logout) follows. A bare 401 on confirm is refreshed inside the confirm command, then the
  confirm is retried once.
- **Confirm is a session command** (ADR-0008): the session service owns the request, so it is not cancelled when
  the page is destroyed (setup, a data request, still is). Once sent, the server may enroll the account and set
  a new session cookie whatever the browser does; a sign-out detaches it (see Sign-out). If the page is gone but
  the session is not, the new session is still adopted (the old token was replaced) and the codes are not kept.
  "Sign out" stays enabled while a confirm runs (it preempts). A `canDeactivate` guard was rejected: it cannot
  block a sign-out (which must always work) and so would not close the race.

### Error mapping (keys on `code`, never on `title`)
- `invalid_credentials`: one generic text, also for contention ("busy"). It does not say the password was wrong.
- `account_locked`: a calm lockout text with the wait time from `retryAfter` (or the `Retry-After` header).
- `validation_failed`: server codes are mapped to plain messages under each field (`aria-invalid`,
  `aria-describedby`, focus on the first invalid field). Unknown codes get a neutral fallback, never the raw
  code.
- `413 payload_too_large`, `403 csrf_header_missing` and 5xx: one generic text.
- On setup and confirm, `409 mfa_already_enabled` leads to `/` if the session is MFA-satisfied. Otherwise the
  stale pre-enrollment session is cleared and the parent goes to `/login` with a notice.
- `409 mfa_setup_expired` / `mfa_setup_not_started`: back to step 1 with an explanation.
- `401 session_expired`: clear the session, then `/login` with a notice.
- `429 rate_limited` and (ADR-0005, proposed) `503 service_busy`: a calm "wait and try again" text.
- Errors are shown in a `role="alert"` region that receives focus.

### Logging
- `no-console` is an ESLint error. A custom `ErrorHandler` replaces Angular's default (which prints whole error
  objects). It prints only the HTTP status and problem code, or the error name plus an `NG0xxx` code. The code
  is printed only if it matches `^[a-z_]{1,64}$`, otherwise `other`, so a misbehaving server or proxy cannot
  route arbitrary text to the console through it. Bodies, URLs and messages are never printed.

### CSP and security headers (D-CSP)
- The dev server sends `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'
  data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';
  frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types angular angular#bundler`, plus
  `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin` and
  `Permissions-Policy: camera=(), microphone=(), geolocation=()`. The production build has critical-CSS
  inlining turned off, so it contains no inline script or event handler.
- **Trusted Types are enforced in development too.** Verified in headless Chrome 158 on every D1 screen
  (sign-in, registration, all three enrollment steps including the QR code and the download, home, sign-out
  confirmed and unconfirmed, the "cannot reach the server" state), with the development and the production
  build: no `securitypolicyviolation` events, no console errors.
- **Production must send these from the reverse proxy that serves the SPA** (`frame-ancestors` and Trusted
  Types only work as headers):
  - the same CSP (including the Trusted Types directives), `X-Content-Type-Options: nosniff`,
    `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`;
  - `Strict-Transport-Security: max-age=31536000` on the SPA origin, not only on the API. No
    `includeSubDomains` (and no preload) until ADR-0005 open question 2 (production host names and HSTS scope)
    is answered;
  - `Cache-Control: no-store` for `index.html` (a fixed release or CSP is never served from a stale cache) and
    `Cache-Control: public, max-age=31536000, immutable` for the hashed `*.js` and `*.css` assets;
  - `Cross-Origin-Opener-Policy: same-origin`;
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`.
- `style-src 'unsafe-inline'` is accepted. Angular injects component styles at runtime, and a nonce needs a
  server that renders per request. Scripts stay strict.

## Consequences
- A temporary failure never signs the parent out. The cost: a revoked session that also cannot reach the server
  stays signed in locally until the next terminal answer.
- An unconfirmed sign-out is honest about the residual risk (the refresh cookie may still be valid) but cannot
  remove it while the server is unreachable. A reload no longer restores the session: it retries the sign-out
  (persisted bit). Amended by ADR-0008: another tab that is already open now signs itself out locally when a
  sign-out starts in any tab (`storage` event). It still keeps its in-memory session after a **sign-in** in
  another tab until its next refresh (then `other-account` if the parent changed), until D3.
- While a detached request is open (at most about 15 s), sign-in, registration and "Try again" are unavailable
  in that tab ("Finishing the previous request…"). Deliberate (ADR-0008): rejecting holds no credentials.
- **If Web Storage is blocked** (browser setting, some private modes), the flag lives in memory only: after an
  unconfirmed sign-out, **a reload or a new tab restores the session** from the still-valid refresh cookie. The
  "could not confirm" notice already tells the parent that reloading or closing the page does not end the session.
- The bit is per browser profile, not per account. A sign-out in any tab signs every open tab of the browser out
  locally (the cookie slot is per browser anyway). Rare, and it fails safe.
- A confirm detached by a sign-out loses its recovery codes; the parent regenerates them.
- A reload costs one refresh round trip. Two tabs can still race a refresh until D3 (the 300 ms retry and the
  backend grace window soften this).
- Revoked sessions keep working in the UI until the access token expires (ADR-0001 residual). `/api/me` on
  each home activation narrows the window for enrollment state only.
- The dev setup depends on Chrome and Firefox accepting `Secure` cookies on `http://localhost`. Safari needs
  `ng serve --ssl`.
- `qrcode-generator` is one small runtime dependency to track. It is pinned exactly. `jsqr` is dev-only and
  pinned exactly.

## What would change this decision
Cross-site hosting (not supported by ADR-0001); Signal Forms becoming stable (a migration candidate); a need for
SSR; a CSP that must ban inline styles (would need nonces from a server).
