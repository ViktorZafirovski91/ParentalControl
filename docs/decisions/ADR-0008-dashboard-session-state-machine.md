# ADR-0008: Dashboard session core as a serialized state machine

- Status: **Accepted** (2026-12-01). Implementation slice D1-R5 still has to pass the QA, code-review and
  security-privacy gates before it is called done.
- Date: 2026-12-01
- Deciders: solution-architect (design); family-safety-lead (scheduling); review pending (code reviewer,
  qa-engineer, security-privacy-reviewer) for the implementation
- Review log:
  - 2026-12-01: security design review — approve with changes (H1 detach session-creating requests; M1–M3;
    L1–L3) applied
  - 2026-12-01: security confirmation — gap A (detached gate, reject not defer), B (aborted settlements end
    signout-unconfirmed), C, D applied; Accepted.
  - 2026-12-02: D1-R5 gates (code review M2): I1 narrowed to this tab's requests in D1; another tab's in-flight
    session-creating request listed as a residual until D3 (I1, 6.1, section 10). D1-R5 fix round: epoch-less
    commands decided at enqueue (section 4), register page notice (section 7), implementation notes (section 2),
    running-command hard-timeout residual (section 10).
- Supersedes parts of: ADR-0006 "Session generation", "Sign-out in flight", "Persisted sign-out-pending flag",
  "Orphaned session after a late enrollment confirm", the "Try again after a timed-out refresh" rule (see
  "Amendments to ADR-0006" below). Everything else in ADR-0006 stays.
- Related: ADR-0001 (memory-only access token, refresh cookie, CSRF header, rotation and grace window), ADR-0002
  (enrollment replaces the session), ADR-0006 (D1 dashboard), `docs/decisions/auth-slice-plan.md` (D2, D3),
  DEVLOG "D1 gate fixes" rounds 1-4.

## Context

Four review rounds of D1 each closed one sign-out race and missed a neighbour. The cause is structural:
`AuthSession`, `SignOutFlow`, `startup.ts`, the interceptor and three components coordinate through about seven
mutable fields (`state`, `inFlightRefresh`, `abandonedRefresh`, `sessionGeneration`, `signOutsInFlight`,
`orphanDiscardsInFlight`, `orphanDiscardFailures`, `clearPendingWhenOrphansSettle`, `SignOutFlow.running`) and
the persisted flag. Every request can interleave with every other, and each fix adds a counter.

Open findings (round-4 Gates): F1 "signed out" shown while an enrollment confirm is in flight, and its orphan
survives if the tab closes; F2 a sign-out retry during an in-flight sign-in undoes the new session; F3 an open tab
silently refreshes into another parent's session; F4 the superseded-retry timer refreshes during sign-out; F5 a
failed logout in one tab re-raises the flag after another tab signed in; F6 a memory-only flag ignores external
removal; security L1 (deferred clear vs an unconfirmed retry).

Invariants to hold **by construction**:

- **I1** After 'You have signed out', no valid session cookie remains from any request **this tab** sent, or
  from a session that existed before the sign-out started (or the UI does not claim it). In D1 (no cross-tab
  locks) I1 covers this tab's requests only. A session-creating request that **another tab** had in flight when
  this tab's sign-out started is a residual until D3: tab A can show 'You have signed out' while tab B's confirm
  (or sign-in) still stores a cookie afterwards, and if tab B closes before that request settles, nothing writes
  the bit (section 10). A sign-in that starts in another tab after the sign-out started is a new, intended
  session and is outside I1 as well. The invariant explorer checks exactly this narrowed I1 (its header comment
  states the cross-tab scope).
- **I2** A tab never acts with another parent's session.
- **I3** A reply from before a sign-out never changes state after it.
- **I4** Temporary failures never sign the parent out.

Kept from ADR-0001/0006: memory-only access token; the non-secret persisted key `fs.signout-pending` = `"1"`
(the only Web Storage entry); the CSRF header; single-flight refresh; terminal vs temporary classification;
start-up timeout; honest notices; an epoch filter for D2 data services.

### Backend facts that constrain the design (committed code)

| Endpoint | Cookie effect | Session effect |
|---|---|---|
| `POST register` (201) | sets | new session; revokes the session of the **presented** cookie (`RevokeReplacedCookieSessionAsync`) |
| `POST login` (200 `authenticated`) | sets | same as register. `mfa_required`: no cookie, no session |
| `POST login/mfa` (200, D2) | sets | same as register |
| `POST token/refresh` 200 | sets (rotated, **same** session, same `sub`/`sid`) | consumes the old token |
| `token/refresh` 401 `refresh_token_superseded` | none | none (grace window) |
| `token/refresh` 401 reused / expired / invalid | **clears** | reused: revokes |
| `POST mfa/totp/confirm` 200 | sets | revokes **all** sessions of the user, creates a new MFA session |
| `POST logout` (always 204) | **clears** | revokes the cookie's session (consumed tokens still resolve to it); also the bearer's session if same user or no cookie |

Consequences: the browser profile has **one** cookie slot shared by all tabs, so there is at most one live
dashboard session per profile; any successful sign-in revokes the one it replaces; a logout response deletes
whatever cookie the jar holds. Access tokens outlive their session by up to 10 minutes (ADR-0001 residual;
`SessionLiveness` only guards confirm and regenerate). Cancelling a request (unsubscribe/abort) stops the page
from seeing its response, but **not** necessarily the browser from storing its `Set-Cookie`. The network process
stores cookies when it receives the response headers, independently of the page and possibly after the page
cancelled. Once a response has been delivered to the page, its cookie has already been stored. The page has no
other reliable signal about cookie order.

Consequence for the design: aborting a request is safe only when a late cookie from it does no harm. A late
rotated cookie of a **rotation-only** request (refresh, restore) belongs to the session being revoked, so it is
harmless once the logout has revoked that session. A late cookie of a **session-creating** request (confirm,
login, register, login/mfa) belongs to a **new** session that the logout may already have missed, so those
requests must be waited for, not aborted. While such a request is detached, no other cookie-using command may
start in the tab (the detached gate, rule 5.3).

## Options considered

1. **Keep patching the current design** (counters + generation). Rejected: four rounds show the interleaving
   space is not closed; each counter adds new pairs.
2. **Serialized state machine, sign-out waits for all in-flight cookie writers, then discards their sessions**
   (the reviewer's sketch, literally). Correct, but a slow refresh delays sign-out for up to its timeout, and it
   still needs an "outstanding writers" count and cookie-only discards after the fact.
3. **Serialized state machine, sign-out preempts: abort rotation-only, detach session-creating** (chosen). On
   preemption the running command's caller is released at once and its result is never adopted. Rotation-only
   requests are aborted. Session-creating requests are detached: they stay open (bounded by
   `SIGNOUT_WRITER_WAIT_MS`), and the logout sequence is arranged so that a cookie-only logout is sent after the
   last one that may have stored a cookie. While any detached request is open, cookie-using commands are
   rejected (not deferred). This keeps the "one reducer" structure and needs no counters, only a per-tab set of
   detached requests.

## Decision

### 1. Architecture and module boundaries (all under `dashboard/src/app/core/auth/`)

- `session-machine.ts` (**new, pure TypeScript, no Angular, no RxJS**): types and
  `step(model, event): { model, effects }`. All decisions live here. Exhaustively unit-testable.
- `auth-session.ts` (**rewritten**): the `AuthSession` facade (signals + command methods) and the effect
  runner (HTTP through `AuthApi`, abort, detach, timers, storage, navigation, `ConnectionProblem`). It is the
  only owner of session HTTP subscriptions; no component can cancel a session command by being destroyed.
- `sign-out-pending.ts` (**kept**, semantics and F6 change below).
- `session-epoch.ts` (**replaces** `session-generation.ts`): `takeWhileEpoch(session)` for data services.
- `auth.interceptor.ts`, `guards.ts`, `startup.ts`, and the login/register/enroll components are adapted.
  `sign-out.ts` (`SignOutFlow`) is **deleted**; its job moves into the machine.

Nothing in the model is ever logged or serialized: it holds the access token and, while queued, the
credentials or TOTP code of a command.

### 2. States

```
Phase =
  | SignedOut  { epoch, notice: NoticeKey | null }
  | Restoring  { epoch, slow: boolean }                 // silent refresh at start or "Try again"
  | SignedIn   { epoch, userId, token, tokenVersion,    // token = { accessToken, expiresAt, mfaSatisfied,
                 me | null, enteredEmail | null }       //           mfaEnrollmentRequired }
  | SigningOut { epoch, trigger, bearer: string | null } // bearer only for trigger 'user'

Model = { phase, bit: boolean, running: Running | null, detached: Detached[], queue: Queued[], nextId }
Running = { id, kind: CommandKind, startedEpoch }
Detached = { id, kind: 'confirm' | 'login' | 'register' | 'loginMfa', sentAt }
```

- Implementation note (D1-R5 fix round): the code keeps only fields it reads. `SigningOut` has no `trigger` or
  `bearer` (the bearer goes straight into the first logout request and is not held in the model), `Running` has
  no `startedEpoch`, `Detached` is `{ request }` (the writer timer is keyed by the request id). SigningOut also
  carries `bitOwned` (rule 5.3 (c)) and `navigateAtEnd`; SignedOut carries `urlNoticeAllowed` (section 7).
- **Epoch**: a per-tab integer. Every phase entry gets `epoch + 1`, **except** SignedIn → SignedIn (refresh,
  confirm, `markEnrollmentRequired`, `/api/me` data): same parent, same data scope, so in-flight data requests
  stay valid. A change of `userId` is never SignedIn → SignedIn (it goes through SignedOut).
- `tokenVersion` increments on every token adoption, so a queued refresh can see that a newer token already
  exists without comparing token strings.
- "Enrolling" and "Authenticating" are **not** phases. They are `running.kind === 'confirm' | 'login' |
  'register'`, which the UI reads through `session.busy()`. Fewer phases, same information.
- `Starting` is not a phase: the initial model is `SignedOut { epoch 0, notice null }` and the app initializer
  dispatches `start` before the first navigation.
- `detached` holds session-creating requests that were preempted but not aborted. A detached request is no
  longer `running`; its caller already got `superseded`; its result is never adopted. `detachedOpen()` is true
  while `detached` is non-empty (it drives the detached gate, rule 5.3).

### 3. The persisted bit ("this browser may hold a cookie we do not want")

Key and value unchanged: `localStorage` `fs.signout-pending` = `"1"`. Meaning changes from "the last sign-out
failed" to the pessimistic "a sign-out started here and has not been confirmed".

- **Set**: synchronously, **before** any abort, detach or logout request, on every entry into SigningOut. Never
  set on a failure (fixes F5: a failure leaves the bit as it is, so another tab's clear stands).
- **Cleared** only by: (a) a 2xx logout of this tab that satisfies all three conditions of rule 5.3 (no detached
  request open, a logout sent after the last 'possibly-cookie' settlement, the bit still this tab's to clear);
  (b) a successful explicit sign-in or registration (`authenticated`), because the server revoked the replaced
  cookie's session. `mfa_required` does not clear it.
- **Other tabs** (window `storage` event): a removal is authoritative, also when this tab's copy is memory-only
  (fixes F6: `memoryOnly` no longer blocks an event whose `newValue` is `null`). A set by another tab means a
  sign-out started in this browser (see 6.1). A `storage` event with `key === null` (storage cleared) is treated
  as a removal of the bit.
- Before the machine evaluates a queued command whose guard reads the bit (`start`, `restore`, `refresh`,
  `signOut` from SignedOut), the runner re-reads storage and, if it differs, first feeds `bitChanged`.
- Storage blocked: the bit lives in memory for this tab (ADR-0006 consequence unchanged).
- **Trust.** A forged bit (same-origin script, or a user editing storage) can only cause a sign-out. A removed
  bit can only skip a start-up logout. Same-origin script can already use the cookie directly, so neither grants
  a new capability. The bit is never read as proof of anything except 'be pessimistic'.

Display rule: see the notice derivation in section 7.

### 4. Commands and the single queue

Every session-changing call is a command. Commands run one at a time per tab (a promise chain in the runner).
A queued command's guard is evaluated **when it reaches the head**, against the then-current model, never when
it was enqueued. Exceptions, evaluated at enqueue time: the detached gate (rule 5.3; SignedOut only), so that
credentials are never held in the queue behind a detached request; and, outside SignedIn, the commands that carry
no epoch and only make sense for the session they were asked for (D1-R5 fix round): `endLocally` is a no-op and
`confirm` is rejected at once, and `signOut('user')` in SignedOut is queued as `signOut('retry')` (same table
row), so none of them can act on a session that a sign-in running ahead of it creates. Data requests (`/api/me`, D2 data,
`mfa/totp/setup`) are not commands; they run concurrently and are filtered by epoch.

Commands: `start`, `restore`, `login(credentials)`, `register(credentials)`, `loginMfa` (D2, same row as login),
`refresh(seenEpoch, seenTokenVersion)`, `confirm(code)`, `signOut(trigger)` with trigger `user | retry | online
| startup | integrity`, `endLocally(reason)`.

Preemptive commands bypass the queue: `signOut('user')` from SignedIn, `endLocally` from SignedIn, and the
external `bitChanged(true)` event. Preemption = synchronous local transition, then **release the caller** of the
running command (it gets `superseded` at once and its result is never adopted), cancel pending timers, and
handle the request by kind as in rule 5.2 (**rotation-only: abort; session-creating: detach, keep open**). "Detach"
is used only for requests. Then queued commands are evaluated normally against the new phase (most reject).

#### Transition table (command evaluated at the head of the queue unless marked P)

| Command \ Phase | SignedOut, bit clear | SignedOut, bit set | Restoring | SignedIn | SigningOut |
|---|---|---|---|---|---|
| `start` (once) | → Restoring, send refresh | → SigningOut(startup, no bearer), send logout | reject | reject | reject |
| `restore` | run: → Restoring, send refresh; **if `detachedOpen()`: reject `busy` (rule 5.3 detached gate)** | run: no request, `ended`; **if `detachedOpen()`: reject `busy` (rule 5.3 detached gate)** | **join** the running restore | no-op, `refreshed` | `discarded` |
| `login` / `register` / `loginMfa` | run (phase stays SignedOut while running); **if `detachedOpen()`: reject `busy` (rule 5.3 detached gate)** | run (success clears bit); **if `detachedOpen()`: reject `busy` (rule 5.3 detached gate)** | reject `busy` | reject `already-signed-in` | reject `busy` at enqueue time |
| `refresh(e, v)` | `discarded` | `discarded` | `discarded` | `e ≠ epoch`: `discarded`. `v < tokenVersion`: `refreshed`, no request. Refresh running: join. Else run | `discarded` |
| `confirm` | reject | reject | reject | run (needs `mfaEnrollmentRequired`) | reject `discarded` |
| `signOut('user')` | no-op | treated as `retry` | reject | **P**: write bit=1, preempt running (rule 5.2), → SigningOut(bearer), navigate `/login`, send logout | join the running sign-out |
| `signOut(retry \| online \| startup)` | no-op `null` | → SigningOut(no bearer), send logout | no-op | no-op | join (retry) / no-op |
| `signOut('integrity')` | → SigningOut(no bearer), write bit=1, send cookie-only logout | same | no-op | **P**: as `signOut('user')` without bearer | join |
| `endLocally(reason)` | no-op | no-op | no-op | **P**: preempt running (rule 5.2), → SignedOut(reason), navigate | no-op |

The start-up `restore` (inside `start`) is never gated: a new page has no detached requests. The `busy` rejection
sends nothing and keeps nothing in the queue. `signOut` commands are never gated (they are how the gate ends).

#### Settlement table (running command's request answers; only the running id is accepted)

| Running | Answer | Next phase | Caller gets |
|---|---|---|---|
| restore | 200, valid `userId` | SignedIn(new epoch). If `slow`: dismiss the problem, navigate to its retry URL | `refreshed` |
| restore | terminal 401 | SignedOut(null) | `ended` |
| restore | temporary, or hard timeout (abort) | SignedOut(null) + `ConnectionProblem.report('restore')` | `unavailable` |
| restore | soft timeout (15 s) | Restoring(`slow: true`); request keeps running | initializer resolves `unavailable` |
| login / register | `authenticated`, valid `userId` | write bit=0, SignedIn(new epoch, userId, enteredEmail) | `signed-in` (component navigates) |
| login | `mfa_required` | unchanged | `mfa-required` + challenge data (not stored in the model) |
| login / register | error | unchanged | `error` (component maps it) |
| refresh | 200, same `userId` | SignedIn, same epoch, new token, `tokenVersion+1` | `refreshed` |
| refresh | 200, **different** `userId` (F3) | SignedOut(`other-account`), token dropped, **no logout**, navigate | `ended` |
| refresh | `superseded` | one retry after 300 ms **inside** the command | (retry result) |
| refresh | terminal 401 (incl. superseded after its retry) | SignedOut(`session-ended`), navigate | `ended` |
| refresh | temporary, or hard timeout | unchanged | `unavailable` |
| confirm | 200, same `userId` | SignedIn, same epoch, new token, MFA satisfied | `enrolled` + recovery codes (passed through, never stored) |
| confirm | 200, different `userId` | treated as `signOut('integrity')` | `superseded` |
| confirm | bare 401 | inline refresh (same rules as the refresh row, same command), then one retry | (retry result) |
| confirm | other error | unchanged | `error` |
| logout | 2xx, and conditions (a)-(c) of rule 5.3 hold | write bit=0, SignedOut(`signed-out`) | `confirmed` |
| logout | 2xx, but a detached request is open, or a 'possibly-cookie' settlement came after this logout was sent | stay SigningOut; wait for the detached request; then send one cookie-only logout (`OMIT_BEARER`) | (pending) |
| logout | anything else, or 15 s timeout (abort) | SignedOut(`signout-unconfirmed`); bit untouched | `unconfirmed` |
| detached (session-creating), no-cookie (any answer other than 2xx, 0 or an abort) | no state change; the response is never adopted; if it was the last detached request, the gate opens | unchanged | none (caller already got `superseded`) |
| detached, possibly-cookie by **delivered** 2xx or status 0 (not aborted), phase SigningOut | stay SigningOut; queue one cookie-only logout (`OMIT_BEARER`) **at the head of the queue**, sent after this settlement. It ends `signed-out` only under rule 5.3 (a)-(c) | SigningOut | none |
| detached, possibly-cookie by delivered 2xx or status 0, phase SignedOut (reached through `endLocally` or `bitChanged(true)`) | `signOut('integrity')` **inserted at the head of the queue**; runs rule 5.3 (a)-(c); clears the bit only on its own 2xx; the gate opens when it ends in any outcome | SigningOut(integrity) | none |
| detached, **aborted** by either timeout (15 s from detach in any phase, or its own `COMMAND_HARD_TIMEOUT_MS`, whichever fires first) | settles 'possibly-cookie (aborted)': send the cookie-only logout (in SignedOut: `signOut('integrity')` at the head of the queue). The ending is `signout-unconfirmed` with the bit **kept**, never `signed-out`. The gate opens when that logout ends in any outcome | SignedOut(`signout-unconfirmed`) | `unconfirmed` (when a sign-out was waiting) |

Only a **delivered** 2xx or status 0 keeps SigningOut and can lead to `signed-out`. Any settlement by abort (hard
timeout or writer wait, for a detached request or a logout) ends `signout-unconfirmed` with the bit kept.

A 200 whose `userId` is missing or not a string is never adopted: refresh/restore count it as temporary, login
and register as a generic error. A `userId` that does not match the S-UID format (section 8) counts the same.

#### External events

| Event | SignedOut | Restoring | SignedIn | SigningOut |
|---|---|---|---|---|
| `bitChanged(true)` (another tab started a sign-out) | bit=1 | abort restore, → SignedOut(null) | **P**: preempt running (rule 5.2), → SignedOut(`signed-out-elsewhere`), navigate, no request | bit=1 |
| `bitChanged(false)` (another tab confirmed or signed in) | bit=0 | bit=0 | bit=0 | bit=0 (own logout continues; it never re-sets) |
| `markEnrollmentRequired(seenEpoch)` (403 `mfa_required`) | ignore | ignore | same epoch: set flag | ignore |

### 5. Key rules

1. **Serialization.** One running command per tab. A command's guard is evaluated at the head of the queue.
   This closes F2: an `online` or "Try again" sign-out queued behind a sign-in finds SignedIn (or the bit
   cleared) and does nothing; a sign-in while SigningOut is rejected.
2. **Preempt by detach.** On entry into SigningOut (and on `endLocally` or `bitChanged(true)` in SignedIn), the
   running command's caller gets `superseded` at once, and its result is never adopted. Queued commands are
   evaluated against the new phase. Pending timers (superseded retry, inline refresh not yet sent) are
   cancelled, so no new request starts. Requests already sent are handled by kind: **rotation-only** (refresh,
   restore) are aborted, because a late rotated cookie belongs to the revoked session; **session-creating**
   (confirm; login, register, login/mfa if ever preempted) are **detached, not aborted**. They stay open until
   they settle or reach `SIGNOUT_WRITER_WAIT_MS = 15 s`. The 15 s timer starts when the request is detached, in
   every phase (not only SigningOut). The request's own `COMMAND_HARD_TIMEOUT_MS` still applies, and whichever
   fires first aborts it. A detached request that is aborted by either timeout settles 'possibly-cookie
   (aborted)'. A detached request settles '**possibly-cookie**' if its status is 2xx or 0, or it was aborted by a
   timeout. Any other answer is 'no-cookie'. This closes F1 and F4. The confirm's recovery codes are lost as
   before (ADR-0006).
3. **I1 rule.** SigningOut sends the logout (with the captured bearer for `user`) immediately. It ends as
   `signed-out` only when all three hold: (a) no detached request of this tab is open; (b) a logout **sent
   after** the last 'possibly-cookie' settlement returned 2xx (if needed, the runner sends one cookie-only
   logout with `OMIT_BEARER` after that settlement); (c) the bit is still this tab's to clear. A detached
   request still open at `SIGNOUT_WRITER_WAIT_MS` is aborted and counts as 'possibly-cookie (aborted)'. The
   runner then sends the cookie-only logout, but the phase ends as `signout-unconfirmed` with the bit kept set,
   because whether the aborted response's cookie was stored cannot be known. The next start, `online` event or
   'Try signing out again' logs out again. The UI shows 'Signing out...' until then.

   **Detached gate.** While any detached request of this tab is open, `session.detachedOpen()` is true. The
   cookie-using commands `login`, `register`, `loginMfa` and `restore` are **rejected** with `busy` without
   sending anything (credentials are never held in the queue). The UI disables sign-in, registration and 'Try
   again' while `detachedOpen()` is true and shows 'Finishing the previous request…'. When the last detached
   request settles: *no-cookie* → the gate opens; *possibly-cookie* in SignedOut → `signOut('integrity')` is
   inserted at the head of the queue and runs rules 5.3 (a)–(c), clearing the bit only on its 2xx; the gate
   opens when it ends in any outcome; *possibly-cookie (aborted)* → as above, and the cookie may still arrive
   later — a documented residual bounded by the 15 s writer wait. The start-up restore is never gated (a new page
   has no detached requests).
4. **Epoch rule (I3).** Every response is judged against the epoch it was issued in.
   - Commands: only the response of the `running` id is processed. A preempted command's response is never
     adopted: an aborted one produces nothing, a detached one is handled only by the detached-settle rows.
   - **Defensive cookie rule**: if a successful cookie-setting response (login, register, refresh, confirm) is
     ever delivered for a command that is no longer running (this is the normal path for a detached
     session-creating request that settles 'possibly-cookie' after its tab reached SignedOut through
     `endLocally` or `bitChanged(true)`), it is never adopted and the machine dispatches `signOut('integrity')`
     at the head of the queue: write bit, cookie-only logout, notice `signout-unconfirmed` or `signed-out` per
     rule 5.3. Tested at the reducer level.
   - Data requests: the interceptor records the epoch at send. If it changed, the error goes back untouched (no
     refresh, no retry, no navigation). Data services drop values **and** errors from an older epoch through
     `takeWhileEpoch(session)` (same contract as today's `takeWhileGeneration`; rename only).
5. **Identity (I2).** SignedIn carries `userId` from the response. Restore, login and register adopt it; refresh
   and confirm must match it. A mismatching refresh drops the token, goes to SignedOut(`other-account`) and sends
   **no** logout: the cookie belongs to another parent's live session in another tab.
6. **Temporary failures (I4).** Only the terminal answers listed in ADR-0006 leave SignedIn, plus identity
   mismatch, `endLocally`, a sign-out, or another tab's sign-out. Timeouts and 0/429/5xx/503 never do.
7. **Timeouts.** `RESTORE_SOFT_TIMEOUT_MS = 15 s` (UI only, request continues). `COMMAND_HARD_TIMEOUT_MS =
   30 s` for refresh, restore, login, register, confirm (abort; counted temporary or error).
   `LOGOUT_TIMEOUT_MS = 15 s` for every logout (abort; `unconfirmed`, bit stays set). `SIGNOUT_WRITER_WAIT_MS =
   15 s` for a detached session-creating request, counted from the moment it is detached, in any phase.
   `SUPERSEDED_RETRY_DELAY_MS = 300 ms`.
   `ABANDONED_REFRESH_WAIT_MS` and the abandon logic are removed: "Try again" joins the open restore, so one tab
   never sends two refreshes with the same cookie (closes R1).
8. **One layer navigates for session changes**: the runner, on every transition out of SignedIn and on entry
   into SigningOut (to `/login`; on the first navigation it uses `Location.replaceState`, as today). Components
   navigate only after their own success (login → `/enroll` or `/`, confirm → codes step). Guards return `false`
   and leave session-end navigation to the runner.

### 6. Cross-tab

#### 6.1 What D1 guarantees without locks
- Within a tab: I1-I4 by construction (rules 5.1-5.6).
- **A sign-out started in any tab signs out every open tab locally** (External events table), with no
  request. This matches the backend: the cookie is per browser, so a sign-out is browser-wide anyway. (Pulled
  forward from D3; see "Decisions for the user".)
- When a detached session-creating request in tab B settles 'possibly-cookie' after B signed out locally because
  of A's sign-out, B runs `signOut('integrity')`. Until B's logout succeeds, A's displayed notice is
  `signout-unconfirmed`, because B writes the bit. Residual until D3: if a third tab signed in between, B's
  logout ends that session.
- No tab refreshes while the bit is set (the C1 rule, now also enforced by the phase change above).
- I2 across tabs: a tab never adopts another parent's session (identity check on every refresh and confirm).
- Not guaranteed until D3: two tabs can still refresh concurrently (the 300 ms superseded retry and the backend
  grace window soften this); a sign-in in tab B racing a sign-out in tab A may keep B's new session or end it (A's
  notice only claims what A's own logout did, and I1 excludes a sign-in that starts after the sign-out
  started); other tabs learn of a sign-in only at their next refresh, and keep acting as their own
  (revoked-session) parent until their access token is refused (up to 10 min, ADR-0001).
- An explicit sign-out in tab A while the jar holds parent B's cookie revokes B's session (the backend revokes
  the cookie's session). This is intended: sign-out ends the browser's session; B's tab receives the bit and
  signs out locally.
- The detached gate is per tab. Another tab's open or detached request is not visible to this tab until D3
  (locks), and D1 does **not** cover it: I1 is limited to this tab's requests (see I1). If tab B has a confirm or
  sign-in in flight when tab A's sign-out starts, B is signed out locally and detaches it, and its later
  'possibly-cookie' settlement runs B's integrity sign-out (which sets the bit again, so A's notice turns
  pessimistic). But A may already show 'You have signed out', and if B is closed before its request settles,
  nothing writes the bit and the cookie stays. Residual until D3 (section 10); D3's acceptance tests include it.

#### 6.2 How D3 wraps the same queue
- The runner already sends every command's network part through `exclusive(fn)`. D1: `exclusive = fn => fn()`.
  D3: `navigator.locks.request('fs-session', { mode: 'exclusive' }, fn)`, so cookie-touching commands
  serialize across all tabs of the profile (no superseded races, no sign-in/sign-out cross-tab race). Abort
  resolves `fn`, which releases the lock; a detached request keeps its lock until it settles or is aborted at
  `SIGNOUT_WRITER_WAIT_MS`. Preemption stays per tab; a preempting logout waits for another tab's lock holder at
  most `COMMAND_HARD_TIMEOUT_MS`.
- `BroadcastChannel('fs-session')` messages carry only a type, never tokens or identifiers:
  `signing-out` (same handling as `bitChanged(true)`, faster and also works with blocked storage), `signed-in`
  (receivers enqueue a `refresh`, which runs the identity check), `signed-out` (receivers in SignedOut drop the
  "could not confirm" notice).
- Proactive refresh before `accessTokenExpiresAt` is a timer that enqueues `refresh(epoch, tokenVersion)`.
  No machine change is needed for any of this.

### 7. UI contract

| Phase / condition | Shell | Sign-in page | Sign-in and register submit | "Try signing out again" |
|---|---|---|---|---|
| SignedIn | product name, "Sign out" | not reachable | n/a | n/a |
| SigningOut | no "Sign out", no features | `role="status"` "Signing out..." | **disabled** | hidden |
| SignedOut, bit set | - | "We could not confirm sign-out..." (ADR-0006 text) | enabled unless `busy() ∈ {login, register}` or `detachedOpen()` | enabled unless `busy() ∈ {login, register}`, `detachedOpen()` or a sign-out is queued |
| SignedOut, bit clear | - | notice from the phase (table below) | enabled unless busy or `detachedOpen()` | hidden |
| SignedOut, `detachedOpen()` (any bit) | - | `role="status"` "Finishing the previous request…" | **disabled** | **disabled** |
| Restoring, not slow | nothing rendered (initializer) | - | - | - |
| Restoring slow, or restore failed | "We cannot reach the Family Safety server..." with "Try again" (joins; **disabled** while `detachedOpen()`) | - | - | - |
| Enroll page, `busy() === 'confirm'` | "Sign out" stays enabled (it preempts) | - | - | - |

Notice derivation. Displayed notice: if the bit is set: `signout-unconfirmed`; otherwise, if the phase notice
is `signout-unconfirmed`: none (another tab confirmed or signed in; this tab claims nothing); otherwise: the
phase notice. A `?notice=` from the URL is used only after a page load whose restore ended with a terminal 401
(the start-up restore, or a "Try again" that joined it; not a separate "Try again" restore). `signed-out` and
`signout-unconfirmed` are never taken from the URL otherwise. A failed sign-in or registration drops the phase
notice and the URL notice (they would be stale next to the error); a set bit still shows `signout-unconfirmed`.

Registration page (D1-R5 security review L1): it shows the bit-backed notice only (`signout-unconfirmed` with
"Try signing out again", the same component as the sign-in page) and the "Signing out..." / "Finishing the
previous request…" statuses. Sign-outs started from SignedOut (`retry`, `online`, `integrity`) still navigate
only when the page is the sign-in page, so a background retry never moves the parent off a form they are
filling in; the notice on the registration page is what keeps the "SignedOut, bit set" row honest there.

| Key | Text | Set by |
|---|---|---|
| `signed-out` | "You have signed out." | 2xx logout meeting rule 5.3 |
| `signout-unconfirmed` | ADR-0006 text, unchanged | bit set |
| `session-ended` | "Your session has ended. Please sign in again." | terminal refresh, `endLocally('session-ended')` |
| `already-enrolled` | unchanged | `endLocally('already-enrolled')` |
| `other-account` (**new**) | "A different account was signed in to Family Safety in this browser, so you were signed out on this page. Sign in again to continue." | identity mismatch |
| `signed-out-elsewhere` (**new**) | "You were signed out on this page because a sign-out was started in another tab or window." | `bitChanged(true)` in SignedIn |

The runner keeps writing `?notice=<key>` into the URL (smoke scenarios and back/forward keep working).
Known transient: while another tab's logout is in flight (bit set, under a second), an idle signed-out tab shows
the "could not confirm" text. It is pessimistic, never a false "signed out".

### 8. F3 decision: backend `userId` in authenticated responses (preferred) vs decoding the JWT

| | Decode `sub` from the access token (no validation) | Backend returns `userId` |
|---|---|---|
| Backend change | none | small, additive |
| Coupling | client reads the access token's format; breaks silently if ADR-0001 changes the token (claim names, JWE, reference tokens) | explicit, versioned response contract |
| Testability | client-only | integration tests on both sides |
| Failure mode | parse error must fail closed (would sign everyone out on a token format change) | missing field fails closed at the contract test |
| Privacy | same data (`sub` is already readable) | same data (`/api/me` already returns `userId`) |

**Decision: backend change**, as a separate slice that lands before (or with) D1-R5. If the user prefers no
backend change, the fallback is decoding `sub` with a strict base64url/JSON parser that fails closed.

**Backend slice S-UID (backend-developer):**
- `AuthenticatedResponse` gains `Guid UserId` (JSON `userId`, GUID "D" string), appended after
  `MfaEnrollmentRequired`. `From(IssuedSession issued, bool mfaEnrollmentRequired)` sets it from
  `issued.Session.UserId`. `PrintMembers` prints it `Plain` (as `MeResponse` does).
- `TotpEnrolledResponse` gains the same field (via `From`).
- Not added to `MfaRequiredResponse` (no identity before the second factor). No `sessionId` (not needed:
  data minimization).
- `userId` is the account's existing identifier (Guid v7, already exposed as `sub` and by `/api/me`; it encodes
  the registration time). No new data is disclosed. A per-session handle is rejected because confirm creates a
  new session for the same user.
- The dashboard accepts `userId` only if it matches
  `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` and compares exact strings.
- `userId` never goes into the URL, Web Storage, BroadcastChannel messages, logs, error reports or telemetry.
- Tests: register, login (`authenticated`), login/mfa, refresh and confirm return `userId` equal to
  `GET /api/me` `userId` and to the token's `sub`; refresh returns the same `userId`; `MfaRequiredResponse` has
  no `userId`; record `ToString` shows it and still redacts the token. Additional tests: error bodies of
  register (409), login (401/423/429) and login/mfa failures contain no `userId`.
- ADR-0001 amendment: the `AuthenticatedResponse` field list. Additive; existing clients ignore it.

### 9. API contracts inside the dashboard

`AuthSession` (facade; every command returns a Promise that never rejects):

```ts
readonly phase: Signal<'signed-out' | 'restoring' | 'signed-in' | 'signing-out'>;
readonly isAuthenticated, accessToken, mfaSatisfied, mfaEnrollmentRequired, me, accountEmail: Signal<...>; // as today, SignedIn only
readonly userId: Signal<string | null>;
readonly notice: Signal<NoticeKey | null>;          // derived per section 7
readonly signOutPending: Signal<boolean>;            // the bit
readonly busy: Signal<CommandKind | null>;           // running command kind
readonly detachedOpen: Signal<boolean>;              // any detached request of this tab is open (rule 5.3 gate)
get epoch(): number;

start(): Promise<'signed-in' | 'signed-out' | 'unavailable' | 'confirmed' | 'unconfirmed'>;
restore(): Promise<RefreshOutcome>;                   // 'refreshed' | 'ended' | 'unavailable' | 'discarded' | rejected{busy}
login(c: Credentials): Promise<LoginResult>;          // signed-in{enrollmentRequired} | mfa-required{...} | error{ApiError} | rejected{reason incl. busy}
register(c: Credentials): Promise<RegisterResult>;
refresh(seenEpoch: number, seenTokenVersion: number): Promise<RefreshOutcome>;
confirmEnrollment(code: string): Promise<ConfirmResult>; // enrolled{recoveryCodes} | error{ApiError} | superseded | rejected
signOut(trigger: SignOutTrigger): Promise<LogoutOutcome | null>;
endLocally(reason: 'session-ended' | 'already-enrolled'): void;
markEnrollmentRequired(seenEpoch: number): void;
loadMe(): Observable<MeResponse>;                     // data request, takeWhileEpoch
```

HTTP contexts (`auth-api.ts`): `SESSION_COMMAND` marks command requests; the interceptor adds headers but
applies **no** 401/403 handling to them (the machine owns those answers; confirm's bare 401 is refreshed inside
its command, because a refresh queued behind it would deadlock). `EXPLICIT_BEARER` carries the captured bearer
for the `signOut('user')` logout (in SigningOut the interceptor attaches no bearer by itself). `OMIT_BEARER`
stays for cookie-only logouts. The CSRF interceptor is unchanged.

Interceptor (data requests only): bearer only in SignedIn; on a bare 401 with an unchanged epoch: if
`tokenVersion` moved, retry once with the current token; else `refresh(epoch, tokenVersion)` and retry once on
`refreshed`; never navigates (the runner does). 403 `mfa_required`: `markEnrollmentRequired(epoch)` and navigate
to `/enroll` (unchanged).

No server data model change besides S-UID. Client storage unchanged.

### 10. Security and privacy notes
- No new storage, no new identifiers persisted. `userId` lives in memory, as `/api/me` already does.
- Notices carry no account data. D3 broadcast messages carry no tokens or identifiers.
- The model contains tokens and, briefly, credentials: never log it, never expose it to dev tooling, and the
  `SafeErrorHandler` rules stay. Because of the detached gate, credentials are never queued behind a detached
  request: the command is rejected before it is held.
- A preempted session-creating request is not aborted, so the server session it creates is normally revoked by
  the cookie-only logout that follows it. The residual is a detached request that is aborted by either timeout
  (the 15 s writer wait or its own hard timeout) or lost with a closed tab: the server may keep a session nobody
  holds or whose cookie may still arrive in the jar later. The phase then ends `signout-unconfirmed` with the bit
  kept, and the next start, `online` event or retry logs out again. The late cookie is bounded by the 15 s writer
  wait and documented as residual. A session no browser holds has no credential, idles out, and can appear in the
  future "sessions" page as an active dashboard session until then.
- A hard-timeout abort of a refresh the server completed loses the rotated cookie, and the next refresh is
  superseded or reused, which signs the parent out. This is an I4 exception that needs a server answering after
  30 s; it is the same residual as any lost response under rotation (ADR-0001). Deployment condition (brief 16):
  the server and reverse-proxy request timeout for `POST /api/auth/token/refresh` is below
  `COMMAND_HARD_TIMEOUT_MS` (30 s recommended), so the server never completes a refresh after the client
  cancelled it. The session-creating endpoints should time out below `SIGNOUT_WRITER_WAIT_MS` (15 s); both
  conditions are an OPS-9 release gate in brief 16.
- Cross-tab bit ownership (D1-R5 security review L2, residual until D3): `startSignOutFromSignedOut` takes
  ownership of the bit even when another tab wrote it. If tab B's integrity sign-out ends confirmed while tab A
  still has a detached request open, B clears A's bit; A then ends `unconfirmed` with its notice suppressed, and a
  late cookie from A's request is restored silently on the next reload. D3 (Web Locks, one cookie writer at a time)
  must include this sequence as an acceptance test.
- Another tab's in-flight session-creating request (D1-R5 code review M2, residual until D3): I1 covers only this
  tab's requests (see I1 and 6.1). Tab A can show 'You have signed out' while tab B's confirm or sign-in still
  stores a cookie; if B closes first, nothing writes the bit and the next load restores that session. D3 (one
  cookie writer at a time across tabs) closes it and must include it as an acceptance test.
- A sign-in, registration or confirm that is still the **running** command (not preempted) and hits its
  `COMMAND_HARD_TIMEOUT_MS` is aborted and counted an error, not 'possibly-cookie'. If the server completed it
  anyway, its cookie may be stored after the abort and no sign-out is told about it (found by the explorer's
  random walks in the D1-R5 fix round; the explorer now records it as a residual instead of an I1 violation). The
  OPS-9 deployment condition (session-creating endpoints time out below 15 s, far below the 30 s client timeout)
  is what bounds it. Security review D1-R5 re-gate: accepted (option a); option (b) rejected because it signs out other
  tabs, can revoke another tab's session, and only moves the case into the detached-abort residual. The bound
  holds only if the brief 16 OPS-9 timeouts are enforced at the outermost proxy; if that cannot be done at
  release, switch to (b): treat the abort as 'possibly-cookie (aborted)', with the sign-in page line "Your sign-in
  took too long, so we ended any session it may have started." before the `signout-unconfirmed` text.
- Fail-closed (D1-R5 code review M-L6, security L-A/L-B; bug-only path): if `step` throws, the runner applies
  nothing of that step, drops the queued events, drops the token (new SignedOut epoch) and releases every caller.
  It runs none of the machine's rows (its state is not trusted), so it never claims an outcome it has not seen:
  from SignedIn it writes the bit pessimistically (the cookie may live) and the sign-in page shows the bit-derived
  `signout-unconfirmed` with "Try signing out again", never "Your session has ended"; the next start, `online` or
  retry logs out. The bit is also written when the failing or a dropped event was a settlement the machine would
  have counted 'possibly-cookie' (rule 5.2/5.4), an expired writer wait, or when an integrity sign-out was still
  queued (it is dropped with the queue). The model's bit is then read back from storage, so a failing
  `bitChanged` from another tab still counts. The running request is treated as a preemption would treat it: a
  session-creating one becomes detached (bounded by its hard timer; its settlement goes through the detached
  rows), a rotation-only one or a logout is aborted; while a request stays detached, an earlier "You have signed
  out" is dropped (I1). Nothing else is left open.
- Accepted residual (D1-R5 security review L-C, storage edge case): if `removeItem` throws when the bit is cleared,
  the stale stored "1" stays in storage while this tab runs memory-only; another tab's later `set` of the same "1"
  fires no `storage` event (the value did not change), so this tab does not learn of that sign-out. The other tab's
  own logout still runs, the next load of any tab reads "1" and logs out, and the case needs a storage that fails
  on remove but not on read. Accepted; D3's BroadcastChannel carries sign-out starts independently of storage.

## Consequences
- F1, F2, F4, F5, L1 disappear by construction (no counters, no deferred clears; the one cookie-only logout
  after a detached request replaces the orphan-discard machinery). F3 needs S-UID. F6 is a two-line store
  change.
- Sign-out starts immediately and is browser-wide. Its confirmation ("You have signed out") may wait up to
  `SIGNOUT_WRITER_WAIT_MS` for a detached confirm or login, and then needs a second logout.
- While a detached request is open (at most about 15 s; up to 30 s on the fail-closed path), the parent cannot sign in, register or press "Try
  again" in that tab; the UI says 'Finishing the previous request…'. This is deliberate: rejecting is simpler and
  safer than deferring, and no credentials are held.
- The cost is one reducer of roughly 300 lines and a runner; every interleaving becomes a reducer test.
- The bit is written on every sign-out (set, then removed on success), so other tabs always see it.
- Recovery codes of a confirm preempted by sign-out are lost (unchanged from ADR-0006; D2 regenerate screen).

## What would change this decision
- A browser that delivers a response to the page **before** storing its cookies (would break rule 5.3).
- A backend change to logout semantics (for example bearer-only logout) or to one-cookie-per-profile.
- A product decision that a sign-out in one tab must not sign out other tabs.
- Evidence that the detached gate is hit often enough to hurt users (then reconsider deferring with a bounded
  wait, which needs credentials held in the queue).

## Alternatives
See "Options considered". Also rejected: a separate `Enrolling` phase (it is `busy() === 'confirm'`); keeping
`SignOutFlow` as a wrapper (two owners of the "running" notion was the source of L-a and F2); `sessionStorage`
for the bit (per tab, ADR-0006); aborting session-creating requests on preempt (cancelling does not stop
cookie storage, see Context); deferring gated commands until the detached request settles (would hold
credentials in the queue; rejected by the security confirmation).

## Amendments to ADR-0006 (the developer applies them in D1-R5)
1. "Session generation" and "Sign-out in flight": replace with a pointer to ADR-0008 (epoch, preempt by detach).
   The data-service rule now names `takeWhileEpoch` (`core/auth/session-epoch.ts`).
2. Start-up: "Try again" joins the open restore; soft 15 s / hard 30 s; remove the 5 s abandoned-refresh wait
   and its residual. The start-up logout timeout becomes the general `LOGOUT_TIMEOUT_MS`. "Try again" is
   disabled while `detachedOpen()`.
3. Persisted flag: new meaning (set at sign-out start, never on failure; cleared by a 2xx logout meeting rule
   5.3 or explicit sign-in; storage removal authoritative also for a memory-only flag; another tab's set signs
   this tab out locally). Remove the orphan-discard paragraphs (deferred clear, failure counting).
4. "Orphaned session after a late enrollment confirm": replace with "a sign-out detaches an in-flight confirm
   (not aborted); codes lost; a cookie-only logout follows its settlement; if it is still open after 15 s the
   sign-out ends unconfirmed; sign-in, registration and 'Try again' are rejected meanwhile (detached gate)".
5. Sign-out: sign-in page notices `other-account`, `signed-out-elsewhere`, and the "Signing out..." and
   "Finishing the previous request…" statuses.
6. Consequences: "Another tab that is already open keeps its in-memory session until D3" is no longer true for
   sign-out; it remains true for a sign-in in another tab (until the next refresh).
7. Left for D3: Web Locks via `exclusive()`, BroadcastChannel, proactive refresh, logout-everywhere.

## Implementation plan

### Slice S-UID (backend-developer), independent, small
As specified in section 8. DEVLOG entry; ADR-0001 field list amended.

### Slice D1-R5 (dashboard developer), one slice, depends on S-UID for the smoke only
1. `session-machine.ts` + `session-machine.spec.ts` first (table-driven), no Angular.
2. Runner/facade in `auth-session.ts` (including `detachedOpen`); `session-epoch.ts`; `sign-out-pending.ts` F6
   change.
3. Port interceptor, guards, `startup.ts` (calls `session.start()`, reports the restore problem, registers the
   `online` listener after it settles), `app.ts`, login, register, enroll (confirm via the session; remove
   `discardOrphanedSession` and `signedOutSince`; disable submit and "Try again" on `detachedOpen()`),
   `auth-api.ts` contexts, `userId` in models and fixtures.
4. Delete `sign-out.ts`, `session-generation.ts`; move `SIGN_OUT_NOTICE` into a notices file.
5. Apply the ADR-0006 amendments; DEVLOG entry.

Public behaviour kept: routes, notices and their texts, `?notice=` URLs, the storage key/value, error mapping,
enrollment UI, CSP. Browser smoke scenarios kept, with one expected difference in "confirm held, then sign
out": confirm is not cancelled; one logout with bearer, then, after the confirm is released with 200, one
cookie-only logout; 'You have signed out' only after both 204. The H1 race (a response whose cookie is stored
after the page cancelled) cannot be reproduced reliably with CDP Fetch interception, because it holds the
response before cookies are stored, so the invariant explorer covers it. New smoke (needs S-UID): two tabs, tab 2
signs in as another parent, tab 1's next refresh shows `other-account`; tab 1 sign-out signs tab 2 out locally.

### Test plan
- **Reducer transition table** (`it.each`): every command × every phase variant (SignedOut bit clear/set,
  Restoring normal/slow, SignedIn idle/refresh running/confirm running, SigningOut) ≈ 10 × 8 = **80 rows**,
  asserting next phase, bit writes, effects (send/abort/detach/navigate) and the caller result. Plus the detached
  gate: `login`, `register`, `loginMfa`, `restore` × SignedOut (bit clear/set) with `detachedOpen()` true,
  asserting `busy`, no effect, empty queue ≈ **8 rows**.
- **Settlement table**: each running kind × {success, mismatched/missing/malformed `userId`, superseded, each
  terminal code, each temporary class from the fixtures, soft/hard timeout} ≈ **40 rows**, plus the detached
  rows (possibly-cookie delivered vs aborted vs no-cookie × SigningOut/SignedOut, writer-wait expiry, hard-timeout
  abort, gate opening) ≈ **12 rows**.
- **External events**: bit set/cleared × phases ≈ **10 rows**; defensive stale cookie-writer rule: 4 rows.
- **Invariant explorer** (pure, deterministic): a model of tabs + shared cookie jar + server sessions;
  exhaustive interleavings to depth 5 over {user sign-out, retry, online, login A, login B, **login / register /
  restore while a detached request is open**, 401-triggered refresh, confirm, settle any open request as
  ok/temporary/terminal, soft/hard timeout, external bit set/clear} plus 2,000 seeded random walks of length 25.
  **Cookie storage is modelled separately from the response reaching the page**: each request has a
  server-commit step and a separate network step that stores its `Set-Cookie`, which may happen after an abort,
  and the response reaches the page only after it. Confirm is modelled as liveness check → commit (a logout may
  come between); logout as revoke → clear. **Two tabs** (shared jar, shared bit, separate models), at least in
  the random walks (2,000 × 25). After every step assert I1 (`signed-out` shown in any tab ⇒ no live-session
  cookie in the jar from a request that this tab sent, or that another tab sent before this tab's sign-out
  started, and no detached session-creating request open in this tab), I2 (SignedIn `userId` = the token's
  user), I3 (every rotation-only request open at SigningOut entry was aborted, every session-creating one
  detached, and a detached response is never adopted), I4 (no SignedIn exit on a temporary answer or soft
  timeout), and "SigningOut ⇒ bit set". Extra invariants: **no cookie-using command (login, register, loginMfa,
  restore) is sent while any detached request of this tab is open**; SigningOut ⇒ no request other than logout
  is sent; SignedIn ⇒ bit clear unless memory-only; each settlement processed at most once. The mutations
  "abort session-creating requests on preempt" and "detached gate off" must each fail the explorer. **2 tests.**
- **Runner interleavings** (HttpTestingController, fake storage pair for two tabs): F1 (confirm in flight → sign
  out: confirm **not** cancelled, bit written before the logout request exists, "signed out" only after both
  204s; tab close simulated by dropping the runner before 204 → next start sends logout), F2 (retry queued behind
  login is a no-op; login rejected in SigningOut), F3 (refresh returns another `userId` → `other-account`, no
  logout request), F4 (superseded retry timer cancelled by sign-out: no second refresh), F5 (tab 1 logout fails
  after tab 2 cleared the bit: bit stays clear), F6 (memory-only bit cleared by an external removal), L1 (no
  deferred clear exists: confirmed logout with an earlier failure clears), late bare 401 after sign-out (no
  refresh, no navigation), late `/api/me` value and error after sign-out and after another parent's sign-in,
  confirm before and after the sign-out click, start with bit + `online` (one logout), slow restore (soft
  timeout shows cannot-reach, "Try again" sends no second refresh, late success navigates, hard timeout aborts),
  double-click sign-out (one request), `refresh` with an old `tokenVersion` (no request), external bit set in
  SignedIn (local sign-out, no request). About **30 tests.** New for H1/M1-M3/L1-L3 (about **9 tests**):
  - confirm detached, then 200 → cookie-only logout after it; `signed-out` only after the second 204;
  - confirm detached, then 400 → no second logout;
  - confirm still open at 15 s → aborted, `signout-unconfirmed`, bit kept;
  - `bitChanged(true)` during confirm → 200 later → `signOut('integrity')`;
  - external clear after own unconfirmed logout → no `signed-out` text;
  - `?notice=signed-out` with a temporary restore failure → not shown;
  - storage event with `key === null`;
  - effect order: bit write before any abort and before the logout send;
  - `userId` upper case or malformed → not adopted.

  New for the detached gate (about **6 tests**):
  - login submitted during a detached confirm is rejected `busy` with nothing sent, and the sign-in button is
    disabled with 'Finishing the previous request…' shown;
  - the detached confirm settles 200 → cookie-only logout → the gate opens (button enabled, login accepted);
  - the detached confirm settles 400 → the gate opens at once, no logout;
  - a detached request aborted by its hard timeout (or the 15 s writer wait) ends `signout-unconfirmed`, bit
    kept, and the gate opens when the cookie-only logout ends;
  - "Try again" is disabled the same way, and `restore()` is rejected `busy` with nothing sent;
  - register and loginMfa are rejected `busy` the same way, and no credentials are present in the queue.
- **Kept unchanged**: `api-error.spec`, `safe-error-handler.spec`, `qr-code.spec`, `app.routes.spec`, the CSRF
  part of `interceptors.spec`, the terminal/temporary fixture tables in `testing/auth-fixtures.ts` (plus
  `userId`), the enroll UI tests (steps, copy, download, acknowledgement, focus), login/register form validation
  and error-mapping tests, the "only this key and value in Web Storage" assertions, `sign-out-pending.spec`
  (plus F6).
- **Rewritten**: `auth-session.spec` (now runner tests), `startup.spec`, the 401 part of `interceptors.spec`,
  `guards.spec` session-end cases, enroll race tests, login/register submit wiring, `app.spec` sign-out wiring.
- Mutation checks to run: abort session-creating requests on preempt (must fail the explorer); **detached gate
  off (must fail the explorer)**; no abort of rotation-only requests on preempt; bit written after the abort or
  the logout request; bit set on failure; guard evaluated at enqueue instead of at the head; identity check
  skipped; epoch bumped on refresh; storage removal ignored when memory-only; `signed-out` without the
  post-settlement logout; detached response adopted; an aborted detached request ending `signed-out`.
- Expected size after the slice: roughly 365-395 test cases (273 today).

## Decisions for the user
1. Approve the additive backend contract change S-UID (`userId` in `AuthenticatedResponse` and
   `TotpEnrolledResponse`), or choose the JWT-decode fallback.
2. Approve pulling "a sign-out in one tab signs out every open tab of this browser" forward from D3 into D1
   (no network, storage event only), with the new notice texts `other-account` and `signed-out-elsewhere`.
