# ADR-0001: Parent authentication, JWT access tokens, and refresh-token rotation

- Status: **Accepted** (2026-11-27), with conditions: the "Required before S4" sections below are normative, and the "Pre-production gates" must be closed before any production release.
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted after security-privacy review), 2026-11-27 (security re-review fixes), 2026-11-27 (S4 review: per-account attempt guard replaces the Identity lockout calls), 2026-11-27 (S5 reviews: guard and refresh reconciled with the implementation), 2026-11-27 (S5 committed 2a4e194: implemented details made normative), 2026-12-01 (S6/S7 reviews: M2 scope, L8 rationale)
- Deciders: solution-architect, user (MFA at registration, client-info default off), security-privacy-reviewer (findings H1–H3, M1–M8, L1–L9; re-review C1–C3, X1–X3; S4 review; S5 reviews incl. L-c, L-d), QA (S5 D1)
- Related: briefs 00 (MVP: "parent can securely create an account"), 06 (short-lived tokens, refresh rotation, rate limits, audit), 07 (dashboard, CSP, access history), 08 (parent MFA, RBAC, audit trail, legal review), 09 (API tests: authn, authz, validation, rate limiting); ADR-0002 (MFA), ADR-0003 (tests), ADR-0004 (persistence conventions, family scoping, audit); `docs/decisions/auth-slice-plan.md`

## Context

Phase 1 needs parent registration (email + password), login, short-lived access tokens, refresh-token rotation with reuse detection, logout/revoke, and a minimal Family so later modules can scope every query to a family. The only parent client is the Angular dashboard (brief 07). The Android app is the child agent and will use device credentials (separate ADR, out of scope here).

Constraints:
- Stack default (CLAUDE.md): ASP.NET Identity + own JWT with refresh rotation + TOTP MFA. Packages already installed: Identity.EntityFrameworkCore, JwtBearer, Npgsql, Otp.NET.
- No tokens, secrets, or PII in logs (CLAUDE.md rule 6).
- Single-instance modular monolith; no Redis until measured need (brief 06).
- MFA is mandatory at registration (user decision, ADR-0002).

## Options considered

1. **`MapIdentityApi` (built-in Identity endpoints).** Very little code. But it issues opaque, Data-Protection-based bearer tokens instead of JWTs. Its refresh tokens are not stored server-side, so there is no reuse detection and no per-session revocation. It stores recovery codes in plain text, and its contract is hard to extend (family creation, audit). Rejected.
2. **Identity core (user store, hasher) + own JWT issuer + own server-side session/refresh store + own per-account attempt guard.** Reuses well-reviewed password hashing and the Identity lockout columns, and gives us full control of tokens, sessions, audit, attempt counting, and the contract. Moderate code.
3. **External IdP (Keycloak, Entra External ID, OpenIddict server).** Strongest standards story. But it adds a deployable or vendor contract (cross-border processing, brief 08 legal review) and too much operational weight for Phase 1. Revisit if we need SSO or third-party clients.

## Decision

Option 2.

### Identity setup
- `AddIdentityCore<ParentUser>()` + `AddEntityFrameworkStores<AppDbContext>()`. No cookie auth scheme, no roles, no `AddDefaultTokenProviders` yet.
- **`AddSignInManager()` is not registered (H1).** `SignInManager.CheckPasswordSignInAsync` calls into the `TwoFactorRememberMe` cookie scheme for users with `TwoFactorEnabled`, and that scheme does not exist in this host, so it throws (500) for every MFA user. Nothing in this design uses `SignInManager`. A test asserts it cannot be resolved from DI.
- `ParentUser : IdentityUser<Guid>`. `AppDbContext` is `IdentityUserContext<ParentUser, Guid>` (no AspNetRoles tables, because family roles live on `FamilyMembership`, see ADR-0004).
- `UserName = Email`. `RequireUniqueEmail = true`. The unique index on `NormalizedEmail` is configured explicitly.
- **Identity's lockout methods are not used (S4 review).** `UserManager.IsLockedOutAsync`, `AccessFailedAsync`, `ResetAccessFailedCountAsync`, and `SetLockoutEndDateAsync` read-modify-write the user row without a lock: under parallel guesses they lose increments (fewer than 10 counted failures before lockout), race on the concurrency stamp (500), and can start a lockout more than once. All lockout state (`AccessFailedCount`, `LockoutEnd`) is read and written **only** through `AccountAttemptGuard` / `AccountAttemptScope` in `Modules/Identity/Lockout/`. An architecture test enforces this (ADR-0003).

### Per-account attempt guard (normative, H1, S4 review, as implemented in S5)
`AccountAttemptGuard.BeginAsync(user, credentialSnapshot, ct)` returns an `AccountAttemptScope`. The `CredentialSnapshot` is the `PasswordHash` and `SecurityStamp` the caller verified against (before the lock). Contract:
- **One transaction per attempt, per user.** The scope opens a `ReadCommitted` transaction, sets a transaction-local `lock_timeout` from `AccountAttemptOptions.RowLockTimeout` (**default 2 s**, validated at startup to **1 ms .. 30 s**; 0 would mean "wait forever" in PostgreSQL; not bound from configuration, tests shorten it), and takes `SELECT ... FOR UPDATE` on the `identity.users` row. Attempts on the same account queue; attempts on different accounts do not interact.
- **Reload under the lock.** The user entity is re-read after the lock is granted. Every decision (locked or not, counter value, `TwoFactorEnabled`, pending TOTP state) is made on the reloaded row, never on the pre-lock read.
- **Credential snapshot re-check.** After the reload, `PasswordHash` and `SecurityStamp` are compared with the snapshot. If either changed (a concurrent rehash or credential change), the caller re-verifies **once** against the reloaded credential (at most 2 verification rounds in total). If it changed again, the attempt fails closed as `contended`. A stale verification is never used for a decision.
- **Atomic counter update.** A failure is recorded with one conditional `UPDATE` (`AccessFailedCount + 1`, and at the limit: set `LockoutEnd`, reset the counter to 0, new `ConcurrencyStamp`), then the entity is reloaded. No lost increments, no stale-entity overwrite. The failure that reaches the limit reports `LockoutStarted` exactly once.
- **Clock.** "Locked" means `LockoutEnd > now`, with `now` from the injected `TimeProvider` (never `DateTime.UtcNow`, never Identity's own clock). `retryAfter` is the ceiling of the remaining seconds, minimum 1.
- **Parents are always lockable.** `LockoutEnabled` is ignored by the guard: a row with `LockoutEnabled = false` is counted and locked like any other, and the guard logs a warning (user Guid only) so the inconsistent row can be found. No account gets unlimited guesses.
- **Limits.** `MaxFailedAccessAttempts = 10`, `DefaultLockoutTimeSpan = 15 minutes` (from `IdentityOptions.Lockout`). Password and MFA/recovery-code failures count toward the **same** counter (ADR-0002).
- **Already locked under the lock** → 423 `account_locked` with `retryAfter`, audit `auth.login.failed` (`locked`) (or the endpoint's own failure event), **no increment and no further `auth.lockout.started`**. This is what makes "exactly one lockout event" hold under a parallel burst.
- **Reset only at full authentication.** `ResetFailuresAsync` is called only on a step that creates a fully authenticated session, and it commits in the **same** commit as that session and its audit. It is never called when an MFA step is still pending, and never on steps that create no session (TOTP setup, recovery-code regeneration).
- **In-scope DB work goes through `ExecuteAsync` (normative).** `AccountAttemptScope.ExecuteAsync(Func<Task<T>>)` runs caller DB work inside the scope's transaction and converts a `55P03` (raw or wrapped) into `AccountAttemptContendedException`. Every other database call a caller makes while the scope is open, including `SessionRevocation` (revoke-all on enrollment and MFA reset, S6/S7), challenge writes, recovery-code writes, and session issuance, **MUST** be made through `ExecuteAsync`. Direct calls bypass the mapping and could surface a lock timeout as a 500.
- **Commit is the unit.** `CommitAsync` saves the pending changes (session, challenge, audit, revocations) and commits, releasing the lock. Disposing without commit rolls back. Everything the attempt decides is in that one commit.
- **Fail closed on lock timeout, on any statement.** A Postgres `55P03 lock_not_available` raised by **any** statement of the attempt (lock, counter update, `ExecuteAsync` work, `SaveChanges`, commit), whether raw or wrapped (`DbUpdateException`, `InvalidOperationException`), maps to `AccountAttemptContendedException`. The caller returns **401** `invalid_credentials` (not 423, not 500) on `login` and `setup` (ADR-0002 gives the code for the MFA endpoints), creates no session, and writes `auth.login.failed` (or the endpoint's failure event) with reason `contended` after the scope has rolled back. The attempt is never a success and is not a free guess.
- **No cancellation after verification.** Once the password hash (or code) has been verified, the remaining steps (lock, reload, re-check, counter update, audit, commit) run with `CancellationToken.None`, so a client abort cannot discard a counted failure.

### Password step (normative, H1)
Implemented with `UserManager<ParentUser>` (lookup) and `IPasswordHasher<ParentUser>` (verification), in this order:
1. Normalize the email with the registration rules and `FindByEmailAsync`.
   - Invalid address or unknown email: verify the password against a fixed dummy hash made once with the host's hasher (similar timing), audit `auth.login.failed` (`unknown_account`), return 401 `invalid_credentials`. No lock, no transaction.
   - Known email but password longer than `PasswordPolicy.MaxLength` (128): no account can have such a password. Dummy-hash verify, audit `auth.login.failed` (`password_too_long`), return 401 `invalid_credentials`. **Not counted** toward lockout and no lock taken.
2. **Verify the password hash before the lock** and take the `CredentialSnapshot`. Hashing is the expensive step, so it never runs while a connection holds the row lock.
3. `AccountAttemptGuard.BeginAsync(user, snapshot)` (lock + reload + snapshot re-check, one re-verify at most, else `contended`). Lock timeout: 401 `invalid_credentials`, audit `contended`.
4. Under the lock, already locked: 423 `account_locked` with `retryAfter`, audit `auth.login.failed` (`locked`), no increment. Decided **before** the verification result is used, so a locked account never confirms a correct password.
5. Wrong password: `RecordFailureAsync`. If it started the lockout, audit `auth.lockout.started` (warning, `retryAfterSeconds`) and return 423 `account_locked`. Otherwise audit `auth.login.failed` (`bad_password`) and return 401 `invalid_credentials`.
6. Password correct (a `SuccessRehashNeeded` rehash is written under the lock):
   - `TwoFactorEnabled = true`: create an `MfaChallenge` (ADR-0002, including the outstanding-challenge cap) in the same commit and return `MfaRequiredResponse`. **Do not** reset the access-failed count; it is reset only after the MFA step succeeds (`/api/auth/login/mfa`).
   - `TwoFactorEnabled = false` (enrollment pending, see ADR-0002): `ResetFailuresAsync`, create a **pre-enrollment session** (`AbsoluteExpiresAt = CreatedAt + PreEnrollmentLifetime`) and audit `auth.login.succeeded`, all in one commit; return `AuthenticatedResponse` with `mfaEnrollmentRequired: true`.
7. **Presented-cookie hygiene (S5, normative)**: if the login (or register) request carries a valid `__Secure-fs_rt` cookie, the session it belongs to is revoked with reason **`logout`** when the new session is issued, so a browser never holds two live sessions from repeated logins. Pairs with the open L8 session cap.

### Password policy (NIST SP 800-63B style)
- Minimum 12 characters, maximum 128. No composition rules: all `Require*` flags are false and `RequiredUniqueChars = 1`.
- Custom `IPasswordValidator<ParentUser>`: reject passwords on an embedded common-password list, and reject passwords equal to or containing the email local part.
- Hashing: Identity v3 default (PBKDF2-HMAC-SHA512, 100k iterations). Unchanged.
- Lockout: 10 failed attempts lead to a 15-minute lockout, enforced by `AccountAttemptGuard` (above). MFA code failures also count (ADR-0002).
- **Lockout scope (normative, X2)**: lockout is checked and counted **only** on endpoints that verify a password or an MFA/recovery code: `login`, `login/mfa`, `mfa/totp/setup`, `mfa/totp/confirm` (and `mfa/recovery-codes/regenerate`, which verifies a TOTP code), and future password change/reset. Each of these runs its verification inside an `AccountAttemptScope`. It is **never** applied to `token/refresh`, `logout`, or `logout-all`, and these never take the user row lock. Reason: a valid refresh token already proves a completed authentication, and lockout is a brute-force brake that anyone who knows the email can trigger. Applying it to refresh would turn lockout, and especially the M2 escalation (up to 24 h), into a forced-logout weapon. Stopping a compromised session is done by revocation (`admin`, `logout_all`, credential change), not by lockout.
- Open item (non-blocking): HIBP k-anonymity range API. The default stays "no, local list only". See M6 under pre-production gates for the larger local corpus.

### Access token (JWT)
- Algorithm HS256. Issuer and validator are the same process, so asymmetric keys add nothing yet. Switch to ES256 if another component must verify tokens.
- Lifetime 10 minutes. `ClockSkew` 30 seconds.
- Claims: `sub` (user Guid), `sid` (AuthSession Guid), `fid` (family Guid), `family_role` (`owner`; `co_parent` reserved), `amr` (`pwd`, plus `mfa` once a second factor has been satisfied in this session), `auth_time`, `jti`, `iat`, `exp`, `iss`, `aud`. The header carries `kid`. **No email or other PII in the token.**
- **`family_role` mapping (normative)**: claim values map explicitly to the `FamilyMembership.Role` entity values: `owner` ↔ `Owner`, `co_parent` ↔ `CoParent`. Both directions use an explicit switch, never `ToString()`/`Enum.Parse` or case-insensitive matching. The issuer throws for an unmapped entity value (no token is issued). On validation, a token whose `family_role` is missing or not exactly one of the known claim values is rejected in `OnTokenValidated` (401, like other invalid tokens), and `ICurrentParent` throws rather than defaulting to any role if it ever sees an unknown value. Unknown values fail closed.
- **Token type (L-e, before the device-credential ADR)**: parent access tokens are currently distinguished only by audience and key. Before any device token is issued, device tokens must get a separate audience and signing key, or every token must carry a token-type claim that the parent bearer handler requires, so a device token can never satisfy `Parent`/`ParentMfa`.
- Options: `AuthOptions` bound from section `Auth`, using `ValidateDataAnnotations` + a custom `IValidateOptions` + `ValidateOnStart`:
  - `Auth:Jwt:Issuer`, `Auth:Jwt:Audience`, `Auth:Jwt:AccessTokenLifetime` (default `00:10:00`)
  - `Auth:Jwt:SigningKeys[]`: `{ KeyId, Secret (base64), Active (bool) }`. Rotation: add the new key as inactive, deploy, flip it to active, then remove the old key after one access-token lifetime.
  - `Auth:Session:IdleTimeout` (default 7 days), `Auth:Session:AbsoluteLifetime` (default 30 days), `Auth:Session:PreEnrollmentLifetime` (default 1 hour, ADR-0002), `Auth:Session:RotationGracePeriod` (default 15 s, **validated 0 .. 60 s**; 0 disables the grace window for replays, not for the concurrent-consume loser, see rotation step 6).
  - Secrets are never in committed appsettings: user-secrets in Development, environment or secret store in other environments, and a fixed test key injected by the test factory. Startup fails if they are missing.

### JWT validation (normative, H3)
`JwtBearerOptions`:
- `MapInboundClaims = false` (claim names stay `sub`, `sid`, `fid`, `amr`).
- `TokenValidationParameters`: `ValidAlgorithms = [HS256]`; `RequireSignedTokens = true`; `RequireExpirationTime = true`; `ValidateIssuer = true` with `ValidIssuer = Auth:Jwt:Issuer`; `ValidateAudience = true` with `ValidAudience = Auth:Jwt:Audience`; `ValidateLifetime = true`; `ValidateIssuerSigningKey = true`; `ClockSkew = 30 s`.
- `IssuerSigningKeyResolver` returns **only** the configured key whose `KeyId` equals the token's `kid`. A token with a missing or unknown `kid` resolves no key and is rejected. No "try all keys" fallback.
- Signing-key options validation (startup fails otherwise): every `Secret` is valid base64 and decodes to **at least 32 bytes**; at least 16 distinct byte values in the decoded key (rejects `AAAA...`, all-zero, and repeated short patterns); `KeyId` values are unique and non-empty; no two keys share a secret; exactly one key is `Active`; outside the `Testing` environment, the known test-factory key and any value from committed sample config are rejected (Development uses its own user-secrets key). Keys must be generated with a CSPRNG (`openssl rand -base64 48` or equivalent). That rule goes in the runbook, and the validator only catches obvious mistakes.
- **Accepted residual (S4 review)**: the environment name `Testing` is the only switch that admits the public test keys. A production host started with `ASPNETCORE_ENVIRONMENT=Testing` would accept them. S8 gate: refuse `Testing` unless the host is test-hosted (a marker only the test factory can set).
- Validation uses the injected `TimeProvider` where the handler supports it. Verify that JwtBearer lifetime validation honours `TimeProvider`. If it does not, tests check expiry with pre-dated tokens instead of a fake clock.

### Refresh tokens and sessions
- **AuthSession** (one per login, the "token family"): Id (Guid v7), UserId, FamilyId, CreatedAt, AuthenticatedAt, MfaSatisfiedAt?, LastRefreshedAt, IdleExpiresAt, AbsoluteExpiresAt, RevokedAt?, RevokedReason?, UserAgent? (max 256), IpAddress?. Sessions and their refresh tokens are **cascade-deleted** with the user row.
  - `RevokedReason` values: `logout`, `logout_all`, `reuse_detected`, `mfa_enrolled`, `mfa_reset`, `password_changed`, `password_reset`, `membership_changed`, `user_invalid` (reserved; unreachable while sessions cascade with the user), `mfa_state_changed`, `session_cap`, `admin`. The column is a string, so new values need no migration.
  - `UserAgent` and `IpAddress` are written **only** when `Audit:RecordClientInfo = true`. The default is **false** until the brief 08 legal review clears it (ADR-0004).
- **RefreshToken**: Id, SessionId, TokenHash (32 bytes, unique), CreatedAt, ExpiresAt, ConsumedAt?, ReplacedById?.
- Token value: 32 bytes from `RandomNumberGenerator`, base64url. Stored only as SHA-256. The token is high-entropy, so a fast hash is sufficient and allows an indexed lookup. Never stored or logged in clear.
- **Parsing presented opaque tokens (normative)**: every presented opaque token (refresh cookie now, the S7 `mfaToken` later) is parsed and hashed with `OpaqueToken.TryHash`, which validates length and the base64url alphabet and **never throws**. A failed parse is treated exactly like an unknown token. No other parser is used for presented tokens.
- **Delivery**: the refresh token goes **only** in a cookie: `__Secure-fs_rt`, `HttpOnly; Secure; SameSite=Strict; Path=/api/auth`, Max-Age = time until the session's absolute expiry. The access token goes in the JSON body, and the dashboard keeps it in memory only.
- **Rotation** (`POST /api/auth/token/refresh`), normative order:
  1. CSRF header check (M4).
  2. `OpaqueToken.TryHash` the cookie. **Missing or malformed (QA S5 D1)**: 401 `invalid_refresh_token`, clear the cookie, never 500. Look up the token together with its session. Not found: 401 `invalid_refresh_token`, clear the cookie. **A deleted user lands here**: its sessions and tokens were cascade-deleted, so refresh returns `invalid_refresh_token` (not `session_expired`).
  3. Session revoked or expired (idle or absolute): 401 `session_expired`, clear the cookie.
  4. Token already consumed:
     - If `now - ConsumedAt <= RotationGracePeriod`: **superseded (M3)**. Audit `auth.refresh.superseded` (severity `info`, outcome `failure`), return 401 `refresh_token_superseded`, **do not revoke, do not issue any token, do not send `Set-Cookie`** (clearing the cookie would delete the newer cookie the browser already holds).
     - Otherwise **reuse detected**: revoke the session (`reuse_detected`), audit `auth.refresh.reuse_detected` (warning), return 401 `refresh_token_reused`, clear the cookie.
  5. **Re-read user and membership (H2)**, every refresh, from the database (no cache):
     - User row missing: unreachable in practice (step 2 already fails because of the cascade). Kept as defence in depth: revoke (`user_invalid`), 401 `session_expired`, clear the cookie.
     - No `FamilyMembership` for the user, or its `FamilyId` differs from `AuthSession.FamilyId`: revoke (`membership_changed`), 401 `session_expired`, clear the cookie.
     - MFA state is checked as **one true/false**: `TwoFactorEnabled = true` but the session has no `MfaSatisfiedAt`, or `TwoFactorEnabled = false` but the session has `MfaSatisfiedAt`: revoke (`mfa_state_changed`), 401 `session_expired`, clear the cookie. This check cannot see a disable-then-re-enable (or reset-then-re-enroll) between two refreshes, so it is **not** the primary control: see "Revocation rules" below.
     - **No lockout check and no user row lock (X2).** Refresh does not use `AccountAttemptGuard`, never reads `LockoutEnd` for a decision, and never returns 423. A guessing burst on the account cannot stall refresh.
     Each revocation in this step writes `auth.session.revoked` with the reason. The reuse revoke (step 4) and the H2 revokes run with `CancellationToken.None`, so a client abort cannot skip them.
  6. Atomic consume: a **single conditional UPDATE** (`SET consumed_at = now WHERE id = @id AND consumed_at IS NULL`, EF `ExecuteUpdateAsync`), requiring exactly 1 affected row. **0 rows means a concurrent request won the race: the loser always returns `refresh_token_superseded`** (no revoke, no token, no `Set-Cookie`, audit `auth.refresh.superseded`), regardless of the elapsed time **and even when `RotationGracePeriod = 0`**, because the winner rotated it within the same instant. The grace period governs only later replays (step 4).
  7. Issue a new refresh token (same session, `ReplacedById` link), slide `IdleExpiresAt` (capped at `AbsoluteExpiresAt`; the slide is a conditional update guarded by `RevokedAt IS NULL`, so a session revoked concurrently is never extended), and issue a new access token carrying the session's `amr` and the **current** membership's `fid` and `family_role`.
- The H2 re-read in step 5 is **not atomic** with the consume in step 6: a membership or MFA change committed between them is seen only at the next refresh, or never if the state flips back. That is why the revocation rules below are normative.
- The dashboard must single-flight refreshes (Web Locks or BroadcastChannel). The grace window is a fallback, not the primary mechanism.

### Revocation rules (normative, H2, security L-c, L-d)
- **Credential changes revoke everything.** Any password change, password reset, or manual MFA reset (ADR-0002) revokes **all** of the user's sessions (`password_changed` / `password_reset` / `mfa_reset`) in the same transaction as the change, and writes `auth.sessions.revoked_all` (**always, also with a count of 0**) **plus one `auth.session.revoked` per session actually revoked**. Password change/reset endpoints are not in Phase 1 scope (no email channel). This rule binds them when they are built, together with: **the old password or the reset token is verified through `AccountAttemptGuard`** (counted failures, lockout, same commit as the change and the revoke-all), and **all outstanding MFA challenges of the user are killed in that same commit** (`ExpiresAt = CreatedAt`, ADR-0002).
- **MFA state changes revoke everything in the same scope commit.** S6 enrollment (`mfa_enrolled`) and S7 manual MFA reset (`mfa_reset`) revoke all sessions in the same `AccountAttemptScope` commit as the state change, calling `SessionRevocation` **through `AccountAttemptScope.ExecuteAsync`**, and the S6/S7 tests assert it. The single true/false H2 check is defence in depth only.
- **Membership changes revoke the user's sessions (L-c).** Future code that removes a `FamilyMembership` or changes its role or family **MUST** revoke all of that user's sessions (`membership_changed`) in the same transaction as the change. The H2 re-read alone is not enough, because it is not atomic with the consume and a role change keeps `FamilyId` equal.
- **Alternative kept for later (defence in depth)**: an MFA/credential epoch (or Identity `SecurityStamp`) copied into the session and compared on refresh would catch flip-backs without relying on every writer. Not built in Phase 1.
- **`SessionRevocation` joins the ambient transaction.** `RevokeSessionAsync` / `RevokeAllSessionsAsync` never call `BeginTransaction` when `Database.CurrentTransaction` is set: their UPDATE runs in the caller's transaction and their audit is added to the caller's unit of work, so the caller's commit persists both. Inside an `AccountAttemptScope` they are called through `ExecuteAsync`, so a `55P03` maps to `contended`. Without an ambient transaction they open, save, and commit their own. Revocation **log lines are written after the commit** (no log line for a revoke that rolled back). Revocation is idempotent: already-revoked sessions are untouched and produce no `auth.session.revoked`.
- **Logout** `POST /api/auth/logout` (L-d): always 204 and clears the cookie (idempotent; a malformed cookie is ignored, never 500). The cookie's session is revoked (`logout`) when the cookie is usable. The session named by a valid bearer's `sid` is revoked **as well** only when (a) there is no usable cookie, or (b) the cookie's session and the bearer's session belong to the **same user**. A bearer for one user can never revoke another user's cookie session, and vice versa.
- **Logout everywhere** `POST /api/auth/logout-all`: requires an access token (`Parent`), rate-limited with the **`auth-refresh`** bucket, revokes all of the user's sessions (`logout_all`). It writes `auth.sessions.revoked_all` **only when at least one session was revoked** (a repeated logout-all writes nothing). Credential-change triggers (MFA enrollment, MFA reset, password change/reset) **always** write it, also with a count of 0, because the trigger is itself security-relevant.
- Access tokens of a revoked session stay valid until they expire (at most 10 min). **Accepted risk for Phase 1**, with exceptions: `mfa/totp/confirm` and `mfa/recovery-codes/regenerate` check that the caller's `sid` is still live (ADR-0002), because they mint a new full session or new recovery codes. A manual MFA reset runbook waits out this window (ADR-0002). If that is not enough: check `sid` against an in-memory revoked-session cache in `OnTokenValidated`.

### CSRF / CORS (normative, M4)
- **Every cookie-setting or cookie-reading endpoint** requires the header `X-Requested-With: fs-dashboard` (exact value): `register`, `login`, `login/mfa`, `mfa/totp/confirm`, `token/refresh`, `logout`. Login CSRF (an attacker's page logging the victim's browser into the attacker's account) is otherwise possible on the anonymous cookie-setting endpoints, because SameSite does not protect a top-level or simple cross-site POST that creates a cookie. The check is an endpoint filter that runs before any state change. On failure it returns 403 `csrf_header_missing`, sends no `Set-Cookie`, and changes no state.
- The custom header makes every such request non-simple, so the browser must send a CORS preflight. CORS policy:
  - `Auth:Cors:AllowedOrigins`: an exact list of origins (scheme + host + port). No wildcard, no `SetIsOriginAllowed(_ => true)`, never echo the request `Origin` unless it is in the list. Options validation rejects `*`, origins with a path, and non-`https` origins outside Development.
  - `AllowCredentials()`. Allowed headers: `Authorization`, `Content-Type`, `X-Requested-With` only. Allowed methods: `GET`, `POST` (extend per endpoint when other verbs exist). Preflight max-age 10 minutes.
- **Deployment topology**: the dashboard and API must be on the same site. **Same origin behind one reverse proxy is the recommended topology.** Sibling subdomains of one registrable domain also work with SameSite=Strict, but every subdomain of that domain is then "same-site": a compromised or untrusted subdomain can toss cookies (set a `__Secure-fs_rt` with `Domain=` the parent domain) to fix a victim into an attacker session. If sibling subdomains are chosen, no subdomain of the registrable domain may host third-party or user-controlled content, and switching the cookie to the `__Host-` prefix (requires `Path=/`) must be re-evaluated. Cross-site hosting is not supported.
- **Brief 07 dependency**: the access token lives in dashboard memory, so XSS equals token theft. The dashboard must ship a strict Content-Security-Policy (no inline script, no `unsafe-eval`, `script-src 'self'`, `connect-src` limited to the API origin, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`). Owned by dashboard-developer.

### Endpoints (Minimal API route group `/api/auth`, file `Modules/Identity/Endpoints/AuthEndpoints.cs`)

All responses on `/api/auth/*` set `Cache-Control: no-store`. Request bodies are JSON and capped at **8 KB** (`AuthEndpoints.MaxRequestBodyBytes`, enforced by `RequestBodyLimitMiddleware`; implemented, see L8). Unknown JSON properties are ignored. "CSRF" means the `X-Requested-With: fs-dashboard` header is required.

| Method & route | Auth | CSRF | Rate-limit policy | Request | Success |
|---|---|---|---|---|---|
| POST `/api/auth/register` | anonymous | yes | `auth-register` | `{ email, password }` | 201, Location `/api/me`, body `AuthenticatedResponse` (`mfaEnrollmentRequired: true`), sets cookie (pre-enrollment session); a presented old cookie's session is revoked (`logout`) |
| POST `/api/auth/login` | anonymous | yes | `auth-login` | `{ email, password }` | 200 `AuthenticatedResponse` + cookie (only for a not-yet-enrolled user, `mfaEnrollmentRequired: true`), **or** 200 `MfaRequiredResponse` (no cookie); a presented old cookie's session is revoked (`logout`) when a new session is issued |
| POST `/api/auth/login/mfa` | anonymous (mfaToken) | yes | `auth-mfa` | `{ mfaToken, code?, recoveryCode? }`, exactly one of code/recoveryCode | 200 `AuthenticatedResponse` + cookie |
| POST `/api/auth/token/refresh` | anonymous at the bearer level; authenticated by the refresh cookie in the handler | yes | `auth-refresh` | empty | 200 `AuthenticatedResponse` + rotated cookie |
| POST `/api/auth/logout` | anonymous at the bearer level; cookie, plus bearer `sid` only if no usable cookie or same user (L-d) | yes | `auth-refresh` | empty | 204, cookie cleared |
| POST `/api/auth/logout-all` | bearer (`Parent`) | no (bearer only, sets no cookie except clearing) | `auth-refresh` | empty | 204, cookie cleared |
| POST `/api/auth/mfa/totp/setup` | bearer (`Parent`) | no (bearer only) | `auth-mfa` | `{ currentPassword }` | 200 `{ secret, otpauthUri, expiresAt }` |
| POST `/api/auth/mfa/totp/confirm` | bearer (`Parent`) + live `sid` | yes | `auth-mfa` | `{ code }` | 200 `AuthenticatedResponse` + `recoveryCodes[]` + new session cookie |
| POST `/api/auth/mfa/recovery-codes/regenerate` | bearer (`ParentMfa`) + live `sid` | no (bearer only) | `auth-mfa` | `{ code }` (current TOTP) | 200 `{ recoveryCodes[] }` |
| GET `/api/me` | bearer (`Parent`) | no | default | none | 200 `MeResponse` |

Response shapes:
- `AuthenticatedResponse`: `{ status: "authenticated", accessToken, tokenType: "Bearer", expiresIn (s), accessTokenExpiresAt (ISO-8601 UTC), mfaSatisfied: bool, mfaEnrollmentRequired: bool, userId: Guid }`. The refresh token is never in the body.
  - Revision (S-UID, ADR-0008 section 8): `userId` (the account's id, lower-case "D" string, equal to the token `sub`) was added to `AuthenticatedResponse` and to the `confirm` response. Additive. `MfaRequiredResponse` has none (no identity before the second factor) and no `sessionId` is exposed. It is not logged.
- `MfaRequiredResponse`: `{ status: "mfa_required", mfaToken, mfaTokenExpiresAt, methods: ["totp", "recovery_code"] }`.
- `MeResponse`: `{ userId, email, family: { id, role }, mfa: { enabled, enabledAt?, recoveryCodesRemaining }, mfaEnrollmentRequired }`.

### Authorization policies (public contract for other modules)
- `AuthPolicies.Parent`: authenticated, has `sub`, `sid`, `fid`, and a known `family_role`.
- `AuthPolicies.ParentMfa`: `Parent` + `amr` contains `mfa`.
- **`FallbackPolicy = ParentMfa` and `DefaultPolicy = ParentMfa` (C1).** The fallback covers endpoints with no authorization metadata. The default covers endpoints that carry authorization metadata without a policy name: bare `[Authorize]`, `RequireAuthorization()` with no arguments, and `[Authorize(Roles/AuthenticationSchemes=...)]` without a policy. Pinning both means every new endpoint in any module, Minimal API or controller, is MFA-protected unless it opts out explicitly. A test asserts that both options resolve to the `ParentMfa` requirements.
- **Accepted (S5 review)**: because the fallback policy also applies where no endpoint matched, an anonymous request to an unknown route, or with a wrong method (405) or content type (415), gets the bare 401 instead of 404/405/415. This hides the route surface from anonymous callers and is accepted.
- The **only** endpoints that opt out:
  - `AllowAnonymous`: `register`, `login`, `login/mfa`, `token/refresh`, `logout` (the last two authenticate by cookie in the handler), and `/health`.
  - `Parent` (pre-enrollment allow-list, ADR-0002): `GET /api/me`, `mfa/totp/setup`, `mfa/totp/confirm`, `logout-all`.
- **Endpoint-enumeration test (normative, C1; S4, runs in every later slice):** iterate every `RouteEndpoint` in `EndpointDataSource`, which includes Minimal API and `MapControllers` endpoints alike, and compute the **effective** policy the way the authorization middleware does: if the endpoint metadata contains `IAllowAnonymous`, it is anonymous; otherwise `AuthorizationPolicy.CombineAsync(IAuthorizationPolicyProvider, IAuthorizeData metadata, AuthorizationPolicy metadata)`, and if that returns null, `FallbackPolicy`. Assertions, matched on HTTP method + route pattern:
  1. Anonymous endpoints are exactly a subset of the `AllowAnonymous` list above.
  2. Every endpoint whose effective policy lacks the `amr`-contains-`mfa` requirement is on the `Parent` allow-list or the anonymous list.
  3. Every `Parent` allow-listed endpoint that is mapped has an effective policy containing all `Parent` requirements (it is not anonymous).
  4. Checks are on **requirements, not policy names**, so a custom policy or a bare `[Authorize]` passes only if it carries the MFA requirement. A bare `[Authorize]` counts as `ParentMfa` only because `DefaultPolicy` is pinned.
  Allow-listed endpoints that are not yet mapped (later slices) are not a failure; each later slice asserts its own endpoints exist. The test-only probe endpoint (ADR-0003) is excluded by route.
- `ICurrentParent` (scoped, built from claims): `UserId`, `FamilyId`, `FamilyRole` (entity value, mapped as above; fails closed on unknown values), `SessionId`, `MfaSatisfied`. Other modules take family scope **only** from here, never from route/body (ADR-0004).

### Error model
RFC 9457 ProblemDetails via `AddProblemDetails`. Every problem has a `type` of the form `https://familysafety.local/problems/<code>` (placeholder host, to be replaced once a domain exists; clients key on `code`), plus extension members `code` (stable snake_case) and `traceId`. Validation errors use `ValidationProblemDetails` with an `errors` map keyed by field. Exception details are never returned outside Development.

| HTTP | code | When |
|---|---|---|
| 400 | `validation_failed` | Malformed email, password policy failure (errors list Identity error **codes**, e.g. `PasswordTooShort`, not descriptions containing user input), both/neither of code/recoveryCode |
| 401 | `invalid_credentials` | Unknown email, wrong password, password over the maximum length, or contention (`contended`, fail closed) — identical response and similar timing; also wrong `currentPassword` on `mfa/totp/setup` |
| 423 | `account_locked` | Lockout active (judged under the row lock) on a password- or code-verifying endpoint: `login`, `login/mfa`, `mfa/totp/setup`, `mfa/totp/confirm`, `mfa/recovery-codes/regenerate`. **Never on refresh** (X2). Includes `retryAfter` seconds |
| 401 | `invalid_mfa_code` | Wrong TOTP/recovery code; includes `attemptsRemaining` for the challenge; also contention on MFA endpoints (`attemptsRemaining` unchanged) |
| 401 | `mfa_challenge_expired` | mfaToken unknown, malformed (`OpaqueToken.TryHash` fails), expired, consumed, superseded by the outstanding-challenge cap, or attempt cap hit; also a recovery code presented for a user without `TwoFactorEnabled` |
| 401 | `invalid_refresh_token` | Refresh cookie missing, malformed (`OpaqueToken.TryHash` fails), or unknown — including every token of a deleted user (cascade) |
| 401 | `refresh_token_superseded` / `refresh_token_reused` / `session_expired` | Refresh flow, see above (superseded also for the loser of a concurrent consume, at any grace setting; `session_expired` also covers the H2 membership/MFA checks, and `mfa/totp/confirm` and `mfa/recovery-codes/regenerate` when the caller's `sid` is revoked or expired) |
| 401 | (no body, `WWW-Authenticate`) | Missing/invalid bearer (including every H3 rejection and an unknown `family_role`); also anonymous requests to unknown routes / 405 / 415 (accepted) |
| 403 | `mfa_required` | Valid token without `mfa` hitting a `ParentMfa` endpoint (custom `IAuthorizationMiddlewareResultHandler`) |
| 403 | `csrf_header_missing` | CSRF-marked endpoint without the exact `X-Requested-With` value |
| 409 | `email_already_registered` | Register with existing email (also on unique-index race, Postgres 23505) |
| 409 | `mfa_already_enabled` | TOTP setup **or confirm** when MFA is already enabled (including a parallel confirm that lost the race) |
| 409 | `mfa_setup_not_started` / `mfa_setup_expired` | Confirm without a valid pending secret |
| 413 | `payload_too_large` | Request body on `/api/auth/*` over 8 KB (declared `Content-Length` or bounded read of a chunked body); no JSON parsed, no input echoed, no state change, no `Set-Cookie` |
| 429 | `rate_limited` | Rate limiter rejection; `Retry-After` header |

**Contention on code-verifying endpoints**: see ADR-0002 ("Attempt guard rule"). Never 500, never a success; audit reason `contended`.

**Precedence (C2, normative)**: rate limiting (429) is evaluated first, then the body cap (413), then CSRF (403 `csrf_header_missing`). The pipeline order is `UseRateLimiter` → `UseRequestBodyLimitFor` → `UseAuthentication` / `UseAuthorization` → endpoint filters (CSRF) → handler. Oversized requests therefore still consume the client's rate-limit budget, and on bearer endpoints the bearer 401 and the 403 `mfa_required` sit between 413 and the CSRF check. Tests that target a later stage must stay clear of the earlier ones: CSRF tests (M4) send small bodies, and 413 tests run under a limit they do not exhaust.

### Rate limiting and client address (normative, M1)
Built-in `Microsoft.AspNetCore.RateLimiting`, in-memory, single instance. All limits are configurable under `Auth:RateLimits` so tests can lower them.

**Client address resolution** (one implementation, used by the rate limiter and by audit/session IP when recording is enabled):
- `UseForwardedHeaders` runs first in the pipeline with `ForwardedHeaders = XForwardedFor | XForwardedProto`, `ForwardLimit = 1`, and the default `KnownProxies`/`KnownNetworks` **cleared**. Only entries from `Network:ForwardedHeaders:KnownProxies` (IPs) and `Network:ForwardedHeaders:KnownNetworks` (CIDR) are trusted. An `X-Forwarded-For` from any other source is ignored, and `RemoteIpAddress` stays the socket peer.
- `Network:ForwardedHeaders:Mode` = `Direct` (no proxy, ignore all forwarded headers) | `TrustedProxies` (requires at least one entry). Outside Development/Testing, **startup fails if `Mode` is not set explicitly**. This is the hard deployment gate: no environment can start with an accidental "trust nobody behind a proxy" (all users share one partition) or "trust everyone" (spoofable) setup.
- **Partition key**: take the resolved `RemoteIpAddress`; if it is IPv4-mapped IPv6, `MapToIPv4()`. IPv4 → the full /32 address. IPv6 → the /64 prefix (one end-user allocation; a single host can rotate through 2^64 addresses). A null address goes into one shared `unknown` partition. The key function is pure and unit-tested.
- The audit and session IP (when `Audit:RecordClientInfo = true`) use the same resolved address, never a raw header.

| Policy | Default | Endpoints |
|---|---|---|
| `auth-register` | 5 / hour / partition | register |
| `auth-login` | 10 / minute / partition (sliding window) | login |
| `auth-mfa` | 10 / minute / partition; plus 5 attempts per mfaToken (ADR-0002) | login/mfa, setup, confirm, regenerate |
| `auth-refresh` | 30 / minute / partition | token/refresh, logout, logout-all |

Per-account brute force is covered by `AccountAttemptGuard` lockout in Phase 1 (see M2 for the pre-production per-email limiter). Per-partition limits do not bound the **global** number of concurrent password attempts; see the pool-exhaustion gate. Moving to multiple instances requires a distributed limiter (record a new ADR when it happens).

### Account enumeration (linked decision)
Without an email channel, registration cannot be made enumeration-proof. Phase 1 accepts that `register` reveals existing emails (409), mitigated by the `auth-register` limit. Because of this, login also returns a distinct `account_locked`. Login never distinguishes unknown email from wrong password in its response body or status; contention also answers 401 `invalid_credentials`, not 423.
- **Accepted residual (S4 review): timing/contention signal.** The known-account path costs more DB round trips than the unknown path (transaction, `set_config`, `FOR UPDATE`, reload, counter update), and a known account under a guessing burst queues on its row lock. Response time can therefore distinguish known from unknown emails. Accepted alongside the register 409 and login 423 enumeration, which already reveal account existence more cheaply. Revisit together with those when email verification lands.
Open item (non-blocking): email provider, email verification, and password reset timeline. Once email exists, switch registration to "202 check your inbox" and revisit `account_locked` and the timing signal.
- **Accepted risk until email verification exists (c)**: anyone can register an email address they do not own and enroll their own TOTP on it. The real owner then gets 409 `email_already_registered` and cannot recover the account, because there is no proof-of-ownership channel. Phase 1 handles this only through the manual support process (ADR-0002, out-of-band verification, then deletion or reset of the squatted account). Email verification before the account becomes usable closes it, and it is part of this open item.

### Audit events (written through `IAuditLog`, ADR-0004)
`auth.registered`, `auth.login.succeeded`, `auth.login.failed` (reason: `bad_password` | `unknown_account` | `locked` | `contended` | `password_too_long`, never the submitted email), `auth.lockout.started` (exactly once per lockout, `retryAfterSeconds`), `auth.mfa.challenge.succeeded`, `auth.mfa.challenge.failed`, `auth.mfa.recovery_code.used`, `auth.mfa.totp.enrolled`, `auth.mfa.recovery_codes.regenerated`, `auth.mfa.reset`, `auth.refresh.superseded` (severity info), `auth.refresh.reuse_detected` (severity warning), `auth.session.revoked` (reason), `auth.sessions.revoked_all` (reason, count; logout-all writes it only when the count is > 0, credential-change triggers always write it). Routine successful refreshes are **not** audited (volume). Successful state changes, and failures decided under the row lock (`bad_password`, `locked`, `auth.lockout.started`), are written in the same transaction as the counter change. Failures decided without the lock (`unknown_account`, `password_too_long`) and after a rolled-back scope (`contended`) are saved on their own. MFA events carry `FamilyId` and `Data.step` (ADR-0004, pre-production item).
- Reason semantics: `bad_password` = known account, wrong password, counted; `unknown_account` = invalid or unknown email, not counted; `locked` = already locked under the lock, not counted; `contended` = lock not granted in time on any statement of the attempt, or credential changed twice during the attempt; not counted, fail closed; `password_too_long` = known account, password over `PasswordPolicy.MaxLength`, not counted.
- **`ActorUserId` semantics (S5 review)**: on anonymous events (`auth.login.failed`, `auth.lockout.started`, `auth.refresh.superseded`, `auth.refresh.reuse_detected`, and revocations they cause), `ActorUserId` is the **subject** user (the account the attempt or token belongs to), not proof that the parent performed the action; `ActorType` (`anonymous`/`system`/`operator`) says who acted. Brief 07 access history must render these as "attempt on your account" / "session ended by the system" / "support action on your account", never as the parent's own action.
- **Deleted users (S5 review, binds M8)**: sessions cascade-delete with the user, so deleting a user writes no `auth.session.revoked` rows by itself. The M8 account-deletion design must write an explicit session-termination audit (e.g. `auth.sessions.revoked_all` with reason `user_deleted`, or an equivalent account-deletion event carrying the session count) in the same transaction as the delete.

### Logging rules
- Never log: passwords, access/refresh/mfa tokens, token hashes, TOTP secrets, TOTP codes, recovery codes, `Authorization`/`Cookie`/`Set-Cookie` headers, request or response bodies of `/api/auth/*`, email addresses, IP addresses. Log `userId`/`sessionId` Guids and outcome codes instead.
- Identity `IdentityError.Description` can echo the email ("User name 'x' is already taken"). Log or return only `IdentityError.Code`.
- `EnableSensitiveDataLogging` stays off in every environment. No `HttpLogging` of bodies or headers. Npgsql `Include Error Detail` stays off (it would log emails from unique violations; startup guard in L1).
- Use `LoggerMessage` source-generated methods with fixed EventIds for auth outcomes (reviewable, greppable). Outcome log lines for transactional changes (revocations, lockout started) are written after the commit.
- A test asserts that captured logs from a full register → enroll → login → MFA → refresh run contain none of the issued secrets.
- When SignalR is added, browsers send the access token as the `access_token` query parameter on WebSocket connects. Request-path logging and proxy logs must redact it (L9).

### Acceptance criteria (tests that must exist before the slice that owns them is done)
H1 (S4):
- Login with an MFA-enabled user (seeded with `TwoFactorEnabled = true` and a protected secret) returns 200 `MfaRequiredResponse`, no cookie, never 500.
- A correct password for an MFA user does not reset a non-zero access-failed count. Full authentication of a pre-enrollment user does. A successful `login/mfa` does (S7).
- Wrong password increments the count; the 10th failure returns 423 and writes `auth.lockout.started`; a correct password during lockout returns 423.
- **Parallel burst**: 20 parallel wrong passwords on one account give no 500, exactly 9 × 401 and 11 × 423, exactly one `auth.lockout.started`, 9 `bad_password` and 10 `locked` audits, and the account is locked.
- A correct login during a parallel guessing burst never returns 500.
- **Contention**: with another transaction holding the user row lock and a short `RowLockTimeout`, a correct-password login returns 401 `invalid_credentials`, sets no cookie, creates no session, and audits `contended`. A `55P03` from a later statement of the attempt also maps to `contended`.
- **Credential snapshot**: a credential change between verification and lock leads to one re-verify; a second change fails closed as `contended`.
- `RowLockTimeout` outside 1 ms .. 30 s fails startup; `LockoutEnabled = false` users are still counted and locked (warning logged).
- Exactly one hash verification per attempt for unknown email, malformed email, and wrong password (absent a credential change); the dummy hash uses the injected hasher.
- A password longer than 128 characters for a known account returns 401 `invalid_credentials` and does not change the counter (audit `password_too_long`).
- **Fake clock**: with `FakeTimeProvider` injected, a locked account returns 423 until the clock passes `LockoutEnd` (15 min), then a correct password succeeds.
- Unknown email and wrong password produce byte-identical problem bodies apart from `traceId`.
- `SignInManager<ParentUser>` is not resolvable from the service provider.
- **Architecture test**: no type outside `Modules/Identity/Lockout/` references `IsLockedOutAsync`, `AccessFailedAsync`, `ResetAccessFailedCountAsync`, or `SetLockoutEndDateAsync` (ADR-0003).

H2 (S5):
- Refresh after the membership row is deleted, or after its `FamilyId` changes, returns 401 `session_expired` and revokes the session (`membership_changed`).
- Refresh after the user row is deleted returns 401 `invalid_refresh_token` (sessions and tokens cascade-deleted).
- **Refresh while the account is locked out succeeds** (200, rotated cookie, session not revoked): refresh applies no lockout (X2). A login attempt in the same lockout window still returns 423.
- **Refresh while another transaction holds the user row lock succeeds** (refresh never takes the lock).
- Refresh issues an access token carrying the current `family_role`.
- A malformed refresh cookie gives 401 `invalid_refresh_token` on refresh and 204 on logout, never 500; `OpaqueToken.TryHash` never throws on any input (unit).
- Of two concurrent refreshes of one token, one rotates and the other gets `refresh_token_superseded` (no revoke, no `Set-Cookie`), whatever the elapsed time, also with `RotationGracePeriod = 0`.
- `RotationGracePeriod` outside 0 .. 60 s fails startup.
- `RevokeAllSessions` called inside an open transaction does not start a nested transaction, and its writes (and audit) roll back with that transaction.
- Revoke-all on credential change: the service operation used for manual MFA reset (S7) revokes every session of the user; refresh on each returns 401.
- Logout (L-d): the cookie's session is revoked; the bearer-`sid` session is revoked too only when there is no usable cookie or both belong to the same user; a bearer of user B never revokes user A's cookie session. Logout-all uses the `auth-refresh` bucket and writes no `auth.sessions.revoked_all` when nothing was revoked. Login/register revoke the presented cookie's session with reason `logout`.

H3 (S4):
- 401 for: `alg: none`; HS256 signed with a wrong key; a valid signature with another algorithm (HS512); wrong `iss`; wrong `aud`; expired beyond the 30 s skew; missing `exp`; unknown `kid`; missing `kid`.
- Inbound claim names are not remapped (`sub` is readable as `sub`).
- Options validation fails startup for: secret < 32 bytes, non-base64 secret, low-distinct-byte secret, duplicate `KeyId`, zero or two active keys, the test key outside `Testing`.

Policies (S4, C1 and (b)):
- `AuthorizationOptions.DefaultPolicy` and `FallbackPolicy` both carry the `ParentMfa` requirements.
- The endpoint-enumeration test above passes, and a deliberately added test-only endpoint with bare `[Authorize]` / `RequireAuthorization()` resolves to `ParentMfa` (covered by unit-level policy combination, not left mapped in the host).
- A validly signed token with `family_role` missing, `admin`, or `Owner` (wrong case) gets 401. Unit: the entity↔claim mapping round-trips `Owner`/`CoParent`, and the issuer throws for an unmapped value.

M1 (S4):
- Unit: partition keys for IPv4 /32, two IPv6 addresses in the same /64 (equal), different /64 (different), and `::ffff:a.b.c.d` (equal to `a.b.c.d`).
- Integration: a spoofed `X-Forwarded-For` from an unlisted remote is ignored (rate-limit partition and, when enabled, audit IP use the socket peer); a forwarded header from a listed proxy is honoured; with two hops in the header only the last is used.
- Startup fails in Production when `Network:ForwardedHeaders:Mode` is not set, or `TrustedProxies` has no entries.

M3 (S5):
- A refresh with a token consumed within the grace window returns 401 `refresh_token_superseded`, no `Set-Cookie`, no access token, leaves the session active, and writes `auth.refresh.superseded` with severity `info`. Boundary: timestamps are stored with microsecond precision, so the boundary is tested at `15 s − 1 ms` (superseded) and `16 s` (reuse), not at exactly 15 s.

M4 (S4; `login/mfa` in S7, `confirm` in S6, `refresh`/`logout` in S5):
- Each of the six CSRF-marked endpoints without the header, or with a wrong value, returns 403 `csrf_header_missing`, sends no `Set-Cookie`, and changes no state (for example, register creates no user). These tests send **small bodies** (well under 8 KB), so the 413 cap never masks the CSRF result.
- CORS preflight from an allow-listed origin succeeds with `Access-Control-Allow-Credentials: true` and that exact origin; from any other origin there is no `Access-Control-Allow-Origin`. Options validation rejects `*` and origins with a path.

Body cap (C2, implemented):
- Over-cap declared `Content-Length` and over-cap chunked bodies on `/api/auth/*` return 413 `payload_too_large`, `no-store`, no echo of input. A CSRF-less oversized request returns 413, not 403 (precedence).

### Pre-production gates (must be closed before any production release; tracked in `auth-slice-plan.md`)
- **M1** forwarded-headers configuration for the real topology (the startup guard enforces that it is set; the values must be reviewed).
- **M2** per-email-hash login limiter (partition by HMAC-SHA-256 of the normalized email with a server key, e.g. 5/min) and escalating lockouts (e.g. 15 min → 1 h → 24 h on repeated lockouts within a window), so distributed guessing is capped per account. Escalating lockouts apply to password and MFA-code attempts only (X2): they never block refresh, so they cannot log out a signed-in parent. **Accepted residual until then (S4 review): lockout DoS.** Anyone who knows an email can lock it for 15 minutes with 10 guesses, repeatedly; a signed-in parent stays signed in (X2), but new logins are blocked. The M2 design must weigh escalation against this. **Scope (S6/S7 review, normative for the M2 design):**
  - **Escalation must explicitly count `login/mfa`, `mfa/totp/confirm`, and `mfa/recovery-codes/regenerate` failures** (all TOTP and recovery-code failures that feed the shared account counter), not only password failures. A lockout started by an MFA step escalates exactly like one started by a password step. The per-email limiter covers the same endpoints (`login`, `login/mfa`, setup, confirm, regenerate), not only `login`.
  - **A parent-visible signal for "password correct, second factor failing"** is required: for example a notice on the next successful login and in the brief 07 access history ("N failed second-factor attempts since your last sign-in", from `auth.mfa.challenge.failed` and `auth.lockout.started` with `step`), and a notification once an email channel exists. Without it a parent never learns that someone knows the password and is guessing codes.
  - **Rationale for the numbers.** The 10 failures / 15 min lockout alone leaves a slow, indefinite guessing channel against TOTP. A 6-digit code with a ±1-step window has 3 valid values out of 10^6, so each guess succeeds with probability about 3 × 10^-6. At about 10 guesses per 15 minutes, continuously, that is about 960 guesses a day and about 28,800 a month, giving roughly 8% success per month (1 − (1 − 3 × 10^-6)^28,800), and it keeps accumulating. This presumes the attacker knows the password and spreads guesses across new challenges (each needs a password success; the 5-attempt challenge cap and the 3-challenge cap do not bound the monthly total). Escalating lockouts (15 min → 1 h → 24 h) cut the rate by one to two orders of magnitude, and the visible signal gives the parent a chance to react.
- **M6** larger breached-password corpus (e.g. top 100k–1M from the Pwned Passwords set, shipped offline) and rejection of repeated/sequential patterns (`aaaaaaaaaaaa`, `123456789012`, keyboard runs).
- **M8 (ADR-0004)** account deletion must audit the termination of the cascade-deleted sessions (see "Audit events").
- **L4** `UseHsts` outside Development (max-age ≥ 1 year once verified), `AllowedHosts` set to the exact host names (never `*`).
- **L6** email normalization: trim, reject non-ASCII local parts, IDN domains accepted only in ASCII (A-label/punycode) form, and a single normalizer used for uniqueness and lookup (prevents homoglyph and Unicode-normalization duplicates).
- **L8** request-body half: **DONE** (8 KB cap on `/api/auth/*`, `RequestBodyLimitMiddleware`, 413 `payload_too_large`). Still open (scheduled in S8): cap active sessions per user (e.g. 10; revoke the oldest with `session_cap`). Login/register already revoke the presented cookie's session (S5). **Why it matters beyond hygiene:** revoke-all on credential-change triggers writes one `auth.session.revoked` row per session while holding the user row lock, so an unbounded session count makes the audit volume and the lock hold time unbounded too.
- **L9** redact `access_token` from logged request paths and query strings before SignalR (or any query-string token) ships.
- **Pool exhaustion (S4 review, by S8)**: every queued attempt on a locked row holds a pooled connection for up to `RowLockTimeout` (now 2 s). Hash-before-lock keeps the expensive step off the connection, which mitigates but does not bound it. Still required: a **global** concurrency limiter on `auth-login` **and `auth-mfa`** and an explicit `Maximum Pool Size` in the connection string sized above that limit plus the app's other needs; re-check `RowLockTimeout` against measured attempt latency.
- **Testing environment switch (S4 review, by S8)**: startup must refuse `Testing` unless the host is test-hosted (a marker only the test factory can set).
- **Token type (L-e, before the device-credential ADR)**: separate audience/key for device tokens, or a required token-type claim (see "Access token").
- Closed in S5 (were S8 gates): commit-time / any-statement `55P03` maps to `contended`; `LockoutEnabled = false` cannot weaken lockout (ignored, warning logged).
- Related gates in ADR-0002 (M5, Data Protection key-at-rest protection and key-ring backup, alerting on error log event 1037, MFA reset operator gate, `FamilyId`/`step` on MFA audit events) and ADR-0004 (M7, M8, L1, L2, L3).

## Consequences

- We own security-critical code (session store, rotation, MFA challenge, per-account attempt guard). It must pass security-privacy-reviewer before it is called done, and the API tests in brief 09 must cover it.
- Credential attempts on one account are serialized by a row lock. Parallel guesses are all counted and the lockout starts exactly once; the cost is queueing (and, under a burst, fail-closed 401 `contended`) on that one account, plus extra DB round trips per known-account attempt.
- Revocation is effective within 10 minutes for access tokens (accepted) and immediate for refresh tokens. Membership and MFA-state changes must revoke sessions at the writer (Revocation rules); the H2 re-read at refresh is defence in depth.
- Every refresh costs two extra indexed reads (user, membership). Acceptable at the refresh rate (one per ~10 min per active tab group). Refresh takes no row lock, so it is unaffected by a guessing burst.
- A lost refresh response followed by a retry after the grace window looks like reuse and logs the user out. This is safe and accepted.
- Lockout never touches live sessions or refresh (X2). An attacker who knows a victim's email can block new password logins, setup, and confirm for the lockout period (15 min now, longer once the M2 escalation lands), but a signed-in parent stays signed in. Conversely, lockout does not stop a stolen refresh token; that is what revocation and reuse detection are for.
- Until M2 lands, a patient attacker who knows the password can guess TOTP codes at the lockout rate, about 8% success per month (see M2). Accepted for development, a pre-production gate.
- Accepted residuals: known/unknown timing signal (with register 409 and login 423), lockout DoS (M2), slow TOTP guessing (M2), pool exhaustion (S8), the `Testing` environment switch (S8), device-token separation (L-e), 10-minute access-token validity after revocation, anonymous 401 on unknown routes/405/415.
- In-memory rate limiting and a single instance are acceptable now. Scaling out needs a follow-up ADR. The row lock is a database lock, so it keeps working across instances.
- The cookie-based refresh ties the dashboard and API to the same site; same origin is recommended.
- Until email verification exists, an email can be squatted (registered and MFA-enrolled by someone who does not own it). Accepted for Phase 1; manual support only.

## Alternatives (summary)
- `MapIdentityApi`: rejected (opaque tokens, no reuse detection, plaintext recovery codes).
- `SignInManager.CheckPasswordSignInAsync`: rejected after review (H1). It depends on a `TwoFactorRememberMe` cookie scheme this host does not have.
- `UserManager.IsLockedOutAsync` / `AccessFailedAsync` / `ResetAccessFailedCountAsync` (the original H1 steps): rejected in the S4 review. Read-modify-write without a lock loses increments under parallel guesses and races on the concurrency stamp (500).
- Optimistic concurrency with retry on the concurrency stamp instead of a row lock: rejected. Retries under a burst are unbounded or must give up, and giving up either drops a counted failure or needs the same fail-closed path anyway.
- `SERIALIZABLE` isolation for the attempt: rejected. Serialization failures need retry loops; one row lock is narrower.
- In-process per-user `SemaphoreSlim`: rejected. Does not survive multiple instances and does not protect against other writers of the row.
- Security-stamp / MFA-epoch comparison on refresh instead of (or in addition to) explicit revocation at the writer: deferred; explicit revocation is simpler to test. Kept as the defence-in-depth option for the non-atomic H2 re-read.
- Logout revoking both the cookie and bearer sessions unconditionally: narrowed in review (L-d), because a stale or foreign bearer could end another user's cookie session on a shared browser.
- Lockout on refresh (423, keep session): rejected in the re-review (X2).
- External IdP / OpenIddict: deferred; revisit for SSO, third-party clients, or if the maintenance cost of owned auth code grows.
- Refresh token in the response body (localStorage): rejected for the SPA because of XSS exposure. Reconsider only for a future native parent client.
- RS256/ES256: deferred until a second verifier exists.

## What would change this decision
A requirement for SSO or social login, a second token verifier (e.g. a separate realtime service), multi-instance deployment, a sibling-subdomain topology with untrusted subdomains, or a further security review finding against owned token code. For the attempt guard specifically: measured connection-pool pressure that the S8 limiter cannot contain (then move counting to a dedicated attempts table or a per-email limiter in front). For revocation: a membership/role writer that cannot revoke in its own transaction (then build the session epoch check).

## Review log
- 2026-11-27: Proposed by solution-architect.
- 2026-11-27: security-privacy-reviewer findings incorporated. Required before S4: H1 (password step on `UserManager`, no `SignInManager`), H2 (membership/user re-read on refresh, revoke-all on credential change), H3 (pinned JWT validation, key strength), M1 (client address and forwarded headers), M3 (superseded audit), M4 (CSRF header on all cookie endpoints, strict CORS, topology note, CSP dependency). Pre-production: M2, M6, L4, L6, L8, L9. Added `family_role` claim (needed for H2 role re-read) and the pre-enrollment session lifetime (ADR-0002).
- 2026-11-27: User decisions applied: MFA mandatory at registration (ADR-0002); `Audit:RecordClientInfo = false` by default (ADR-0004). Status set to Accepted.
- 2026-11-27: Security re-review fixes. C1: `DefaultPolicy` pinned to `ParentMfa` next to `FallbackPolicy`; endpoint-enumeration test defined on the effective policy (including `MapControllers` endpoints) and on requirements, with exact anonymous and `Parent` lists (`token/refresh` and `logout` are anonymous at the bearer level). C2: 413 `payload_too_large` added to the error table; precedence 429 → 413 → CSRF 403 recorded; L8 body half marked done; M4 tests use small bodies. X2: refresh applies no lockout (423 removed from refresh; H2 test inverted); lockout scope limited to password/code-verifying endpoints; M2 note added. X3: 423 row covers setup and confirm. Also: confirm requires a live `sid` (401 `session_expired`) and returns 409 `mfa_already_enabled`; explicit `family_role` ↔ entity mapping that fails closed; email-squatting risk added to the email-verification open item.
- 2026-11-27: S4 reviews (committed 6c981db). H1 password step rewritten around `AccountAttemptGuard`/`AccountAttemptScope`: per-user transaction, `SELECT ... FOR UPDATE`, reload, atomic counter update, lockout judged on the injected `TimeProvider`, 10 failures / 15 min, reset only at full authentication in the same commit as the session, 401 `contended` fail-closed on lock timeout, already-locked under the lock → 423 without increment or a second `auth.lockout.started`. Identity lockout methods banned outside `Modules/Identity/Lockout/` (architecture test). Audit reasons `contended` and `password_too_long` added. Accepted residuals recorded (timing signal, lockout DoS); S8 gates and L-e added.
- 2026-11-27: S5 reviews (three) and S4 follow-ups reconciled with the code (461 tests). Guard: `RowLockTimeout` default 2 s, validated 1 ms .. 30 s; `BeginAsync` takes a `CredentialSnapshot`; snapshot re-check with one re-verify (max 2 rounds) then `contended`; `55P03` on any statement → `contended`; `LockoutEnabled = false` ignored with a warning (two S8 gates closed). Refresh: malformed cookie → `invalid_refresh_token` / logout 204 (QA D1); deleted user → `invalid_refresh_token` via cascade, `user_invalid` unreachable, M8 must audit session termination; race loser always superseded; single conditional consume; slide guarded by `RevokedAt IS NULL`; reuse/H2 revokes not cancellable; `RotationGracePeriod` 0 .. 60 s. New "Revocation rules" (L-c); `SessionRevocation` joins the ambient transaction, logs after commit; logout-all rate-limited and silent when nothing was revoked; login/register revoke the presented cookie's session. `ActorUserId` = subject on anonymous events (brief 07). Accepted: 10-minute access tokens after revocation, anonymous 401 on unknown route/405/415, grace boundary tested at 15 s − 1 ms / 16 s. Test keys admitted only in `Testing`.
- 2026-11-27: S5 committed (2a4e194, 534 tests). Implemented details made normative: race loser superseded also with `RotationGracePeriod = 0`; logout-all on the `auth-refresh` bucket and silent when nothing was revoked, credential-change triggers always audit; `AccountAttemptScope.ExecuteAsync` maps `55P03` to `AccountAttemptContendedException` and is mandatory for all in-scope DB work (S6/S7 revoke-all included); logout narrowed (L-d: bearer-`sid` session revoked only with no usable cookie or same user); presented-cookie revocation on login/register uses reason `logout`; `OpaqueToken.TryHash` (base64url alphabet validated, never throws) is the only parser for presented opaque tokens, including the S7 `mfaToken`.
- 2026-12-01: S6/S7 reviews. M2 made explicit: escalating lockout and the per-email limiter count `login/mfa`, confirm, and regenerate failures, plus a parent-visible "password correct, second factor failing" signal (rationale: about 10 guesses per 15 min indefinitely gives roughly 8% success per month). Credential-change revoke-all writes `revoked_all` (also with 0) plus one `auth.session.revoked` per session; password change/reset also kills outstanding MFA challenges in the same commit. Regenerate requires a live `sid` (endpoints table, error table, revocation-rules exception). `mfa_challenge_expired` also covers a recovery code for a user without `TwoFactorEnabled`. L8 session cap rationale added (revoke-all audit volume and lock hold time; scheduled in S8). G-pool explicitly covers `auth-mfa`. `ActorType` gains `operator` (ADR-0004).
