# ADR-0001: Parent authentication, JWT access tokens, and refresh-token rotation

- Status: **Accepted** (2026-11-27), with conditions: the "Required before S4" sections below are normative, and the "Pre-production gates" must be closed before any production release.
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted after security-privacy review), 2026-11-27 (security re-review fixes)
- Deciders: solution-architect, user (MFA at registration, client-info default off), security-privacy-reviewer (findings H1–H3, M1–M8, L1–L9; re-review C1–C3, X1–X3)
- Related: briefs 00 (MVP: "parent can securely create an account"), 06 (short-lived tokens, refresh rotation, rate limits, audit), 07 (dashboard, CSP), 08 (parent MFA, RBAC, audit trail, legal review), 09 (API tests: authn, authz, validation, rate limiting); ADR-0002 (MFA), ADR-0003 (tests), ADR-0004 (persistence conventions, family scoping, audit); `docs/decisions/auth-slice-plan.md`

## Context

Phase 1 needs parent registration (email + password), login, short-lived access tokens, refresh-token rotation with reuse detection, logout/revoke, and a minimal Family so later modules can scope every query to a family. The only parent client is the Angular dashboard (brief 07). The Android app is the child agent and will use device credentials (separate ADR, out of scope here).

Constraints:
- Stack default (CLAUDE.md): ASP.NET Identity + own JWT with refresh rotation + TOTP MFA. Packages already installed: Identity.EntityFrameworkCore, JwtBearer, Npgsql, Otp.NET.
- No tokens, secrets, or PII in logs (CLAUDE.md rule 6).
- Single-instance modular monolith; no Redis until measured need (brief 06).
- MFA is mandatory at registration (user decision, ADR-0002).

## Options considered

1. **`MapIdentityApi` (built-in Identity endpoints).** Very little code. But it issues opaque, Data-Protection-based bearer tokens instead of JWTs. Its refresh tokens are not stored server-side, so there is no reuse detection and no per-session revocation. It stores recovery codes in plain text, and its contract is hard to extend (family creation, audit). Rejected.
2. **Identity core (user store, hasher, lockout) + own JWT issuer + own server-side session/refresh store.** Reuses well-reviewed password hashing and lockout, and gives us full control of tokens, sessions, audit, and the contract. Moderate code.
3. **External IdP (Keycloak, Entra External ID, OpenIddict server).** Strongest standards story. But it adds a deployable or vendor contract (cross-border processing, brief 08 legal review) and too much operational weight for Phase 1. Revisit if we need SSO or third-party clients.

## Decision

Option 2.

### Identity setup
- `AddIdentityCore<ParentUser>()` + `AddEntityFrameworkStores<AppDbContext>()`. No cookie auth scheme, no roles, no `AddDefaultTokenProviders` yet.
- **`AddSignInManager()` is not registered (H1).** `SignInManager.CheckPasswordSignInAsync` calls into the `TwoFactorRememberMe` cookie scheme for users with `TwoFactorEnabled`, and that scheme does not exist in this host, so it throws (500) for every MFA user. Nothing in this design uses `SignInManager`. A test asserts it cannot be resolved from DI.
- `ParentUser : IdentityUser<Guid>`. `AppDbContext` is `IdentityUserContext<ParentUser, Guid>` (no AspNetRoles tables, because family roles live on `FamilyMembership`, see ADR-0004).
- `UserName = Email`. `RequireUniqueEmail = true`. The unique index on `NormalizedEmail` is configured explicitly.

### Password step (normative, H1)
Implemented on `UserManager<ParentUser>` only, in this order:
1. `FindByEmailAsync`. Unknown email: run `IPasswordHasher.VerifyHashedPassword` against a fixed dummy hash (similar timing), audit `auth.login.failed` (`unknown_account`), return 401 `invalid_credentials`.
2. `IsLockedOutAsync`. Locked: audit `auth.login.failed` (`locked`), return 423 `account_locked` with `retryAfter` (from `GetLockoutEndDateAsync` and `TimeProvider`).
3. `CheckPasswordAsync`. Wrong password: `AccessFailedAsync`. If that call put the account into lockout, audit `auth.lockout.started` and return 423 `account_locked`. Otherwise audit `auth.login.failed` (`bad_password`) and return 401 `invalid_credentials`.
4. Password correct:
   - `TwoFactorEnabled = true`: create an `MfaChallenge` (ADR-0002) and return `MfaRequiredResponse`. **Do not** reset the access-failed count. The count is reset only after the MFA step succeeds (`/api/auth/login/mfa`), so password-correct attempts do not clear the counter for an attacker who is guessing codes.
   - `TwoFactorEnabled = false` (enrollment pending, see ADR-0002): `ResetAccessFailedCountAsync`, create a **pre-enrollment session** (`AbsoluteExpiresAt = CreatedAt + PreEnrollmentLifetime`), return `AuthenticatedResponse` with `mfaEnrollmentRequired: true`.
- `CheckPasswordAsync` handles `SuccessRehashNeeded` by updating the hash. That is fine.

### Password policy (NIST SP 800-63B style)
- Minimum 12 characters, maximum 128. No composition rules: all `Require*` flags are false and `RequiredUniqueChars = 1`.
- Custom `IPasswordValidator<ParentUser>`: reject passwords on an embedded common-password list, and reject passwords equal to or containing the email local part.
- Hashing: Identity v3 default (PBKDF2-HMAC-SHA512, 100k iterations). Unchanged.
- Lockout: 10 failed attempts lead to a 15-minute lockout, `AllowedForNewUsers = true`. MFA code failures also count (ADR-0002).
- **Lockout scope (normative, X2)**: lockout is checked and counted **only** on endpoints that verify a password or an MFA/recovery code: `login`, `login/mfa`, `mfa/totp/setup`, `mfa/totp/confirm` (and `mfa/recovery-codes/regenerate`, which verifies a TOTP code). It is **never** applied to `token/refresh`, `logout`, or `logout-all`. Reason: a valid refresh token already proves a completed authentication, and lockout is a brute-force brake that anyone who knows the email can trigger. Applying it to refresh would turn lockout, and especially the M2 escalation (up to 24 h), into a forced-logout weapon. Stopping a compromised session is done by revocation (`admin`, `logout_all`, credential change), not by lockout.
- Open item (non-blocking): HIBP k-anonymity range API. The default stays "no, local list only". See M6 under pre-production gates for the larger local corpus.

### Access token (JWT)
- Algorithm HS256. Issuer and validator are the same process, so asymmetric keys add nothing yet. Switch to ES256 if another component must verify tokens.
- Lifetime 10 minutes. `ClockSkew` 30 seconds.
- Claims: `sub` (user Guid), `sid` (AuthSession Guid), `fid` (family Guid), `family_role` (`owner`; `co_parent` reserved), `amr` (`pwd`, plus `mfa` once a second factor has been satisfied in this session), `auth_time`, `jti`, `iat`, `exp`, `iss`, `aud`. The header carries `kid`. **No email or other PII in the token.**
- **`family_role` mapping (normative)**: claim values map explicitly to the `FamilyMembership.Role` entity values: `owner` ↔ `Owner`, `co_parent` ↔ `CoParent`. Both directions use an explicit switch, never `ToString()`/`Enum.Parse` or case-insensitive matching. The issuer throws for an unmapped entity value (no token is issued). On validation, a token whose `family_role` is missing or not exactly one of the known claim values is rejected in `OnTokenValidated` (401, like other invalid tokens), and `ICurrentParent` throws rather than defaulting to any role if it ever sees an unknown value. Unknown values fail closed.
- Options: `AuthOptions` bound from section `Auth`, using `ValidateDataAnnotations` + a custom `IValidateOptions` + `ValidateOnStart`:
  - `Auth:Jwt:Issuer`, `Auth:Jwt:Audience`, `Auth:Jwt:AccessTokenLifetime` (default `00:10:00`)
  - `Auth:Jwt:SigningKeys[]`: `{ KeyId, Secret (base64), Active (bool) }`. Rotation: add the new key as inactive, deploy, flip it to active, then remove the old key after one access-token lifetime.
  - `Auth:Session:IdleTimeout` (default 7 days), `Auth:Session:AbsoluteLifetime` (default 30 days), `Auth:Session:PreEnrollmentLifetime` (default 1 hour, ADR-0002), `Auth:Session:RotationGracePeriod` (default 15 s).
  - Secrets are never in committed appsettings: user-secrets in Development, environment or secret store in other environments, and a fixed test key injected by the test factory. Startup fails if they are missing.

### JWT validation (normative, H3)
`JwtBearerOptions`:
- `MapInboundClaims = false` (claim names stay `sub`, `sid`, `fid`, `amr`).
- `TokenValidationParameters`: `ValidAlgorithms = [HS256]`; `RequireSignedTokens = true`; `RequireExpirationTime = true`; `ValidateIssuer = true` with `ValidIssuer = Auth:Jwt:Issuer`; `ValidateAudience = true` with `ValidAudience = Auth:Jwt:Audience`; `ValidateLifetime = true`; `ValidateIssuerSigningKey = true`; `ClockSkew = 30 s`.
- `IssuerSigningKeyResolver` returns **only** the configured key whose `KeyId` equals the token's `kid`. A token with a missing or unknown `kid` resolves no key and is rejected. No "try all keys" fallback.
- Signing-key options validation (startup fails otherwise): every `Secret` is valid base64 and decodes to **at least 32 bytes**; at least 16 distinct byte values in the decoded key (rejects `AAAA...`, all-zero, and repeated short patterns); `KeyId` values are unique and non-empty; no two keys share a secret; exactly one key is `Active`; outside `Development`/`Testing`, the known test-factory key and any value from committed sample config are rejected. Keys must be generated with a CSPRNG (`openssl rand -base64 48` or equivalent). That rule goes in the runbook, and the validator only catches obvious mistakes.
- Validation uses the injected `TimeProvider` where the handler supports it. Verify that JwtBearer lifetime validation honours `TimeProvider`. If it does not, tests check expiry with pre-dated tokens instead of a fake clock.

### Refresh tokens and sessions
- **AuthSession** (one per login, the "token family"): Id (Guid v7), UserId, FamilyId, CreatedAt, AuthenticatedAt, MfaSatisfiedAt?, LastRefreshedAt, IdleExpiresAt, AbsoluteExpiresAt, RevokedAt?, RevokedReason?, UserAgent? (max 256), IpAddress?.
  - `RevokedReason` values: `logout`, `logout_all`, `reuse_detected`, `mfa_enrolled`, `mfa_reset`, `password_changed`, `password_reset`, `membership_changed`, `user_invalid`, `mfa_state_changed`, `session_cap`, `admin`. The column is a string, so new values need no migration.
  - `UserAgent` and `IpAddress` are written **only** when `Audit:RecordClientInfo = true`. The default is **false** until the brief 08 legal review clears it (ADR-0004).
- **RefreshToken**: Id, SessionId, TokenHash (32 bytes, unique), CreatedAt, ExpiresAt, ConsumedAt?, ReplacedById?.
- Token value: 32 bytes from `RandomNumberGenerator`, base64url. Stored only as SHA-256. The token is high-entropy, so a fast hash is sufficient and allows an indexed lookup. Never stored or logged in clear.
- **Delivery**: the refresh token goes **only** in a cookie: `__Secure-fs_rt`, `HttpOnly; Secure; SameSite=Strict; Path=/api/auth`, Max-Age = time until the session's absolute expiry. The access token goes in the JSON body, and the dashboard keeps it in memory only.
- **Rotation** (`POST /api/auth/token/refresh`), normative order:
  1. CSRF header check (M4).
  2. Hash the cookie value and look up the token together with its session. Not found: 401 `invalid_refresh_token`, clear the cookie.
  3. Session revoked or expired (idle or absolute): 401 `session_expired`, clear the cookie.
  4. Token already consumed:
     - If `now - ConsumedAt <= RotationGracePeriod`: **superseded (M3)**. Audit `auth.refresh.superseded` (severity `info`, outcome `failure`), return 401 `refresh_token_superseded`, **do not revoke, do not issue any token, do not send `Set-Cookie`** (clearing the cookie would delete the newer cookie the browser already holds).
     - Otherwise **reuse detected**: revoke the session (`reuse_detected`), audit `auth.refresh.reuse_detected` (warning), return 401 `refresh_token_reused`, clear the cookie.
  5. **Re-read user and membership (H2)**, every refresh, from the database (no cache):
     - User row missing: revoke the session (`user_invalid`), 401 `session_expired`, clear the cookie.
     - No `FamilyMembership` for the user, or its `FamilyId` differs from `AuthSession.FamilyId`: revoke (`membership_changed`), 401 `session_expired`, clear the cookie.
     - `TwoFactorEnabled = true` but the session has no `MfaSatisfiedAt`, or `TwoFactorEnabled = false` but the session has `MfaSatisfiedAt`: revoke (`mfa_state_changed`), 401 `session_expired`, clear the cookie. This is defence in depth: enrollment and MFA reset already revoke these sessions.
     - **No lockout check (X2).** Refresh does not call `IsLockedOutAsync` and never returns 423. See "Lockout scope" above for the reason.
     Each revocation in this step writes `auth.session.revoked` with the reason.
  6. Atomic consume: `UPDATE refresh_tokens SET consumed_at = now WHERE id = @id AND consumed_at IS NULL` (EF `ExecuteUpdateAsync`), and require exactly 1 affected row. 0 rows means a concurrent request won the race. Handle it as step 4 (it falls inside the grace window).
  7. Issue a new refresh token (same session, `ReplacedById` link), slide `IdleExpiresAt` (capped at `AbsoluteExpiresAt`), and issue a new access token carrying the session's `amr` and the **current** membership's `fid` and `family_role`.
- The dashboard must single-flight refreshes (Web Locks or BroadcastChannel). The grace window is a fallback, not the primary mechanism.
- **Credential changes revoke everything (H2).** Any password change, password reset, or manual MFA reset (ADR-0002) revokes **all** of the user's sessions (`password_changed` / `password_reset` / `mfa_reset`) in the same transaction as the change, and writes `auth.sessions.revoked_all`. Password change/reset endpoints are not in Phase 1 scope (no email channel). This rule binds them when they are built.
- **Logout** `POST /api/auth/logout`: revokes the session identified by the cookie, or by `sid` if only an access token is present. It always returns 204 and clears the cookie (idempotent). **Logout everywhere** `POST /api/auth/logout-all`: requires an access token and revokes all of the user's sessions.
- Access tokens of a revoked session stay valid until they expire (at most 10 min). Accepted risk for Phase 1, with one exception: `mfa/totp/confirm` checks that the caller's `sid` is still live (ADR-0002), because it mints a new full session. If that is not enough: check `sid` against an in-memory revoked-session cache in `OnTokenValidated`.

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
| POST `/api/auth/register` | anonymous | yes | `auth-register` | `{ email, password }` | 201, Location `/api/me`, body `AuthenticatedResponse` (`mfaEnrollmentRequired: true`), sets cookie (pre-enrollment session) |
| POST `/api/auth/login` | anonymous | yes | `auth-login` | `{ email, password }` | 200 `AuthenticatedResponse` + cookie (only for a not-yet-enrolled user, `mfaEnrollmentRequired: true`), **or** 200 `MfaRequiredResponse` (no cookie) |
| POST `/api/auth/login/mfa` | anonymous (mfaToken) | yes | `auth-mfa` | `{ mfaToken, code?, recoveryCode? }`, exactly one of code/recoveryCode | 200 `AuthenticatedResponse` + cookie |
| POST `/api/auth/token/refresh` | anonymous at the bearer level; authenticated by the refresh cookie in the handler | yes | `auth-refresh` | empty | 200 `AuthenticatedResponse` + rotated cookie |
| POST `/api/auth/logout` | anonymous at the bearer level; cookie, or bearer `sid` if present | yes | `auth-refresh` | empty | 204, cookie cleared |
| POST `/api/auth/logout-all` | bearer (`Parent`) | no (bearer only, sets no cookie except clearing) | default | empty | 204, cookie cleared |
| POST `/api/auth/mfa/totp/setup` | bearer (`Parent`) | no (bearer only) | `auth-mfa` | `{ currentPassword }` | 200 `{ secret, otpauthUri, expiresAt }` |
| POST `/api/auth/mfa/totp/confirm` | bearer (`Parent`) + live `sid` | yes | `auth-mfa` | `{ code }` | 200 `AuthenticatedResponse` + `recoveryCodes[]` + new session cookie |
| POST `/api/auth/mfa/recovery-codes/regenerate` | bearer (`ParentMfa`) | no (bearer only) | `auth-mfa` | `{ code }` (current TOTP) | 200 `{ recoveryCodes[] }` |
| GET `/api/me` | bearer (`Parent`) | no | default | none | 200 `MeResponse` |

Response shapes:
- `AuthenticatedResponse`: `{ status: "authenticated", accessToken, tokenType: "Bearer", expiresIn (s), accessTokenExpiresAt (ISO-8601 UTC), mfaSatisfied: bool, mfaEnrollmentRequired: bool }`. The refresh token is never in the body.
- `MfaRequiredResponse`: `{ status: "mfa_required", mfaToken, mfaTokenExpiresAt, methods: ["totp", "recovery_code"] }`.
- `MeResponse`: `{ userId, email, family: { id, role }, mfa: { enabled, enabledAt?, recoveryCodesRemaining }, mfaEnrollmentRequired }`.

### Authorization policies (public contract for other modules)
- `AuthPolicies.Parent`: authenticated, has `sub`, `sid`, `fid`, and a known `family_role`.
- `AuthPolicies.ParentMfa`: `Parent` + `amr` contains `mfa`.
- **`FallbackPolicy = ParentMfa` and `DefaultPolicy = ParentMfa` (C1).** The fallback covers endpoints with no authorization metadata. The default covers endpoints that carry authorization metadata without a policy name: bare `[Authorize]`, `RequireAuthorization()` with no arguments, and `[Authorize(Roles/AuthenticationSchemes=...)]` without a policy. Pinning both means every new endpoint in any module, Minimal API or controller, is MFA-protected unless it opts out explicitly. A test asserts that both options resolve to the `ParentMfa` requirements.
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
| 401 | `invalid_credentials` | Unknown email or wrong password (identical response and similar timing); also wrong `currentPassword` on `mfa/totp/setup` |
| 423 | `account_locked` | Identity lockout active on a password- or code-verifying endpoint: `login`, `login/mfa`, `mfa/totp/setup`, `mfa/totp/confirm`, `mfa/recovery-codes/regenerate`. **Never on refresh** (X2). Includes `retryAfter` seconds |
| 401 | `invalid_mfa_code` | Wrong TOTP/recovery code; includes `attemptsRemaining` for the challenge |
| 401 | `mfa_challenge_expired` | mfaToken unknown, expired, consumed, or attempt cap hit |
| 401 | `invalid_refresh_token` / `refresh_token_superseded` / `refresh_token_reused` / `session_expired` | Refresh flow, see above (`session_expired` also covers the H2 membership/user checks, and `mfa/totp/confirm` when the caller's `sid` is revoked or expired) |
| 401 | (no body, `WWW-Authenticate`) | Missing/invalid bearer (including every H3 rejection and an unknown `family_role`) |
| 403 | `mfa_required` | Valid token without `mfa` hitting a `ParentMfa` endpoint (custom `IAuthorizationMiddlewareResultHandler`) |
| 403 | `csrf_header_missing` | CSRF-marked endpoint without the exact `X-Requested-With` value |
| 409 | `email_already_registered` | Register with existing email (also on unique-index race, Postgres 23505) |
| 409 | `mfa_already_enabled` | TOTP setup **or confirm** when MFA is already enabled (including a parallel confirm that lost the race) |
| 409 | `mfa_setup_not_started` / `mfa_setup_expired` | Confirm without a valid pending secret |
| 413 | `payload_too_large` | Request body on `/api/auth/*` over 8 KB (declared `Content-Length` or bounded read of a chunked body); no JSON parsed, no input echoed, no state change, no `Set-Cookie` |
| 429 | `rate_limited` | Rate limiter rejection; `Retry-After` header |

**Precedence (C2, normative)**: rate limiting (429) is evaluated first, then the body cap (413), then CSRF (403 `csrf_header_missing`). The pipeline order is `UseRateLimiter` → `UseRequestBodyLimitFor` → `UseAuthentication` / `UseAuthorization` → endpoint filters (CSRF) → handler. Oversized requests therefore still consume the client's rate-limit budget, and on bearer endpoints the bearer 401 and the 403 `mfa_required` sit between 413 and the CSRF check. Tests that target a later stage must stay clear of the earlier ones: CSRF tests (M4) send small bodies, and 413 tests run under a limit they do not exhaust.

### Rate limiting and client address (normative, M1)
Built-in `Microsoft.AspNetCore.RateLimiting`, in-memory, single instance. All limits are configurable under `Auth:RateLimits` so tests can lower them.

**Client address resolution** (one implementation, used by the rate limiter and by audit/session IP when recording is enabled):
- `UseForwardedHeaders` runs first in the pipeline with `ForwardedHeaders = XForwardedFor | XForwardedProto`, `ForwardLimit = 1`, and the default `KnownProxies`/`KnownNetworks` **cleared**. Only entries from `Network:ForwardedHeaders:KnownProxies` (IPs) and `Network:ForwardedHeaders:KnownNetworks` (CIDR) are trusted. An `X-Forwarded-For` from any other source is ignored, and `RemoteIpAddress` stays the socket peer.
- `Network:ForwardedHeaders:Mode` = `Direct` (no proxy, ignore all forwarded headers) | `TrustedProxies` (requires at least one entry). Outside Development/Testing, **startup fails if `Mode` is not set explicitly**. This is the hard deployment gate: no environment can start with an accidental "trust nobody behind a proxy" (all users share one partition) or "trust everyone" (spoofable) setup.
- **Partition key**: take the resolved `RemoteIpAddress`; if it is IPv4-mapped IPv6, `MapToIPv4()`. IPv4 → the full /32 address. IPv6 → the /64 prefix (one end-user allocation; a single host can rotate through 2^64 addresses). A null address goes into one shared `unknown` partition. The key function is pure and unit-tested.
- The audit and session IP (when `Audit:RecordClientInfo = true`) use the same resolved address, never a raw header.

| Policy | Default |
|---|---|
| `auth-register` | 5 / hour / partition |
| `auth-login` | 10 / minute / partition (sliding window) |
| `auth-mfa` | 10 / minute / partition; plus 5 attempts per mfaToken (ADR-0002) |
| `auth-refresh` | 30 / minute / partition |

Per-account brute force is covered by Identity lockout in Phase 1 (see M2 for the pre-production per-email limiter). Moving to multiple instances requires a distributed limiter (record a new ADR when it happens).

### Account enumeration (linked decision)
Without an email channel, registration cannot be made enumeration-proof. Phase 1 accepts that `register` reveals existing emails (409), mitigated by the `auth-register` limit. Because of this, login also returns a distinct `account_locked`. Login never distinguishes unknown email from wrong password.
Open item (non-blocking): email provider, email verification, and password reset timeline. Once email exists, switch registration to "202 check your inbox" and revisit `account_locked`.
- **Accepted risk until email verification exists (c)**: anyone can register an email address they do not own and enroll their own TOTP on it. The real owner then gets 409 `email_already_registered` and cannot recover the account, because there is no proof-of-ownership channel. Phase 1 handles this only through the manual support process (ADR-0002, out-of-band verification, then deletion or reset of the squatted account). Email verification before the account becomes usable closes it, and it is part of this open item.

### Audit events (written through `IAuditLog`, ADR-0004)
`auth.registered`, `auth.login.succeeded`, `auth.login.failed` (reason: `bad_password` | `unknown_account` | `locked`, never the submitted email), `auth.lockout.started`, `auth.mfa.challenge.succeeded`, `auth.mfa.challenge.failed`, `auth.mfa.recovery_code.used`, `auth.mfa.totp.enrolled`, `auth.mfa.recovery_codes.regenerated`, `auth.mfa.reset`, `auth.refresh.superseded` (severity info), `auth.refresh.reuse_detected` (severity warning), `auth.session.revoked` (reason), `auth.sessions.revoked_all` (reason). Routine successful refreshes are **not** audited (volume). Successful state changes are written in the same transaction as the change.

### Logging rules
- Never log: passwords, access/refresh/mfa tokens, token hashes, TOTP secrets, TOTP codes, recovery codes, `Authorization`/`Cookie`/`Set-Cookie` headers, request or response bodies of `/api/auth/*`, email addresses, IP addresses. Log `userId`/`sessionId` Guids and outcome codes instead.
- Identity `IdentityError.Description` can echo the email ("User name 'x' is already taken"). Log or return only `IdentityError.Code`.
- `EnableSensitiveDataLogging` stays off in every environment. No `HttpLogging` of bodies or headers. Npgsql `Include Error Detail` stays off (it would log emails from unique violations; startup guard in L1).
- Use `LoggerMessage` source-generated methods with fixed EventIds for auth outcomes (reviewable, greppable).
- A test asserts that captured logs from a full register → enroll → login → MFA → refresh run contain none of the issued secrets.
- When SignalR is added, browsers send the access token as the `access_token` query parameter on WebSocket connects. Request-path logging and proxy logs must redact it (L9).

### Acceptance criteria (tests that must exist before the slice that owns them is done)
H1 (S4):
- Login with an MFA-enabled user (seeded with `TwoFactorEnabled = true` and a protected secret) returns 200 `MfaRequiredResponse`, no cookie, never 500.
- A correct password for an MFA user does not reset a non-zero access-failed count. A successful `login/mfa` does (S7).
- Wrong password increments the count; the 10th failure returns 423 and writes `auth.lockout.started`; a correct password during lockout returns 423.
- Unknown email and wrong password produce byte-identical problem bodies apart from `traceId`.
- `SignInManager<ParentUser>` is not resolvable from the service provider.

H2 (S5):
- Refresh after the membership row is deleted, or after its `FamilyId` changes, returns 401 `session_expired` and revokes the session (`membership_changed`).
- Refresh after the user row is deleted returns 401 `session_expired`.
- **Refresh while the account is locked out succeeds** (200, rotated cookie, session not revoked): refresh applies no lockout (X2). A login attempt in the same lockout window still returns 423.
- Refresh issues an access token carrying the current `family_role`.
- Revoke-all on credential change: the service operation used for manual MFA reset (S7) revokes every session of the user; refresh on each returns 401.

H3 (S4):
- 401 for: `alg: none`; HS256 signed with a wrong key; a valid signature with another algorithm (HS512); wrong `iss`; wrong `aud`; expired beyond the 30 s skew; missing `exp`; unknown `kid`; missing `kid`.
- Inbound claim names are not remapped (`sub` is readable as `sub`).
- Options validation fails startup for: secret < 32 bytes, non-base64 secret, low-distinct-byte secret, duplicate `KeyId`, zero or two active keys, the test key outside Development/Testing.

Policies (S4, C1 and (b)):
- `AuthorizationOptions.DefaultPolicy` and `FallbackPolicy` both carry the `ParentMfa` requirements.
- The endpoint-enumeration test above passes, and a deliberately added test-only endpoint with bare `[Authorize]` / `RequireAuthorization()` resolves to `ParentMfa` (covered by unit-level policy combination, not left mapped in the host).
- A validly signed token with `family_role` missing, `admin`, or `Owner` (wrong case) gets 401. Unit: the entity↔claim mapping round-trips `Owner`/`CoParent`, and the issuer throws for an unmapped value.

M1 (S4):
- Unit: partition keys for IPv4 /32, two IPv6 addresses in the same /64 (equal), different /64 (different), and `::ffff:a.b.c.d` (equal to `a.b.c.d`).
- Integration: a spoofed `X-Forwarded-For` from an unlisted remote is ignored (rate-limit partition and, when enabled, audit IP use the socket peer); a forwarded header from a listed proxy is honoured; with two hops in the header only the last is used.
- Startup fails in Production when `Network:ForwardedHeaders:Mode` is not set, or `TrustedProxies` has no entries.

M3 (S5):
- A refresh with a token consumed within the grace window returns 401 `refresh_token_superseded`, no `Set-Cookie`, no access token, leaves the session active, and writes `auth.refresh.superseded` with severity `info`.

M4 (S4; `login/mfa` in S7, `confirm` in S6, `refresh`/`logout` in S5):
- Each of the six CSRF-marked endpoints without the header, or with a wrong value, returns 403 `csrf_header_missing`, sends no `Set-Cookie`, and changes no state (for example, register creates no user). These tests send **small bodies** (well under 8 KB), so the 413 cap never masks the CSRF result.
- CORS preflight from an allow-listed origin succeeds with `Access-Control-Allow-Credentials: true` and that exact origin; from any other origin there is no `Access-Control-Allow-Origin`. Options validation rejects `*` and origins with a path.

Body cap (C2, implemented):
- Over-cap declared `Content-Length` and over-cap chunked bodies on `/api/auth/*` return 413 `payload_too_large`, `no-store`, no echo of input. A CSRF-less oversized request returns 413, not 403 (precedence).

### Pre-production gates (must be closed before any production release; tracked in `auth-slice-plan.md`)
- **M1** forwarded-headers configuration for the real topology (the startup guard enforces that it is set; the values must be reviewed).
- **M2** per-email-hash login limiter (partition by HMAC-SHA-256 of the normalized email with a server key, e.g. 5/min) and escalating lockouts (e.g. 15 min → 1 h → 24 h on repeated lockouts within a window), so distributed guessing is capped per account. Escalating lockouts apply to password and MFA-code attempts only (X2): they never block refresh, so they cannot log out a signed-in parent. Residual: an attacker who knows the email can block **new** logins for the escalated period; the M2 design must weigh that against the brute-force benefit.
- **M6** larger breached-password corpus (e.g. top 100k–1M from the Pwned Passwords set, shipped offline) and rejection of repeated/sequential patterns (`aaaaaaaaaaaa`, `123456789012`, keyboard runs).
- **L4** `UseHsts` outside Development (max-age ≥ 1 year once verified), `AllowedHosts` set to the exact host names (never `*`).
- **L6** email normalization: trim, reject non-ASCII local parts, IDN domains accepted only in ASCII (A-label/punycode) form, and a single normalizer used for uniqueness and lookup (prevents homoglyph and Unicode-normalization duplicates).
- **L8** request-body half: **DONE** (8 KB cap on `/api/auth/*`, `RequestBodyLimitMiddleware`, 413 `payload_too_large`, implemented in the S0–S3 review fixes). Still open: cap active sessions per user (e.g. 10; revoke the oldest with `session_cap`).
- **L9** redact `access_token` from logged request paths and query strings before SignalR (or any query-string token) ships.
- Related gates in ADR-0002 (M5, Data Protection key-at-rest) and ADR-0004 (M7, M8, L1, L2, L3).

## Consequences

- We own security-critical code (session store, rotation, MFA challenge). It must pass security-privacy-reviewer before it is called done, and the API tests in brief 09 must cover it.
- Revocation is effective within 10 minutes for access tokens and immediate for refresh tokens. Membership and user-state changes take effect at the next refresh.
- Every refresh costs two extra indexed reads (user, membership). Acceptable at the refresh rate (one per ~10 min per active tab group).
- A lost refresh response followed by a retry after the grace window looks like reuse and logs the user out. This is safe and accepted.
- Lockout never touches live sessions or refresh (X2). An attacker who knows a victim's email can block new password logins, setup, and confirm for the lockout period (15 min now, longer once the M2 escalation lands), but a signed-in parent stays signed in. Conversely, lockout does not stop a stolen refresh token; that is what revocation and reuse detection are for.
- In-memory rate limiting and a single instance are acceptable now. Scaling out needs a follow-up ADR.
- The cookie-based refresh ties the dashboard and API to the same site; same origin is recommended.
- Until email verification exists, an email can be squatted (registered and MFA-enrolled by someone who does not own it). Accepted for Phase 1; manual support only.

## Alternatives (summary)
- `MapIdentityApi`: rejected (opaque tokens, no reuse detection, plaintext recovery codes).
- `SignInManager.CheckPasswordSignInAsync`: rejected after review (H1). It depends on a `TwoFactorRememberMe` cookie scheme this host does not have.
- Security-stamp comparison on refresh instead of explicit revoke-all: deferred; explicit revocation is simpler to test. Could be added later as defence in depth.
- Lockout on refresh (423, keep session): rejected in the re-review (X2). It conflicted with M2 escalation, which would let anyone who knows an email block refresh for up to 24 h, which is a forced logout.
- External IdP / OpenIddict: deferred; revisit for SSO, third-party clients, or if the maintenance cost of owned auth code grows.
- Refresh token in the response body (localStorage): rejected for the SPA because of XSS exposure. Reconsider only for a future native parent client.
- RS256/ES256: deferred until a second verifier exists.

## What would change this decision
A requirement for SSO or social login, a second token verifier (e.g. a separate realtime service), multi-instance deployment, a sibling-subdomain topology with untrusted subdomains, or a further security review finding against owned token code.

## Review log
- 2026-11-27: Proposed by solution-architect.
- 2026-11-27: security-privacy-reviewer findings incorporated. Required before S4: H1 (password step on `UserManager`, no `SignInManager`), H2 (membership/user re-read on refresh, revoke-all on credential change), H3 (pinned JWT validation, key strength), M1 (client address and forwarded headers), M3 (superseded audit), M4 (CSRF header on all cookie endpoints, strict CORS, topology note, CSP dependency). Pre-production: M2, M6, L4, L6, L8, L9. Added `family_role` claim (needed for H2 role re-read) and the pre-enrollment session lifetime (ADR-0002).
- 2026-11-27: User decisions applied: MFA mandatory at registration (ADR-0002); `Audit:RecordClientInfo = false` by default (ADR-0004). Status set to Accepted.
- 2026-11-27: Security re-review fixes. C1: `DefaultPolicy` pinned to `ParentMfa` next to `FallbackPolicy`; endpoint-enumeration test defined on the effective policy (including `MapControllers` endpoints) and on requirements, with exact anonymous and `Parent` lists (`token/refresh` and `logout` are anonymous at the bearer level). C2: 413 `payload_too_large` added to the error table; precedence 429 → 413 → CSRF 403 recorded; L8 body half marked done; M4 tests use small bodies. X2: refresh applies no lockout (423 removed from refresh; H2 test inverted); lockout scope limited to password/code-verifying endpoints; M2 note added. X3: 423 row covers setup and confirm. Also: confirm requires a live `sid` (401 `session_expired`) and returns 409 `mfa_already_enabled`; explicit `family_role` ↔ entity mapping that fails closed; email-squatting risk added to the email-verification open item.
