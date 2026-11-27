# Development Log

Chronological record of every meaningful change over the project's life: **what** changed, **why**, **who** (agent/person), and **how it was verified**.
Newest entries at the top. Written by the agent that made the change (the lead consolidates). Design decisions also get an ADR in `docs/decisions/`.

An automatic, file-level audit trail (time, tool, file, agent — no contents) is kept separately in `docs/devlog/activity.jsonl`.

## Entry template

```
### YYYY-MM-DD — <short title>
- **Area**: backend | android | dashboard | docs | tooling | security | release
- **By**: <agent or person>
- **Change**: what was added/changed/removed
- **Why**: reason, brief or ADR reference
- **Verification**: what was built/tested/reviewed and the result (say "not run" if not)
- **Gates**: code-review / QA / security — verdict or n/a
- **Follow-ups**: open items, risks, decisions pending
```

---

### 2026-11-27 — S4 review fixes: per-user row lock for login attempts, bare 401s, session_expired on /api/me, test-key hardening
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **HIGH (QA D1 / code-review #1-#3 / security S4-M1)**: concurrent wrong-password logins returned 500 and lost increments, so no lockout happened. New `Modules/Identity/Lockout/AccountAttemptGuard.cs` serializes each credential attempt per user: a transaction, `lock_timeout` set, `SELECT ... FOR UPDATE` on `identity.users`, user reloaded under the lock. The counter changes with one atomic `ExecuteUpdate` (increment, or at the limit: counter to 0 plus lockout end, as in Identity). The reset uses the same lock. Lockout is evaluated against the injected `TimeProvider` (Identity's `IsLockedOutAsync`/`AccessFailedAsync` are no longer used on this path). `ParentLogin` runs lockout check, password check, counter update, audit, and the session/MFA challenge inside one scope. An account that is already locked gets `auth.login.failed` (locked) and 423, with no increment and no second `auth.lockout.started`. If the lock times out, the attempt fails closed as 401 `invalid_credentials` with audit reason `contended`, never 500. The guard is designed for reuse by S6/S7 code attempts.
  - JwtBearer `IncludeErrorDetails = false` (bare `WWW-Authenticate: Bearer`).
  - The `auth-login` 429 fallback `Retry-After` is now the full window (60 s).
  - `/api/me` with a missing account or membership returns 401 problem `session_expired`.
  - Fingerprint of `TestSigningKeys.OtherSecret` added to the refused list. Committed test keys are accepted **only in Testing** (Development must use user-secrets). Production-config tests generate their key with `RandomNumberGenerator`, including QA's `S4QaStartupProbeTests` default key (one-line change, since `OtherSecret` is now refused).
  - Dummy hash made once with the injected `IPasswordHasher` (`DummyPasswordHash` singleton). Passwords longer than 128 characters are invalid credentials after a dummy verify, with no lock and no count.
  - `MfaProbeStartupFilter` comment corrected: the probe does appear in `EndpointDataSource` and is excluded by route.
  - New tests: `Integration/LoginConcurrencyTests.cs` covers these cases:
    - 20 parallel wrong passwords give no 500, 9 401s plus 11 423s, exactly one `auth.lockout.started`, 9 bad_password and 10 locked audits, then 423 for the correct password.
    - Correct logins during a burst never 500.
    - Lock contention fails closed (401, audit `contended`, no session).
    - A counting hasher decorator sees exactly one verify for unknown, wrong, and malformed-email logins, and the dummy hash comes from the injected hasher.
    - A password over 128 characters is not counted.
    - Lockout ends on the FakeTimeProvider clock.

    `/api/me` gets bare-401 cases (no token, garbage, wrong key, expired: `WWW-Authenticate: Bearer` with no parameters, empty body) and `session_expired` for a deleted account and for a deleted membership. The Retry-After assertion is now 60 s. The unit tests follow the Testing-only key rule.
- **Why**: S4 code-review, QA, and security review findings (coordinator list items 1-7).
- **Verification**: `dotnet build --no-incremental` 0 warnings, 0 errors. `dotnet test` 420 passed, 0 failed, 0 skipped (before the fixes: 405 passed, 4 failed, all QA concurrency probes; those 4 now pass). The concurrency suites ran 3 more times, all green. Mutation check: removing `FOR UPDATE` fails the 20-parallel test and the contention test (restored, green).
- **Gates**: code-review, QA, and security re-check of these fixes not yet run.
- **Follow-ups**: The password hash is verified while the row lock is held, so attempts on one account queue for about one PBKDF2 per attempt; `auth-login` bounds this per client, and many accounts under attack also tie up pooled connections (see open issues). The unknown-email path does no dummy row lock or update, so the known-account path does slightly more DB work (timing difference not measured). S7: cap outstanding MFA challenges per user, and use `AccountAttemptGuard` for code attempts. Development startup: `dotnet user-secrets --project backend/src/FamilySafety.Api set "Auth:Jwt:SigningKeys:0:Secret" "$(openssl rand -base64 48)"` plus `KeyId` and `Active=true`; the committed test keys no longer work there.

### 2026-11-27 — Auth slice S4: JWT issuance and pinned validation, sessions and refresh cookie, login (password step), /api/me, MFA-by-default policies, CSRF/CORS, forwarded headers
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - Tokens (`Modules/Identity/Tokens`): `AuthOptions` (`Auth:Jwt`, `Auth:Session`, `Auth:Cors`) with `AuthOptionsValidator` (`SigningKeyRules`: base64, at least 32 bytes, at least 16 distinct byte values, unique/non-empty KeyId, no shared secrets, exactly one active key, the test-factory key refused outside Development/Testing by SHA-256 fingerprint; `CorsOriginRules`: exact origins only, https outside Development). `SigningKeyRing` (key by `kid` only), `AccessTokenIssuer` (HS256, `kid` header, claims sub/sid/fid/family_role/amr/auth_time/jti/iat/exp/iss/aud, no email), `JwtBearerOptionsSetup` (ValidAlgorithms HS256, RequireSignedTokens/ExpirationTime, iss/aud/lifetime/key validation, `TryAllIssuerSigningKeys=false`, `MapInboundClaims=false`, 30 s skew, bare 401 on challenge, `OnTokenValidated` rejects missing/unknown `family_role`).
  - Sessions (`Modules/Identity/Sessions`): `OpaqueToken` (32 CSPRNG bytes, base64url, SHA-256 at rest), `SessionIssuer` (pre-enrollment session: absolute expiry = created + `PreEnrollmentLifetime`, idle capped; UA/IP only when `Audit:RecordClientInfo=true`, IP from the resolver), `RefreshTokenCookie` (`__Secure-fs_rt`; HttpOnly; Secure; SameSite=Strict; Path=/api/auth; Max-Age to absolute expiry).
  - S3 completion: register requires the CSRF header and creates the session + refresh token in the registration transaction; returns 201 `AuthenticatedResponse` (`mfaSatisfied:false, mfaEnrollmentRequired:true`) and the cookie; `auth.registered` carries the session id.
  - Login (`Modules/Identity/Login/ParentLogin.cs`, `POST /api/auth/login`, `auth-login` 10/min sliding window, CSRF): H1 order on `UserManager` (dummy-hash verify for unknown/malformed emails, lockout check, `CheckPasswordAsync`, `AccessFailedAsync` with concurrency-stamp retry, 423 + `auth.lockout.started` on the locking failure). MFA users get `MfaChallenge` (5 min) + `MfaRequiredResponse`, no cookie, no counter reset. Not-enrolled users get counter reset + pre-enrollment session + `auth.login.succeeded` in one transaction. `AddSignInManager()` removed.
  - Authorization (`Modules/Identity/Authorization`): `AuthPolicies.Parent`/`ParentMfa`, **DefaultPolicy and FallbackPolicy both ParentMfa** (C1), `MfaSatisfiedRequirement`, `MfaRequiredResultHandler` (403 `mfa_required`), `ICurrentParent` (fails closed), explicit `FamilyRoleClaim` mapping. `GET /api/me` (`Parent` policy, DB-backed, no-store).
  - Infrastructure: `Infrastructure/Network` (`ClientAddress` resolver, `ForwardedHeadersSettings` + validator: `Mode` required outside Development/Testing, TrustedProxies needs entries; `UseConfiguredForwardedHeaders` as the first middleware with cleared defaults and `ForwardLimit=1`). Audit IP and the rate-limit partition use the resolver. CORS default policy from `Auth:Cors:AllowedOrigins` (credentials, 3 headers, GET/POST, 10 min max-age). CSRF endpoint filter (`X-Requested-With: fs-dashboard`, exact single value). Pipeline: forwarded headers, no-store, exception handler, status pages, https redirection, routing, CORS, rate limiter, 8 KB body cap, authn, authz, CSRF filter. Retry-After fallback for the sliding-window limiter. Stale TODO in `RateLimitingSetup` removed. `UserSecretsId` added; appsettings.json carries non-secret issuer/audience only.
  - Tests (159 new; harness per ADR-0003): `TokenForge` (manual HMAC signing so HS384/HS512 confusion can be forged), `TestSigningKeys`, `MfaProbeStartupFilter` (`/__test/mfa-probe` in its own branch, fallback policy), default CSRF header on every test client, `CreateClientWithoutCsrfHeader`. Suites: `JwtValidationTests` (all H3 cases + family_role missing/admin/Owner, skew boundary, claim names, 403 `mfa_required`, TimeProvider characterisation), `EndpointAuthorizationEnumerationTests` (effective policy per endpoint incl. controllers, on requirements), `AuthorizationPolicyTests`, `ProductionStartupGuardTests`, `ForwardedHeadersTests`, `CorsAndCsrfHostTests`, `LoginTests`, `AuthCsrfAndClientInfoTests`, `LoginLoggingTests`, plus unit tests for options, mapping, ICurrentParent, opaque tokens.
- **Why**: ADR-0001 (H1, H3, M1, M4, sessions), ADR-0002 (pre-enrollment enforcement, abandoned enrollment), ADR-0003 harness, ADR-0004 (client info), auth-slice-plan S4; security re-review conditions C1-C3.
- **Verification**: `dotnet build --no-incremental` 0 warnings, 0 errors. `dotnet test` 346 passed, 0 failed, 0 skipped (was 187), run twice, Postgres via Testcontainers. Mutation checks (restored and re-run green): removing `ValidAlgorithms` fails the HS384 case; removing the `family_role` check fails the 3 role cases; resetting the access-failed count before the MFA branch fails the H1 count test. JwtBearer/TimeProvider: **not honoured**. `TokenValidationParameters.TimeProvider` is internal in Microsoft.IdentityModel 8.19.2, so lifetime validation uses the system clock; expiry tests use pre-dated tokens (ADR fallback), pinned by `Lifetime_validation_uses_the_system_clock_not_the_injected_time_provider`. Identity `UserManager` also has no TimeProvider (lockout uses the system clock).
- **Gates**: code-review not run; QA not run; security-privacy-reviewer not run (required for S4).
- **Follow-ups**: Development startup now needs a signing key in user-secrets: `dotnet user-secrets --project backend/src/FamilySafety.Api set "Auth:Jwt:SigningKeys:0:KeyId" dev-1`, `... "Auth:Jwt:SigningKeys:0:Secret" "$(openssl rand -base64 48)"`, `... "Auth:Jwt:SigningKeys:0:Active" true`. Unmatched routes and the 405/415 rejection endpoints now return a bare 401 to anonymous callers (fallback policy). S5 lockout-end tests cannot use FakeTimeProvider through Identity. Open questions are in the backend-developer report.

### 2026-11-27 — ADR-0001..0004 updated after security review; MFA mandatory at registration; client info off by default
- **Area**: docs / security
- **By**: solution-architect
- **Change**: ADRs set to Accepted (with pre-production conditions). Password step on UserManager (H1); refresh re-reads user/membership/MFA state and credential changes revoke sessions (H2); pinned JWT validation and key-strength rules (H3); client-address/forwarded-headers rules with startup guard and IPv6 /64 partitions (M1); superseded-refresh audit (M3); CSRF header on all six cookie endpoints, exact-origin CORS (M4); new `family_role` claim; MFA mandatory and non-configurable, 1 h pre-enrollment sessions, enrollment replaces the session; `Audit:RecordClientInfo=false` by default with retention schedule. New `docs/decisions/auth-slice-plan.md` (S0–S8, dashboard D1–D3, pre-production gates).
- **Why**: security-privacy review findings and user decisions (mandatory MFA at registration; client info off until legal review).
- **Verification**: Design only; no code changed.
- **Gates**: security re-review of the updated ADR text recommended before S4.
- **Follow-ups**: ADR-0001 needs the new 413 `payload_too_large` code; S6 and S7 must ship together; lockout during refresh returns 423 but keeps the session (trade-off recorded).

### 2026-11-27 — ADR fixes from the security re-review (C1–C3, X1–X3)
- **Area**: docs / security
- **By**: solution-architect
- **Change**: ADR-0001..0004 and auth-slice-plan.md updated, no code. DefaultPolicy and FallbackPolicy both `ParentMfa`; endpoint-enumeration test checks effective policy (anonymous only on register, login, login/mfa, token/refresh, logout, /health; `Parent` only on /api/me, setup, confirm, logout-all). Refresh never applies lockout (lockout covers password/MFA attempts only). Confirm order fixed (CSRF, live sid, 409 `mfa_already_enabled`, 423, code). `family_role` maps explicitly and fails closed. 413 `payload_too_large` added; precedence 429 → 413 → CSRF 403. Slice order S4 → S5 → S6+S7 → S8.
- **Why**: security-privacy re-review conditions C1–C3 and contradictions X1–X3.
- **Verification**: Design only.
- **Follow-ups**: accepted risk — without email verification a parent can squat another person's email by enrolling TOTP on it.

### 2026-11-27 — Review fixes on auth slices S0–S3 (email rules, body cap, client-info default, rate-limit keys, DB guard)
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - `EmailAddressRules`: rejects code points in Cc, Cf, Cs (unpaired surrogates), Co, Cn and whitespace (checked per Rune, before normalizing); applies NFC and returns/stores the NFC form; rejects quoted local parts and `[`-domain literals. QA test `Exotic_but_legal_looking_emails_should_be_rejected` un-skipped (zero-width space now written as `​`); same cases plus per-category cases added as unit tests; integration test that composed/decomposed spellings are one account.
  - New `UseRequestBodyLimitFor` middleware (`Infrastructure/Http/RequestBodyLimitMiddleware.cs`), 8 KB on `/api/auth/*` (`AuthEndpoints.MaxRequestBodyBytes`), after the rate limiter: Content-Length over the cap is rejected unread, unknown-length bodies are read into a bounded buffer. 413 problem with new code `payload_too_large` (also mapped in `ProblemCodes.ForStatus`), no-store, no echo. Tests that sent >8 KB to reach the endpoint (10 000-char password, 1 MB email, 40 MB body) updated to the new behaviour.
  - `Audit:RecordClientInfo` default is now `false` (user decision: no IP/UA storage until the legal review); explicit `false` in `appsettings.json`. Tests: opt-in stores UA (truncated) and IP; default and explicit-false store neither.
  - Rate-limit partition key: IPv4-mapped IPv6 mapped to IPv4, IPv6 keyed by /64. ForwardedHeaders still not configured (TODO kept as a deployment gate). Test harness `TestRemoteIpStartupFilter` (test project only) sets `RemoteIpAddress` from `X-Test-Remote-Ip`; tests for A-limited-not-B, same /64 shared, different /64 separate, mapped IPv4 shared.
  - `DatabaseOptionsValidator`: startup fails outside Development if the Npgsql connection string sets Include Error Detail; unparseable strings fail at startup; messages never echo the string.
  - 500-path test asserts `Cache-Control: no-store`; `HealthEndpointTests` and `ProblemDetailsTests` use the shared `NoDatabaseApiFactory` (Testing environment).
- **Why**: code-review/QA/security findings on S0–S3; ADR-0001 logging and error rules; briefs 06, 08.
- **Verification**: `dotnet build` 0 warnings, 0 errors. `dotnet test` 187 passed, 0 failed, 0 skipped (baseline before the fixes: 136 passed, 1 skipped). Mutation checks: disabling the bounded-read rejection fails the chunked 413 test; reverting the partition key to the raw address fails 3 of 4 partition tests (both restored and re-run green).
- **Gates**: code-review not run; QA not run; security-privacy-reviewer not run.
- **Follow-ups**: EF Core still logs the expected 23505 duplicate-email race at Error (`Microsoft.EntityFrameworkCore.Database.Command` / `.Update`); not quieted because logging filters cannot see the SQLSTATE and downgrading those EF events wholesale would hide real database errors. ADR-0004 text on the client-info default and ADR-0001 on `payload_too_large`/413 need the architect's update. ForwardedHeaders/KnownProxies remains a deployment gate.

### 2026-11-27 — Auth slices S0–S3: foundations, identity model + first migration, Audit module, registration endpoint
- **Area**: backend
- **By**: backend-developer
- **Change**:
  - S0: `TimeProvider.System` registered (singleton); ProblemDetails setup so every problem (including 404, binding, 500, 429) carries `code`, `traceId`, `type = https://familysafety.local/problems/<code>` (`Infrastructure/Http/ApiProblem.cs`, `ProblemCodes.cs`, `ProblemDetailsSetup.cs`); options pattern `AddValidatedOptions<T[, TValidator]>` (bind + data annotations + custom validator + ValidateOnStart); `DatabaseOptions` (startup fails without `ConnectionStrings:Default`); shared 429 `rate_limited` rejection with `Retry-After`; `Cache-Control: no-store` for `/api/auth/*`. Tests: `PostgresFixture` (Testcontainers `postgres:17`, migrations applied once, fails loudly without Docker), `ApiFactory` (environment `Testing`, https base address, log capture), `CapturingLoggerProvider`.
  - Packages (test project): removed `Microsoft.EntityFrameworkCore.Sqlite`; added `Testcontainers.PostgreSql` 4.17.0 and `Microsoft.Extensions.TimeProvider.Testing` 10.0.0 (the only 10.0.x release). Local tool manifest `backend/dotnet-tools.json` with `dotnet-ef` 10.0.15.
  - S1: `AppDbContext` is now `IdentityUserContext<ParentUser, Guid>` (no roles tables). Entities `ParentUser` (CreatedAt + TOTP columns), `Family`, `FamilyMembership`, `AuthSession`, `RefreshToken`, `MfaChallenge`, `RecoveryCode` in schema `identity` with ADR-0004 indexes (unique `NormalizedEmail`, unique membership `UserId`, unique token/code hashes) and hash-length check constraints. Sessions, tokens, challenges, and recovery codes are schema only. Identity configured per ADR-0001 (12–128 chars, no composition rules, lockout 10/15 min). Migration `InitialIdentityAndAudit` generated in `Infrastructure/Persistence/Migrations`; **not** applied to the dev database.
  - S2: Audit module: `IAuditLog.Record` (joins the caller's unit of work) and `RecordAndSaveAsync` (standalone outcomes; refuses if other changes are pending); `audit.audit_events` (jsonb `Data`, `SchemaVersion` 1, three descending indexes, no FKs); fail-fast rules: dotted lowercase event type, allow-listed data keys, primitive or code-like values only. IP and user agent captured per the ADR-0004 proposed default behind `Audit:RecordClientInfo` (default true).
  - S3: `POST /api/auth/register` (anonymous, `auth-register` limit 5/h/IP, configurable). Validates email (stricter than Identity) and password (blocklist, max length, email local part). Creates user + family + Owner membership + `auth.registered` audit in one transaction. Duplicate email (validator or Postgres 23505 race) returns 409 `email_already_registered`. Logs use `LoggerMessage` EventIds 1001–1004 with Guids/codes only.
- **Why**: ADR-0001..0004 slices S0–S3; briefs 06, 08, 09.
- **Verification**: `dotnet build` 0 warnings, 0 errors. `dotnet test` 74/74 passed (run 4 times, no flakes), Postgres via Testcontainers. Covered: unit (password validator, email rules, audit rules, options validator), host (problem shape, startup validation, rate limit, no-store), integration (migrations applied + `HasPendingModelChanges` false + schema layout, audit atomicity/rollback, registration happy path, FakeTimeProvider stamping, case-insensitive 409, 8-way concurrent race, forced 23505 path, weak passwords, rollback on mid-transaction failure with no exception details, UA capture/truncation/opt-out, no password/email in Debug-level logs). Mutation check: the logging test fails as expected when Npgsql `Include Error Detail=true` is set.
- **Gates**: code-review not run; QA not run; security-privacy-reviewer not run.
- **Follow-ups**: Register returns an interim `201` + `Location: /api/me` with no body or cookie; S4 must add session + refresh token to the registration transaction and return `AuthenticatedResponse`. `/api/me` does not exist yet. ForwardedHeaders/KnownProxies not configured (rate-limit partition is the proxy IP behind a reverse proxy). Never enable Npgsql `Include Error Detail` (it would log emails from unique violations); consider a startup guard. Deviations: blocklist source/size, local-part threshold, extra framework problem codes (see the backend-developer report).

### 2026-11-27 — Design: parent registration, login, JWT/refresh rotation, TOTP MFA
- **Area**: backend / docs
- **By**: solution-architect
- **Change**: Added ADR-0001 (auth and token design, endpoints, error codes, rate limits, audit events, logging rules), ADR-0002 (TOTP MFA, recovery codes, Data Protection secret encryption), ADR-0003 (integration tests on Postgres via Testcontainers; remove Sqlite), ADR-0004 (DB conventions: schema per module, Guid v7, UTC; Family/FamilyMembership; family-scoping contract; Audit module). All Proposed.
- **Why**: Phase 1 backend identity (briefs 06, 08, 09; MVP goal "parent can securely create an account").
- **Verification**: Design only; no code written, nothing built or run.
- **Gates**: code-review n/a; QA n/a; security-privacy-reviewer should review the ADRs before slice S4.
- **Follow-ups**: user decisions 1–9 pending; slices S0–S8 to backend-developer; dashboard auth after S4.

### 2026-11-27 — Local Postgres container started
- **Area**: tooling
- **By**: main session
- **Change**: Started `backend-db-1` (postgres:17) via docker compose; database `familysafety` is empty (no migrations yet).
- **Verification**: `pg_isready` reports accepting connections.

### 2026-11-27 — Initial commit pushed
- **Area**: tooling
- **By**: main session
- **Change**: Branch renamed to `main`; commit `deae4c7` pushed to github.com/ViktorZafirovski91/ParentalControl.

### 2026-11-27 — Change logging introduced
- **Area**: tooling
- **By**: main session
- **Change**: Added this DEVLOG, automatic `activity.jsonl` file-change log via a PostToolUse hook (`.claude/hooks/log-change.mjs`), and logging rules in `CLAUDE.md` and the lead agent.
- **Why**: Need a full audit trail of changes across the development life cycle.
- **Verification**: Hook tested manually with sample input; not yet observed in a live agent session.
- **Gates**: n/a
- **Follow-ups**: The hook logs Write/Edit only; shell-made changes (mv, dotnet add, git) rely on DEVLOG entries.

### 2026-11-27 — Backend scaffold completed
- **Area**: backend
- **By**: main session
- **Change**: .NET 10 solution with API + xUnit test project; packages (Npgsql EF Core, Identity EF, JwtBearer, EF Design, Otp.NET, Mvc.Testing, EF Sqlite) pinned to 10.0.x; module folders (Identity, Devices, Activity, Classification, Policies, Alerts, Reporting, Audit); `AppDbContext`; `/health` endpoint; docker-compose Postgres; git repo moved to project root with `.gitignore`.
- **Why**: Foundation for Phase 1 (brief 06, 09). Latest packages (11.0.0) target .NET 11 only, so 10.0.x pinned.
- **Verification**: `dotnet build` 0 warnings/errors; `dotnet test` 1/1 passed. Postgres not started; no migrations yet.
- **Gates**: code-review not run; QA not run; security n/a (no auth yet).
- **Follow-ups**: Next slice — parent registration/login, JWT + refresh rotation, TOTP MFA.

### 2026-11-27 — Model routing and review/research agents
- **Area**: tooling
- **By**: main session
- **Change**: Set models per agent (Opus: lead, architect, developers, code-reviewer, security reviewer; Sonnet: QA, researcher). Added `code-reviewer` and `researcher` agents; gate order is code-review → QA → security.
- **Why**: User request: Opus for new development, Sonnet for simple tasks, QA and research.
- **Verification**: Frontmatter checked; agents not yet run.
- **Gates**: n/a

### 2026-11-27 — AI architecture and project structure
- **Area**: tooling / docs
- **By**: main session
- **Change**: Briefs moved to `docs/briefs/`; created `CLAUDE.md`, main agent `family-safety-lead`, subagents (architect, backend/android/dashboard developers, QA, security reviewer), skills `senior-software-engineer`, `senior-software-developer`, `senior-qa`; `.claude/settings.json` sets the lead as default agent.
- **Why**: Structure AI-assisted development around the briefs.
- **Verification**: Files created; Claude Code not yet restarted to load them.
- **Gates**: n/a
