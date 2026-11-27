# ADR-0003: API integration tests run against real PostgreSQL (Testcontainers)

- Status: **Accepted** (2026-11-27). Open item, non-blocking: confirm the CI provider supports Docker (see Consequences).
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted; implemented in S0), 2026-11-27 (security re-review fixes), 2026-11-27 (S4 review: attempt-guard tests and architecture test), 2026-11-27 (S5 reviews: guard contract and refresh tests reconciled)
- Related: brief 09 (API tests: authentication, authorization, validation, idempotency, rate limiting; security tests: token handling, access control), ADR-0001, ADR-0002, ADR-0004; `docs/decisions/auth-slice-plan.md`

## Context

The test project originally referenced `Microsoft.AspNetCore.Mvc.Testing` and `Microsoft.EntityFrameworkCore.Sqlite`. The auth slice depends on behaviour where SQLite and PostgreSQL diverge:
- **Schemas**: ADR-0004 puts each module in its own Postgres schema. SQLite ignores schemas.
- **`DateTimeOffset`**: EF Core on SQLite cannot translate comparisons or ordering on `DateTimeOffset` (`ExpiresAt > now`), which is exactly what session, refresh, and challenge expiry rely on. Postgres `timestamptz` stores microseconds, which changes how exact time boundaries can be tested (see "Time boundaries").
- **Concurrency primitives**: conditional `ExecuteUpdateAsync`, unique-violation handling, and row locks. Postgres raises SQLSTATE 23505 (`PostgresException`), SQLite raises a different exception type. SQLite has no `SELECT ... FOR UPDATE` and no `lock_timeout` (55P03), which the per-account attempt guard (ADR-0001) depends on. The register race, the atomic token consume, and the lockout counter must be tested against the real provider.
- **Cascades**: deleting a user cascade-deletes its sessions and refresh tokens; the refresh outcome for a deleted user depends on it.
- **Migrations**: Npgsql migrations cannot run on SQLite, so a SQLite suite would use `EnsureCreated` and leave the real migrations untested.
- `jsonb` (audit data), `bytea` lengths, and case-sensitivity semantics also differ.

## Options considered

1. **WebApplicationFactory + SQLite in-memory.** Fast, no Docker. But it tests a different database: false greens on exactly the risky paths above, and two provider code paths to maintain.
2. **WebApplicationFactory + PostgreSQL via Testcontainers (`Testcontainers.PostgreSql`).** Same engine and migrations as production. Needs Docker locally and in CI, plus about 3–8 s container start per test run.
3. **WebApplicationFactory + an externally provided Postgres (the docker-compose instance).** No new package. But it is stateful and shared, tests depend on manual setup, and CI parity is weaker.

## Decision

Option 2, as a two-tier strategy, plus architecture tests.

**Tier 1, unit tests (no DB, no host).** Pure logic, isolated behind small interfaces: refresh-token generation, parsing (malformed base64url rejected), and hashing, the rotation decision (fresh / superseded-in-grace / reuse / expired / membership-invalid; lockout is not an input, ADR-0001 X2) as a pure function of token, session, user, and membership state + `now`, TOTP verify + replay rule, recovery-code normalization, password validator, JWT claim composition, the `family_role` ↔ entity mapping, signing-key and CORS options validators, `Auth:Session` validation (`RotationGracePeriod` 0 .. 60 s), the client-address partition-key function (ADR-0001 M1), and `AccountAttemptOptions` validation (`RowLockTimeout` 1 ms .. 30 s). Uses `FakeTimeProvider` (`Microsoft.Extensions.TimeProvider.Testing`).

**Tier 2, API integration tests.** `WebApplicationFactory<Program>` subclass (`ApiFactory`):
- One Postgres container per test run (xUnit collection fixture `PostgresFixture`). Migrations are applied once with `Database.MigrateAsync()`, so the real migrations are tested.
- Isolation by **unique data per test** (random emails), not by truncation. Tests never assume an empty table. A test that needs a pristine DB creates its own database on the same container. No Respawn dependency.
- Config overrides through `ConfigureAppConfiguration`: connection string, a fixed test JWT signing key (admitted only in the `Testing` environment), an ephemeral Data Protection key directory under the test temp path, low rate limits for the rate-limit tests (a separate factory instance, because limiter state is per host). `Audit:RecordClientInfo` stays at its default (`false`); tests that cover IP/user-agent capture set it to `true` explicitly.
- `TimeProvider` replaced with `FakeTimeProvider` via `ConfigureTestServices` for expiry, lockout-end, and grace-window tests. JwtBearer lifetime: if the handler does not honour `TimeProvider`, expired-access-token tests use a token minted with past timestamps.
- `AccountAttemptOptions.RowLockTimeout` (default 2 s) is shortened per factory (`ConfigureTestServices`, e.g. 200 ms) only in the contention tests; it is not bound from configuration.
- HttpClient `BaseAddress = https://localhost` so `Secure` cookies round-trip through the client's cookie handling. Tests that need explicit control of cookies (reuse attacks, replaying an old token, malformed cookies, asserting that no `Set-Cookie` was sent) set the `Cookie` header manually with `HandleCookies = false`.
- A capturing `ILoggerProvider` collects all log output in the security tests, which assert that no issued secret appears (ADR-0001 logging rules), and that revocation log lines appear only for committed revocations.
- The existing `HealthEndpointTests` keeps proving that the host starts **without** a database (it does not use the Postgres fixture).

### Security test harness (required by the ADR-0001/0002 acceptance criteria)
- **Default client header**: the auth test client sends `X-Requested-With: fs-dashboard` by default. CSRF tests use a client without it, and send small bodies so the 8 KB cap (413) never masks the CSRF result (ADR-0001 precedence 429 → 413 → CSRF 403).
- **Remote address injection**: TestServer has no real socket peer. A test-only `IStartupFilter` registered in `ConfigureTestServices` sets `HttpContext.Connection.RemoteIpAddress` from a test-only header (`X-Test-Remote-Ip`) **before** `UseForwardedHeaders` runs. That lets the forwarded-headers tests (spoofed `X-Forwarded-For` from an unlisted peer, honoured header from a listed proxy, IPv6 /64 grouping) run in-process. The filter and header exist only in the test assembly and must never be referenced from the API project.
- **Token forging helper**: builds JWTs for the H3 negative tests (`alg: none`, wrong key, HS512, wrong `iss`/`aud`, missing `exp`, unknown/missing `kid`, past timestamps, unknown or missing `family_role`). It lives in the test project only.
- **MFA-enabled user seeding**: before S6 exists, the H1 test seeds a user through `UserManager` with `TwoFactorEnabled = true` and a secret protected by the host's own `IDataProtectionProvider`.
- **MFA probe endpoint**: until real `ParentMfa` endpoints exist, a test-only startup filter maps `GET /__test/mfa-probe` with no explicit policy, so it inherits the fallback policy. It is used to assert 403 `mfa_required` for `pwd`-only tokens.
- **Endpoint enumeration (C1)**: a test resolves `EndpointDataSource` from the host and computes the **effective** policy of every endpoint, Minimal API and `MapControllers` alike, as the authorization middleware does (`IAllowAnonymous` → anonymous; else `AuthorizationPolicy.CombineAsync` over `IAuthorizeData` and `AuthorizationPolicy` metadata; null → `FallbackPolicy`). It asserts on requirements, not names: `AllowAnonymous` only on the anonymous auth endpoints and `/health`; the `Parent` policy only on the ADR-0002 `Parent` allow-list; every other endpoint carries the MFA requirement. It also asserts that `AuthorizationOptions.DefaultPolicy` and `FallbackPolicy` are both `ParentMfa`, which is what makes a bare `[Authorize]` count as `ParentMfa`. The probe endpoint is excluded. Full rules: ADR-0001 "Authorization policies". The accepted anonymous 401 on unknown routes / 405 / 415 is asserted as such, so a change is noticed.
- **Startup-guard tests**: build the host with environment `Production` and deliberately incomplete config (signing key, forwarded-headers mode, CORS origins, Data Protection path), then assert that startup fails with an options-validation error and that the error message contains no secret value.

### Attempt-guard tests (normative; ADR-0001 H1, ADR-0002 guard rule)
Integration tests on the real Postgres container (`LoginConcurrencyTests`, `LoginTests`); S6/S7 add the same pattern for setup, confirm, `login/mfa`, and regenerate.
- **20-parallel burst**: 20 concurrent wrong passwords on one account → no 500; exactly 9 × 401 and 11 × 423; the account is locked; exactly one `auth.lockout.started`; 9 `bad_password` and 10 `locked` audits; a correct password afterwards is 423. This is the test that fails on the old `UserManager` lockout calls (lost increments, concurrency-stamp 500s, duplicate lockout events).
- **Correct login during a burst**: wrong and correct attempts in parallel → only 200 or 401, never 500; every correct attempt succeeds (while under the limit).
- **Contention (fail closed)**: a separate `NpgsqlConnection` holds `SELECT ... FOR UPDATE` on the user row in an open transaction; with `RowLockTimeout` shortened, a correct-password login returns 401 `invalid_credentials`, sets no cookie, creates no session or `auth.login.succeeded`, and audits `auth.login.failed` (`contended`). A second variant makes a **later** statement of the attempt hit `55P03` (e.g. a lock held on a row the attempt writes) and asserts the same `contended` outcome. S5 has the inverse: refresh succeeds while the user row lock is held.
- **Credential snapshot**: a hasher or interceptor changes `PasswordHash`/`SecurityStamp` between verification and lock once → the attempt re-verifies and completes normally; twice → fail-closed `contended`, no session.
- **One hash per attempt**: a counting `IPasswordHasher` decorator asserts exactly one verification for unknown email, malformed email, and wrong password (no credential change), and that the dummy hash came from the injected hasher.
- **Over-long password**: a 129-character password for a known account is 401 `invalid_credentials` and leaves the counter unchanged (audit `password_too_long`).
- **`LockoutEnabled = false`**: a seeded user with the flag off is still counted and locked at 10; a warning (user Guid only) is logged.
- **Fake-clock lockout**: with `FakeTimeProvider` injected, 10 failures lock the account; a correct password is 423; after advancing the clock past 15 minutes the correct password succeeds. Also covered: `retryAfter` computed from the fake clock, and a pre-enrollment full login resets the counter while an MFA user's correct password does not.
- **Startup validation**: `RowLockTimeout` of 0 or above 30 s fails startup.

### Refresh and revocation tests (S5)
- **Time boundaries**: timestamps are stored with microsecond precision, so grace-window and expiry boundaries are tested on both sides with a clear margin: the 15 s grace window at `15 s − 1 ms` (superseded) and `16 s` (reuse), never at exactly 15 s.
- **Concurrent consume**: two refreshes of one token in parallel → exactly one 200, the other `refresh_token_superseded` (no revoke, no `Set-Cookie`), also when the fake clock is beyond the grace window.
- **Malformed cookie (QA D1)**: non-base64url, wrong length, and empty cookies → refresh 401 `invalid_refresh_token`, logout 204, never 500.
- **Deleted user**: refresh → 401 `invalid_refresh_token` (cascade).
- **Ambient transaction**: `RevokeAllSessions` inside an open transaction starts no nested transaction, and a rollback of the outer transaction leaves sessions unrevoked and writes no audit or revocation log line.
- **Logout credentials**: cookie and bearer `sid` each revoke only their own session; logout-all is rate-limited and writes no `auth.sessions.revoked_all` when nothing was revoked.

### Architecture tests (normative)
- **Lockout API ban**: no code in the API assembly outside `Modules/Identity/Lockout/` (namespace `FamilySafety.Api.Modules.Identity.Lockout`) references `UserManager.IsLockedOutAsync`, `AccessFailedAsync`, `ResetAccessFailedCountAsync`, or `SetLockoutEndDateAsync`. Implementation: scan the API assembly's IL for call/callvirt to those `UserManager<T>` methods (e.g. via `System.Reflection.Metadata`), or a source scan of `backend/src/**/*.cs` as a fallback; either way it must fail on a direct call in any other namespace. It runs in every slice from S4 on.
- **Test infrastructure stays out of the API**: the API assembly references none of the test-only types (remote-IP filter, probe endpoint).
- **No `SignInManager`**: covered by the DI resolution test (ADR-0001 H1).

**Removed** the `Microsoft.EntityFrameworkCore.Sqlite` package from the test project. **Added** `Testcontainers.PostgreSql` and `Microsoft.Extensions.TimeProvider.Testing` (done in S0, DEVLOG 2026-11-27).

Docker-unavailable behaviour: integration tests **fail** with a clear message (not silently skip), so CI cannot go green without running them. The tests use a `postgres` image tag that matches docker-compose (`postgres:17`).

## Consequences
- Docker is required on developer machines and CI runners. Open item: confirm the CI provider supports Docker (GitHub Actions ubuntu runners do; some Windows-hosted runners do not).
- The suite is slower than SQLite by seconds per run, not per test. The contention tests add up to one (shortened) `RowLockTimeout` each.
- One provider code path, and migrations are exercised on every run.
- The parallel-burst tests depend on the connection pool having at least ~20 connections in the test host; when `Maximum Pool Size` is set in S8, the test factory must keep enough headroom or the test must assert `contended` outcomes explicitly.
- The test-only startup filters (remote IP, probe endpoint) are a small amount of test infrastructure that must never leak into the API project. The architecture test covers it.

## Alternatives
Options 1 and 3 above. SQLite may still be used later for a pure in-process smoke test, never as the authority for persistence behaviour. For the lockout ban, a Roslyn analyzer was considered and deferred (more setup than one test); an architecture-test library (NetArchTest/ArchUnitNET) is acceptable if it can detect method-level references, not just type dependencies.

## What would change this decision
CI without Docker and no hosted Postgres service, or a suite so large that container startup dominates (then use a template-database-per-class approach instead).

## Review log
- 2026-11-27: Proposed by solution-architect. Implemented in S0 (PostgresFixture, ApiFactory, CapturingLoggerProvider; 74 tests green).
- 2026-11-27: Security-privacy review: added the security test harness needed for H1, H2, H3, M1, M3, and M4 and for the mandatory-MFA enforcement tests (remote-IP injection, token forging, MFA probe endpoint, endpoint enumeration, startup-guard tests). `Audit:RecordClientInfo` defaults to false in tests to match the user decision. Status set to Accepted.
- 2026-11-27: Security re-review fixes. C1: enumeration test defined on the effective policy (including `MapControllers`) and on requirements; `DefaultPolicy`/`FallbackPolicy` pinning asserted. C2: CSRF tests use small bodies. X2: lockout removed from the rotation-decision inputs. (b): `family_role` mapping unit tests and forged unknown-role tokens.
- 2026-11-27: S4 reviews (committed 6c981db, 420 tests). Added the attempt-guard test set (20-parallel burst with exact 401/423 split and one lockout event, correct-login-during-burst, row-lock contention fail-closed, one hash per attempt, over-long password, fake-clock lockout, credential-changed-under-lock) and the architecture test banning `IsLockedOutAsync`/`AccessFailedAsync`/`ResetAccessFailedCountAsync`/`SetLockoutEndDateAsync` outside `Modules/Identity/Lockout/`. Row locks added to the Postgres-only rationale.
- 2026-11-27: S5 reviews (461 tests). Guard tests aligned with the implemented contract: snapshot re-verify once then `contended`, `55P03` on a later statement, `LockoutEnabled = false` still locked, `RowLockTimeout` 1 ms .. 30 s (default 2 s). New "Refresh and revocation tests": microsecond-safe grace boundary (15 s − 1 ms / 16 s), concurrent-consume loser always superseded, malformed cookie (QA D1), deleted user → `invalid_refresh_token`, ambient-transaction revocation, logout credential separation, silent logout-all. Cascades and test-key-only-in-`Testing` noted; the former S8 test additions for commit-time 55P03 and `LockoutEnabled` are now covered.
