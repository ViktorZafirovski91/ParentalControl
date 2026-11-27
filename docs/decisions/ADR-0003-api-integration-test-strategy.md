# ADR-0003: API integration tests run against real PostgreSQL (Testcontainers)

- Status: **Accepted** (2026-11-27). Open item, non-blocking: confirm the CI provider supports Docker (see Consequences).
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted; implemented in S0), 2026-11-27 (security re-review fixes)
- Related: brief 09 (API tests: authentication, authorization, validation, idempotency, rate limiting; security tests: token handling, access control), ADR-0001, ADR-0002, ADR-0004; `docs/decisions/auth-slice-plan.md`

## Context

The test project originally referenced `Microsoft.AspNetCore.Mvc.Testing` and `Microsoft.EntityFrameworkCore.Sqlite`. The auth slice depends on behaviour where SQLite and PostgreSQL diverge:
- **Schemas**: ADR-0004 puts each module in its own Postgres schema. SQLite ignores schemas.
- **`DateTimeOffset`**: EF Core on SQLite cannot translate comparisons or ordering on `DateTimeOffset` (`ExpiresAt > now`), which is exactly what session, refresh, and challenge expiry rely on.
- **Concurrency primitives**: conditional `ExecuteUpdateAsync` and unique-violation handling. Postgres raises SQLSTATE 23505 (`PostgresException`), SQLite raises a different exception type. The register race and the atomic token consume must be tested against the real provider.
- **Migrations**: Npgsql migrations cannot run on SQLite, so a SQLite suite would use `EnsureCreated` and leave the real migrations untested.
- `jsonb` (audit data), `bytea` lengths, and case-sensitivity semantics also differ.

## Options considered

1. **WebApplicationFactory + SQLite in-memory.** Fast, no Docker. But it tests a different database: false greens on exactly the risky paths above, and two provider code paths to maintain.
2. **WebApplicationFactory + PostgreSQL via Testcontainers (`Testcontainers.PostgreSql`).** Same engine and migrations as production. Needs Docker locally and in CI, plus about 3–8 s container start per test run.
3. **WebApplicationFactory + an externally provided Postgres (the docker-compose instance).** No new package. But it is stateful and shared, tests depend on manual setup, and CI parity is weaker.

## Decision

Option 2, as a two-tier strategy.

**Tier 1, unit tests (no DB, no host).** Pure logic, isolated behind small interfaces: refresh-token generation and hashing, the rotation decision (fresh / superseded-in-grace / reuse / expired / membership-invalid; lockout is not an input, ADR-0001 X2) as a pure function of token, session, user, and membership state + `now`, TOTP verify + replay rule, recovery-code normalization, password validator, JWT claim composition, the `family_role` ↔ entity mapping, signing-key and CORS options validators, the client-address partition-key function (ADR-0001 M1). Uses `FakeTimeProvider` (`Microsoft.Extensions.TimeProvider.Testing`).

**Tier 2, API integration tests.** `WebApplicationFactory<Program>` subclass (`ApiFactory`):
- One Postgres container per test run (xUnit collection fixture `PostgresFixture`). Migrations are applied once with `Database.MigrateAsync()`, so the real migrations are tested.
- Isolation by **unique data per test** (random emails), not by truncation. Tests never assume an empty table. A test that needs a pristine DB creates its own database on the same container. No Respawn dependency.
- Config overrides through `ConfigureAppConfiguration`: connection string, a fixed test JWT signing key, an ephemeral Data Protection key directory under the test temp path, low rate limits for the rate-limit tests (a separate factory instance, because limiter state is per host). `Audit:RecordClientInfo` stays at its default (`false`); tests that cover IP/user-agent capture set it to `true` explicitly.
- `TimeProvider` replaced with `FakeTimeProvider` via `ConfigureTestServices` for expiry, lockout-end, and grace-window tests. JwtBearer lifetime: confirm during slice S4 whether the handler honours `TimeProvider`. If not, expired-access-token tests use a token minted with past timestamps.
- HttpClient `BaseAddress = https://localhost` so `Secure` cookies round-trip through the client's cookie handling. Tests that need explicit control of cookies (reuse attacks, replaying an old token, asserting that no `Set-Cookie` was sent) set the `Cookie` header manually with `HandleCookies = false`.
- A capturing `ILoggerProvider` collects all log output in the security tests, which assert that no issued secret appears (ADR-0001 logging rules).
- The existing `HealthEndpointTests` keeps proving that the host starts **without** a database (it does not use the Postgres fixture).

### Security test harness (required by the ADR-0001/0002 acceptance criteria)
- **Default client header**: the auth test client sends `X-Requested-With: fs-dashboard` by default. CSRF tests use a client without it, and send small bodies so the 8 KB cap (413) never masks the CSRF result (ADR-0001 precedence 429 → 413 → CSRF 403).
- **Remote address injection**: TestServer has no real socket peer. A test-only `IStartupFilter` registered in `ConfigureTestServices` sets `HttpContext.Connection.RemoteIpAddress` from a test-only header (`X-Test-Remote-Ip`) **before** `UseForwardedHeaders` runs. That lets the forwarded-headers tests (spoofed `X-Forwarded-For` from an unlisted peer, honoured header from a listed proxy, IPv6 /64 grouping) run in-process. The filter and header exist only in the test assembly and must never be referenced from the API project.
- **Token forging helper**: builds JWTs for the H3 negative tests (`alg: none`, wrong key, HS512, wrong `iss`/`aud`, missing `exp`, unknown/missing `kid`, past timestamps, unknown or missing `family_role`). It lives in the test project only.
- **MFA-enabled user seeding**: before S6 exists, the H1 test seeds a user through `UserManager` with `TwoFactorEnabled = true` and a secret protected by the host's own `IDataProtectionProvider`.
- **MFA probe endpoint**: until real `ParentMfa` endpoints exist, a test-only startup filter maps `GET /__test/mfa-probe` with no explicit policy, so it inherits the fallback policy. It is used to assert 403 `mfa_required` for `pwd`-only tokens.
- **Endpoint enumeration (C1)**: a test resolves `EndpointDataSource` from the host and computes the **effective** policy of every endpoint, Minimal API and `MapControllers` alike, as the authorization middleware does (`IAllowAnonymous` → anonymous; else `AuthorizationPolicy.CombineAsync` over `IAuthorizeData` and `AuthorizationPolicy` metadata; null → `FallbackPolicy`). It asserts on requirements, not names: `AllowAnonymous` only on the anonymous auth endpoints and `/health`; the `Parent` policy only on the ADR-0002 `Parent` allow-list; every other endpoint carries the MFA requirement. It also asserts that `AuthorizationOptions.DefaultPolicy` and `FallbackPolicy` are both `ParentMfa`, which is what makes a bare `[Authorize]` count as `ParentMfa`. The probe endpoint is excluded. Full rules: ADR-0001 "Authorization policies".
- **Startup-guard tests**: build the host with environment `Production` and deliberately incomplete config (signing key, forwarded-headers mode, CORS origins, Data Protection path), then assert that startup fails with an options-validation error and that the error message contains no secret value.

**Removed** the `Microsoft.EntityFrameworkCore.Sqlite` package from the test project. **Added** `Testcontainers.PostgreSql` and `Microsoft.Extensions.TimeProvider.Testing` (done in S0, DEVLOG 2026-11-27).

Docker-unavailable behaviour: integration tests **fail** with a clear message (not silently skip), so CI cannot go green without running them. The tests use a `postgres` image tag that matches docker-compose (`postgres:17`).

## Consequences
- Docker is required on developer machines and CI runners. Open item: confirm the CI provider supports Docker (GitHub Actions ubuntu runners do; some Windows-hosted runners do not).
- The suite is slower than SQLite by seconds per run, not per test.
- One provider code path, and migrations are exercised on every run.
- The test-only startup filters (remote IP, probe endpoint) are a small amount of test infrastructure that must never leak into the API project. A review check covers it.

## Alternatives
Options 1 and 3 above. SQLite may still be used later for a pure in-process smoke test, never as the authority for persistence behaviour.

## What would change this decision
CI without Docker and no hosted Postgres service, or a suite so large that container startup dominates (then use a template-database-per-class approach instead).

## Review log
- 2026-11-27: Proposed by solution-architect. Implemented in S0 (PostgresFixture, ApiFactory, CapturingLoggerProvider; 74 tests green).
- 2026-11-27: Security-privacy review: added the security test harness needed for H1, H2, H3, M1, M3, and M4 and for the mandatory-MFA enforcement tests (remote-IP injection, token forging, MFA probe endpoint, endpoint enumeration, startup-guard tests). `Audit:RecordClientInfo` defaults to false in tests to match the user decision. Status set to Accepted.
- 2026-11-27: Security re-review fixes. C1: enumeration test defined on the effective policy (including `MapControllers`) and on requirements; `DefaultPolicy`/`FallbackPolicy` pinning asserted. C2: CSRF tests use small bodies. X2: lockout removed from the rotation-decision inputs. (b): `family_role` mapping unit tests and forged unknown-role tokens.
