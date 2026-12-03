# ADR-0005: Auth hardening for S8 (attempt gate and pool budget, Testing guard, session cap, audit schema, Data Protection in production, M2 design)

- Status: **Accepted** (2026-12-01, after the S8a gates; earlier: Proposed, revised the same day after the security-privacy design review (R1–R9; see the review log). Becomes Accepted after the security-privacy-reviewer pass on S8a. Sub-slices S8a–S8g in `auth-slice-plan.md` implement it.
- Date: 2026-12-01
- Deciders: solution-architect (proposal); user for the open questions at the end; security-privacy-reviewer (gate)
- Related: ADR-0001 (attempt guard, rate limits, pre-production gates G-pool, G-testing-env, L4, L8, M2), ADR-0002 (Data Protection, MFA audit, MfaReset gate; **decision 5 changes its "unreadable secret counts as a wrong code" consequence**), ADR-0003 (test harness), ADR-0004 (audit contract, L1, L2); briefs 06 (rate limits, audit, encrypted backups), 08 (MFA, audit trail, encryption at rest, legal review per jurisdiction), 09 (API tests incl. rate limiting, security tests)

## Context

S0–S7 are done (f3ce2c3, 764 tests). Before the auth module can be called production-ready, the pre-production gates in ADR-0001/0002/0004 that sit on the auth path must be closed or turned into concrete designs:

- **G-pool.** Per-partition (per-IP) rate limits do not bound the number of attempts in flight across all partitions. Every attempt can hold a pooled connection while it waits up to `RowLockTimeout` (2 s) for a user row lock. A distributed burst can exhaust the Npgsql pool (default 100) and take refresh and every other endpoint down with it.
- **G-testing-env.** The environment name `Testing` admits the public test signing keys and relaxes the forwarded-headers guard. A production host started with `ASPNETCORE_ENVIRONMENT=Testing` would accept forged tokens.
- **L8 session cap.** Sessions per user are unbounded. Revoke-all writes one audit row per session while holding the user row lock, so audit volume and lock hold time are unbounded too.
- **MFA audit shape and L2.** Brief 07 access history needs `FamilyId` and `Data.step` on every MFA event. Today audit `Data` has a key allow-list and a "code-like string" rule, but no per-event value rules. `auth.mfa.reset` currently stores a free-form ticket string with actor `system`.
- **Data Protection.** The key ring protects every TOTP secret. Today it is a plaintext XML key ring on a mounted volume: no key-at-rest protection, no backup rule, no alert, default file permissions.
- **M2.** The 10 failures / 15 min lockout leaves about 8% per month of TOTP guessing success for an attacker who knows the password, and the parent never learns about it.

Facts from the code that shape the design:
- Sessions are created only in `register` (new user, no other sessions), `login` (pre-enrollment, inside `AccountAttemptScope`), `login/mfa` (inside the scope), and `mfa/totp/confirm` (inside the scope, after revoke-all). Refresh rotates tokens but never creates a session. So every session creation that can exceed a cap already runs under the user row lock.
- `SessionRevocation.RevokeAllSessionsAsync` revokes every row with `RevokedAt IS NULL`, including sessions that already expired (idle or absolute) but were never revoked.
- Refresh reads the session and checks expiry (`SessionRefresh.cs:66-72`), then slides it with an UPDATE guarded **only** by `RevokedAt IS NULL` (`SessionRefresh.cs:133-137`), using the `now` captured at the read. A revocation that skips a row because it already looks expired can therefore be undone by a refresh that read the row while it was still live (R1, decision 3).
- The presented-cookie revocation (`logout` reason) runs after the login commit, outside the scope.
- Registration opens its transaction, and so takes a pooled connection, **before** `UserManager.CreateAsync`. That call runs the password validators (including the in-memory common-password list) and PBKDF2 hashing (`ParentRegistration.cs:48-53`). The transaction sets no `lock_timeout`, and `register` is outside every concurrency bound (R2, decision 1).
- The CSRF check (`CsrfProtection.cs`) is an **endpoint filter**, like the planned attempt gate. Minimal-API parameter binding runs **before** endpoint filters, so a malformed JSON body (400 `invalid_request`) or a wrong content type (415) is rejected before the CSRF check and before any gate (R4, decision 1).
- EF Core is configured with `UseNpgsql(connectionString)` (`Program.cs:31`), so the Npgsql data source has no explicit name (R9, decision 7).
- An unreadable stored TOTP secret is treated as a wrong code (`MfaCodeVerifier.TryVerify`, EventId 1037). It counts toward the account lockout and the challenge's `FailedAttempts` (ADR-0002 Consequences).
- `DatabaseOptionsValidator` already refuses `Include Error Detail` outside Development (L1 is implemented and tested).
- The audit `ActorType` column has a check constraint (`parent`, `anonymous`, `system`); `operator` needs a migration.
- `AllowedHosts` is `*` in `appsettings.json`; there is no `UseHsts`. The forwarded-headers middleware trusts only `X-Forwarded-For` and `X-Forwarded-Proto` (`ForwardedHeadersSetup.cs:112`), not `X-Forwarded-Host`.
- Constraints: single instance, in-memory limiters, no Redis (brief 06); no secrets or personal data in logs (CLAUDE.md rule 6); no new data collection.

## Decision 1: G-pool, attempt gate and connection-pool budget

### Options
1. **Built-in `RateLimiterOptions.GlobalLimiter`** with a concurrency partition for requests whose endpoint has the `auth-login` or `auth-mfa` policy. Little code and it reuses the 429 path. But the global limiter runs **before** the per-partition limiter, so one client's excess requests take queue slots before the per-IP limiter would have rejected them. They also take slots before the CSRF and body-cap checks. Telling the two rejections apart in `OnRejected` depends on lease metadata.
2. **Attempt-gate endpoint filter** (chosen). Each gated endpoint gets one in-process `ConcurrencyLimiter` per gate (`login`, `mfa`, `register`), applied as an endpoint filter that wraps the handler. It runs after the per-IP limiter (429), the body cap (413), authentication/authorization, parameter binding (400/415) and the CSRF filter. Only requests that would really run an attempt compete for permits.
3. **Semaphore around the DB transaction only** (inside the services). This bounds connections most precisely but does not bound concurrent PBKDF2 hashing (CPU). It also needs changes in five services, and it rejects after work has already started.

### Decision
Option 2.

- **Gates.**
  - `login` gate: `POST /api/auth/login`.
  - `mfa` gate: `login/mfa`, `mfa/totp/setup`, `mfa/totp/confirm`, `mfa/recovery-codes/regenerate` (every endpoint with the `auth-mfa` policy).
  - `register` gate (R2): `POST /api/auth/register`.
  - The gates are separate, so a login flood cannot starve parents who are halfway through `login/mfa`, and a registration flood cannot starve either.
  - `token/refresh`, `logout`, `logout-all` and `/api/me` are **not** gated: refresh never takes the user row lock (X2), so a gated login flood cannot sign out a signed-in parent. Their pool use is covered by `NonAttemptConnectionReserve` and by the pool-acquisition timeout mapping below (R3).
- **Registration (R2): a third, small gate, not "hash before the transaction".**
  - Chosen: the `register` gate (default 4 permits) is part of the pool budget. The registration transaction also sets `SET LOCAL lock_timeout` to `RowLockTimeout`. A `55P03` there (a concurrent registration of the same email holding the unique-index entry) returns the same 503 `service_busy` body. The client retries and then gets 201 or 409, the 409 being the already-accepted registration enumeration.
  - Why: registration is the only remaining path that runs PBKDF2 and holds a connection outside every bound. The gate bounds **both** CPU and connections, reuses the tested gate machinery, and keeps Identity's own validate → hash → store order inside `CreateAsync` untouched.
  - Rejected: moving validation and hashing before `BeginTransactionAsync` (`PasswordValidators` + `PasswordHasher` by hand, then `CreateAsync(user)` without a password). It shortens the connection hold, but concurrent hashing stays unbounded, `register` stays outside the budget formula, and we would re-implement part of `CreateAsync` (a risk of skipping a validator on a future Identity upgrade).
- **Placement.** Endpoint filter, registered **after** the CSRF filter, wrapping the whole handler. The lease is released when the handler returns its `IResult`, so it covers hashing, the scope, the post-rollback `contended` audit write and session issuance. Marker metadata `AttemptGateMetadata(gate)` is put on each gated endpoint.
- **Limiter.** `System.Threading.RateLimiting.ConcurrencyLimiter` per gate (singleton), `QueueProcessingOrder.OldestFirst`. The acquire uses a linked token: `RequestAborted` plus `QueueTimeout`.
- **Config** (`Auth:AttemptGate`, validated at startup):

| Key | Default | Range |
|---|---|---|
| `Login:PermitLimit` | 16 | 1 .. 128 |
| `Login:QueueLimit` | 32 | 0 .. 256 |
| `Mfa:PermitLimit` | 16 | 1 .. 128 |
| `Mfa:QueueLimit` | 32 | 0 .. 256 |
| `Register:PermitLimit` | 4 | 1 .. 32 |
| `Register:QueueLimit` | 8 | 0 .. 64 |
| `QueueTimeout` | 2 s | 0 .. 10 s; must be > 0 when any `QueueLimit` > 0 |
| `RetryAfter` | 2 s | 1 .. 60 s |
| `NonAttemptConnectionReserve` | 16 | 4 .. 512 |

- **Saturation response.**
  - When there is no permit and the queue is full, or the queue wait exceeds `QueueTimeout`, the response is **503 `service_busy`**, `Retry-After: <RetryAfter seconds>`, `Cache-Control: no-store`, problem body `{ type, title: "The service is busy. Try again shortly.", status: 503, code: "service_busy", traceId }`. No `Set-Cookie`.
  - The handler never runs: nothing is counted, no lockout, no challenge attempt, **no audit row**.
  - 503 is used rather than 429 because the cause is server-wide load, not the caller's rate. Clients treat it like 429: show a generic "busy, try again" and retry after `Retry-After`. A client abort while queued ends the request without a response body and without any state change.
  - **Logging and alerting (R4).** `AttemptGateRejected` (EventId 1050, Debug, gate name only) stays for local diagnosis, but Debug is not collected in production. **Alerting uses the `familysafety.auth.gate.rejected` metric.** In addition, `AttemptGateSaturated` (EventId **1051**, Warning) is logged at most once per minute per gate, with the gate name and the number of rejections since the last 1051 line. No user, email, IP or session id.
- **Pool-acquisition timeout on every path (R3).**
  - Ungated paths (refresh, logout, logout-all, `/api/me`, future feature endpoints) can still wait for a pooled connection when the pool is exhausted (for example by a slow query). Npgsql then throws an `NpgsqlException` with an inner `TimeoutException` after the connection-string `Timeout`.
  - That case maps to the **same 503 `service_busy` body and headers** as the gate (`Retry-After`, `no-store`, no `Set-Cookie`), not to a 500.
  - Mechanism: an EF Core `DbConnectionInterceptor` (`ConnectionFailed`/`ConnectionFailedAsync`) rethrows a connection-open failure whose exception chain contains a `TimeoutException` as a typed `DatabaseConnectionUnavailableException`. The typed exception carries no inner exception and no message text from Npgsql. An `IExceptionHandler` maps it to the 503.
  - Only connection **open** is mapped. Command timeouts and other `NpgsqlException`s stay 500 (they indicate a different fault).
  - Log `DatabaseConnectionOpenTimedOut` (EventId **101**, Infrastructure range, Warning, at most once per minute, with a count). It logs the exception **type name** only, never the exception object or its message, because Npgsql connection errors can contain the host or database name. Metric `familysafety.db.connection_open_timeouts` (counter, no tags).
  - The same mapping applies on gated paths (a permit holder that cannot get a connection also gets 503).
- **Not an enumeration oracle.**
  - Parameter binding runs before every endpoint filter, so a malformed JSON body or a wrong content type gets 400 `invalid_request` / 415 before the CSRF filter and before the gate, whatever the email. Such a request never takes a permit. Correction of the earlier text: the gate does **not** run before model binding.
  - The gate is keyed only on the gate name, never on the email, account or IP. Known email, unknown email, malformed email (well-formed JSON), over-long password and invalid `mfaToken` therefore get byte-identical 503 bodies (apart from `traceId`) with identical headers. The unknown-email path (dummy hash) takes a permit exactly like the known path.
  - The pool-timeout 503 is likewise independent of the account. A test asserts both.
- **Precedence** (updates ADR-0001 C2; verified against the code): 429 (per-IP) → 413 (body cap) → 401/403 (bearer, `mfa_required`) → **400/415 (parameter binding)** → 403 `csrf_header_missing` → **503 `service_busy`** → handler. A pool-acquisition timeout inside the handler also gives 503.
  - The security review proposed 403 CSRF before 400 binding. That is not what the framework does: both checks are endpoint filters and binding precedes them. The difference has no security effect (a cross-site request with a malformed body changes no state and sets no cookie). If the 403-first order is wanted, the CSRF check must move to a middleware keyed on `CsrfHeaderRequiredMetadata` (see "What would change these decisions"). S8d pins the actual order in a test.
- **Pool budget.** Every in-flight attempt holds at most one pooled connection at a time (one scoped `AppDbContext`). The pool must therefore satisfy `Maximum Pool Size >= Login.PermitLimit + Mfa.PermitLimit + Register.PermitLimit + NonAttemptConnectionReserve` (defaults: 16 + 16 + 4 + 16 = **52**).
  - New validator `ConnectionPoolBudgetValidator : IValidateOptions<DatabaseOptions>` in the Identity module (Identity owns the budget, Infrastructure stays independent). It reads `IOptions<AttemptGateOptions>`.
  - **All environments:** the effective `MaxPoolSize` (Npgsql default 100 when unset) must be at least the budget.
  - **Outside Development and Testing:** `Maximum Pool Size` must be set explicitly in the connection string, and `Timeout` (connection acquisition, including the wait for a pooled connection) must be set explicitly to 1 .. 30 s.
  - Failure messages name the keys and the computed budget, never the connection string.
  - Recommended production string fragment: `Maximum Pool Size=64;Timeout=5`. PostgreSQL `max_connections` must be at least 64 plus migrations and admin headroom (the default of 100 is enough for one instance).
- **Interaction with `RowLockTimeout` and the per-account lock.**
  - Worst-case latency of one gated attempt = `QueueTimeout` (2 s) + up to 2 hash rounds (about 0.1–0.2 s) + `RowLockTimeout` (2 s) + a few statements. That is about 4.5 s, well under client timeouts.
  - Hashing happens before the lock, so a permit covers CPU (hash) and the connection (lock wait plus hold).
  - **Residual (accepted until M2):** one hot account can pin up to `PermitLimit` permits of a gate for up to `RowLockTimeout` each, because attempts on that account queue on its row lock. The pinning is now bounded (16 permits × about 2 s), not unbounded, and other accounts get 503 instead of starving the pool. The M2 per-account limiter (5 per minute per account) caps it at about 5. A per-account in-flight cap inside the gate was considered and rejected: rejecting before the hash creates a known/unknown timing difference, and hashing first gives almost no saving.
- **Measuring attempt latency** (to re-check `RowLockTimeout`). Meter `FamilySafety.Auth`. Tags are only `gate` (`login`, `mfa`, `register`), `step` (`login`, `login_mfa`, `setup`, `confirm`, `regenerate`, `register`; `register` is a metric step only, not an audit `step`) and `outcome` (`success`, `failure`, `locked`, `contended`, `expired`, `unavailable`). Never a user id, email, IP or session id.
  - `familysafety.auth.attempt.duration` (histogram, s): handler start to result.
  - `familysafety.auth.attempt.lock_wait` (histogram, s): `BeginAsync` start until `FOR UPDATE` returns (or `55P03`).
  - `familysafety.auth.attempt.lock_hold` (histogram, s): lock granted until commit or dispose.
  - `familysafety.auth.gate.in_flight`, `familysafety.auth.gate.queued` (up-down counters, tag `gate`); `familysafety.auth.gate.rejected` (counter, tag `gate`).
  - Npgsql's own pool metrics (`db.client.connections.usage`, `.pending_requests`) and the ASP.NET Core rate-limiting metrics are used as they are. Their pool-name tag comes from the fixed data source name (decision 7).
  - **Re-check rule.** `RowLockTimeout` stays 2 s as long as p99 `lock_hold` ≤ 200 ms (2 s ≥ 10 × hold, so about 10 queued attempts on one account still succeed). If p99 `lock_hold` > 200 ms, something slow runs under the lock (bug: investigate, do not raise the timeout). If production shows gate saturation caused by one account, lower it to `max(500 ms, 10 × p99 lock_hold)`.
  - The measurement run (S8d) is a manual, non-CI profile, recorded in DEVLOG with p50/p95/p99 values. Setup: Release build, Testcontainers Postgres. Profile: (a) 200 sequential correct logins; (b) 32 concurrent workers, 1,000 mixed attempts over 50 accounts; (c) a 20-way burst on one account; (d) 500 `login/mfa` attempts mixed with (b).

### Tests (S8d)
- Options validation: each range bound in the table (including `Register:*`), below and above; `QueueTimeout = 0` with any `QueueLimit > 0` fails.
- Pool budget: `Maximum Pool Size` below the budget (52 with defaults, register included) fails startup in every environment. Missing `Maximum Pool Size` or `Timeout` fails startup in Production and Staging and passes in Development and Testing. Messages contain no connection-string fragment (password sentinel absent).
- Saturation: with `Login:PermitLimit=1`, `QueueLimit=0`, and a long `RowLockTimeout`, hold a user's row lock from another connection, start one login for that user (it blocks), then send a second login → 503 `service_busy` with `Retry-After: 2`, `no-store`, no `Set-Cookie`, and no new audit row or counter change.
- Oracle: under the same saturation, known email + wrong password, unknown email, malformed email and a 129-character password all give byte-identical 503 bodies (minus `traceId`) and identical header sets. A **malformed JSON** body under saturation gives 400 `invalid_request` (not 503), identical for every email, and takes no permit (`gate.in_flight` unchanged).
- Queue: with `PermitLimit=1`, `QueueLimit=1`, `QueueTimeout=200 ms`, the queued request gets 503 after about 200 ms if the permit is not freed, and succeeds if it is freed in time.
- Precedence: a CSRF-less request under saturation gets 403 `csrf_header_missing` (not 503); a CSRF-less request with malformed JSON gets 400 (binding first, as implemented); an over-cap body gets 413; the per-IP limit gets 429 before the gate.
- Isolation: a saturated `login` gate does not affect `login/mfa` or `register`; a saturated `mfa` gate does not affect `token/refresh` (200); a saturated `register` gate does not affect `login` or `login/mfa`.
- Register: with `Register:PermitLimit=1`, `QueueLimit=0` and one registration held inside its transaction, a second registration gets the same 503 body. A `55P03` in the registration transaction (the same email held by a concurrent uncommitted registration, short `RowLockTimeout`) gives 503 `service_busy`, and a retry gives 409.
- Pool timeout (R3): with `Maximum Pool Size=1;Timeout=1` (budget validator relaxed in a test-only options override), hold the only connection and call `token/refresh` → 503 `service_busy`, body and headers identical to the gate's 503 (minus `traceId`). The captured logs contain EventId 101 with the exception type only. The connection-string sentinels (password, host, database and username values) appear in no log record, exception, metric tag or response.
- Saturation logging: N rejections within a minute give exactly one EventId 1051 line per gate, with the count.
- Enumeration/architecture: every endpoint that requires `auth-login`, `auth-mfa` or `auth-register` carries `AttemptGateMetadata` with the matching gate, and no other endpoint does.
- Metrics: a `MeterListener` test asserts that the instruments exist and that tag keys are exactly `gate`/`step`/`outcome` with values from the fixed sets.

## Decision 2: G-testing-env, a test-host marker

- `internal sealed class TestHostMarker` in the API assembly, with an internal constructor. `InternalsVisibleTo` already admits the test project. Production code never registers it.
- `ApiFactory.ConfigureWebHost` registers it with `ConfigureTestServices(s => s.AddSingleton(new TestHostMarker()))`.
- `EnvironmentGuard : IValidateOptions<EnvironmentGuardOptions>` with `ValidateOnStart` (the same mechanism as the existing startup guards, so it runs under `WebApplicationFactory` and `dotnet run` alike). If `IHostEnvironment.IsEnvironment("Testing")` and no `TestHostMarker` is registered, startup fails with: `"The 'Testing' environment is reserved for the test host and cannot be used to run the API."` Other environments ignore the marker (startup-guard tests that run `Production` through `ApiFactory` still work).
- Options considered: a configuration key or environment variable (rejected: settable by any operator, the same weakness as the environment name); checking `IServer` is `TestServer` by type name (rejected: string matching, and it breaks tests that use the real Kestrel).
- Tests (S8a): a host built with `UseEnvironment("Testing")` and without the marker (a `WebApplicationFactory` subclass that does not register it) fails startup with that message; `ApiFactory` starts; Production/Staging/Development start without the marker (given otherwise valid config). Architecture test: no IL in the API assembly calls `TestHostMarker::.ctor`.
- **Publish artifact check (review note, S8a).** The marker only protects if test code never ships. A check over the `dotnet publish` output of the API asserts that it contains no test assemblies: no `FamilySafety.Api.Tests.dll`, xunit, `Microsoft.AspNetCore.Mvc.Testing` or `Microsoft.AspNetCore.TestHost`. It runs in CI once a CI provider exists (open item). Until then it is run as part of the S8a verification and recorded in DEVLOG.

## Decision 3: L8 session cap

### Options
1. **Revoke the oldest by `CreatedAt` (FIFO).** Deterministic, but it can end a session the parent uses every day (created 25 days ago, refreshed every 10 minutes) while it keeps abandoned ones.
2. **Revoke the least recently used by `LastRefreshedAt` (LRU), tie-break `CreatedAt`, then `Id`** (chosen). `LastRefreshedAt` is set at creation and on every refresh, so it is the best "last used" signal the server has (access tokens are not tracked in the DB). Abandoned browsers go first.
3. **Refuse the new login at the cap (409).** Lets an old stolen session block new logins, and is confusing. Rejected.

### Decision
Option 2.
- `Auth:Session:MaxActivePerUser`, default **10**, validated **1 .. 50**.
- **Live session** = `RevokedAt IS NULL AND IdleExpiresAt > now AND AbsoluteExpiresAt > now` (`now` from `TimeProvider`).
- **Where.** Every session creation inside an `AccountAttemptScope` goes through `SessionIssuer.CreatePreEnrollmentSessionAsync(scope, ...)` / `CreateMfaSessionAsync(scope, ...)`. They take the scope as a parameter, so a session cannot be created inside a scope without the cap.
  - Before adding the new session, they call `SessionRevocation.RevokeLeastRecentlyUsedAsync(userId, keep: MaxActivePerUser - 1, reason: "session_cap", actor: System)` through `scope.ExecuteAsync`.
  - One statement: `UPDATE ... SET RevokedAt, RevokedReason WHERE Id IN (SELECT Id FROM live sessions of user ORDER BY LastRefreshedAt, CreatedAt, Id OFFSET keep) RETURNING Id`.
  - Registration keeps a scope-less `CreateFirstSession` (a brand-new user has no sessions). Confirm calls the cap after its revoke-all, so the cap is a no-op there.
- **Same commit.** The eviction and its audit commit in the scope commit together with the new session. If the commit rolls back, nothing is evicted.
- **Audit.** One `auth.session.revoked` per evicted session: reason `session_cap`, `ActorType = system`, `ActorUserId` = the subject, `FamilyId`, `SessionId` = the evicted session. **No** `auth.sessions.revoked_all`. Log `SessionCapEnforced` (EventId 1026, Information, user id and count) **after** the commit.
- **Contention.** The eviction UPDATE can wait on a session row held by a concurrent refresh or logout. The scope's `lock_timeout` applies, `55P03` becomes `contended`, and the endpoint fails closed as today: `login` 401 `invalid_credentials`; `login/mfa` 401 `invalid_mfa_code` with the challenge not consumed; confirm 401 `invalid_mfa_code`. Audit `contended`.
- **Revoke-all updates every unrevoked row; only live rows are audited and counted (R1, replaces the earlier "live-only revoke-all").**
  - The earlier design limited the revoke-all UPDATE to live sessions. That is unsafe. A refresh reads a session that is still live (`SessionRefresh.cs:66-72`). The idle expiry passes. A credential-change revoke-all now skips the row because it looks expired. The refresh then slides the session (`SessionRefresh.cs:133-137`, guarded only by `RevokedAt IS NULL`), and the session survives a credential change.
  - Decision: `RevokeAllSql` keeps updating **every** `RevokedAt IS NULL` row of the user, so a racing slide matches 0 rows and the refresh returns `session_expired`. The statement returns a computed live flag for each row:
    `UPDATE ... SET "RevokedAt" = @now, "RevokedReason" = @reason WHERE "UserId" = @user AND "RevokedAt" IS NULL RETURNING "Id", ("IdleExpiresAt" > @now AND "AbsoluteExpiresAt" > @now) AS "Live"`.
  - Only rows with `Live = true` get a per-session `auth.session.revoked` audit row (credential-change triggers), and only they are counted in `sessionsRevoked` and in the "something was revoked" test that decides whether logout-all writes `revoked_all`. Expired rows are revoked silently. This keeps the L8 audit-volume bound: at most `MaxActivePerUser` (+1, see presented-cookie hygiene) `auth.session.revoked` rows plus one `revoked_all` under the lock.
  - Lock-hold cost: the UPDATE touches the expired-but-unrevoked rows too, at most the sessions created within the 30-day session retention (M7). That is one statement over a bounded, indexed (`UserId`) set. It stays within the `lock_hold` re-check rule (decision 1); the S8d measurement includes a user with 200 expired sessions.
- **Session-cap eviction and the same race.** Eviction selects only live sessions. A session that looked expired to the eviction query and is then slid by a racing refresh makes the live count `MaxActivePerUser` + 1 until the next login. Accepted: nothing was meant to be revoked, and the cap is an upper bound, not a security control.
- **Presented-cookie hygiene** stays after the commit (it can belong to another user, L-d). A login with a presented cookie can therefore briefly evict one more session than needed. Accepted: the cap is an upper bound.
- **Refresh race.** A refresh that read the session before eviction or revoke-all may still consume its token, but the slide is guarded by `RevokedAt IS NULL`. It matches 0 rows, the transaction rolls back and the refresh returns `session_expired` (existing revocation behaviour). With R1 this also holds for sessions that expired between the read and the revoke-all.
- Brief 07 renders `session_cap` as "Signed out on an older device because more than 10 devices were signed in".

### Tests (S8c)
- With `MaxActivePerUser=3`: 4 logins (pre-enrollment, and MFA users through `login/mfa`) → exactly 3 live sessions; the evicted one is the LRU; its refresh cookie → 401 `session_expired`; the others refresh with 200. Exactly one `auth.session.revoked` (`session_cap`, actor `system`, `FamilyId` set) and no `revoked_all`.
- LRU order: refresh session 1 with a later fake-clock time, then log in → session 2 is evicted, not 1. Tie on `LastRefreshedAt` → oldest `CreatedAt`.
- Expired sessions are not counted by the cap (advance the fake clock past idle for two sessions → no eviction). Revoke-all with `credentialChange` **sets `RevokedAt` on the expired rows too**, but writes `auth.session.revoked` only for the live ones, and `sessionsRevoked` equals the live count. Logout-all with only expired sessions writes no `revoked_all`.
- **Race (R1).**
  1. Fake clock at `IdleExpiresAt − 1 ms`. Start a refresh and pause it after its session read, before the consume (test-only `DbCommandInterceptor` barrier).
  2. Advance the clock past `IdleExpiresAt` and run a credential-change revoke-all through the `SessionRevocation` service: the row gets `RevokedAt`, with no per-session audit row and `sessionsRevoked = 0`.
  3. Release the refresh: its slide matches 0 rows and it returns 401 `session_expired`. No new refresh-token row is committed.
  4. The next refresh with the same cookie also returns `session_expired`.
  The test fails against the old live-only SQL.
- Rollback: hold a row lock on the LRU session from another connection with a short `RowLockTimeout` → login `contended`, no new session, the LRU session is still live, and no `session_cap` audit.
- Config: 0 and 51 fail startup. Register never evicts. Confirm after revoke-all evicts nothing.
- Architecture: no call to the session-creation methods of `SessionIssuer` from inside the Identity module bypasses the scope overloads (the old public overloads are removed).

## Decision 4: Audit schema (L2), `FamilyId` and `step` on MFA events, operator actor

- **Per-event schema registry** in the Audit module: `AuditEventSchema(EventType, FamilyIdRequired, Keys: { key → (Required, ValueRule) })`. Value rules: `OneOf(set)`, `IntRange(min, max)`, `Pattern(regex, maxLength)`.
  - Modules register their schemas at startup (`services.AddAuditSchemas(IdentityAuditSchemas.All)`), so the Audit module never hard-codes Identity vocabularies.
  - `AuditLog.Record` validates on top of today's `AuditEntryRules`. An unregistered event type, a missing required key, a key not in that event's schema, a value outside its rule, or a null `FamilyId` where it is required throws `ArgumentException` without echoing the value (fail fast, as today; the per-event test matrix keeps runtime paths covered).
  - `AuditLog.SchemaVersion` goes from 1 to **2** (MFA rows gain `step`; v1 rows read as "step unknown").
  - **A data-dependent value rule must never be tighter than what the write path can produce** (S8b review M1). The audit write runs inside the security transaction it records; if the rule rejects a value the write path legitimately produced, the write throws and rolls back the security action itself (for example a revocation). Bound a count or other data-dependent value by what the code that computes it can actually return, not by what is "expected"; tighten it only together with the change that caps the source.
  - **The same holds for presence rules** (S8b security gate M-1): **a required field whose source is a nullable read must not gate a security write.** A lockout counter, an MFA challenge kill, or a revoke-all must always commit; an audit row written in the same transaction must not be able to throw because a field it copies from a nullable read (today: the family, read from the membership) came back null.
  - **Decision (M-1): option (ii), an explicit schema flag on exactly the security-write events.** `AuditEventSchema` takes `AuditFamilyIdPresence` (`Optional`, `Required`, `WhenAccountHasFamily`; the old `bool familyIdRequired` constructor maps to the first two). `auth.lockout.started`, `auth.mfa.challenge.failed` and `auth.sessions.revoked_all` are `WhenAccountHasFamily`: the writer sets the membership family whenever the account has one (`MfaAudit.FamilyIdOfAsync`, unchanged), and the registry accepts a null family, because the Audit module cannot check membership itself. A unit test pins that exactly these three events carry the flag; the S8b endpoint tests (`S8bAuditSchemaTests`, every-row sweep) keep asserting the family on them for accounts that have one, so brief 07's access history gets `FamilyId` whenever a family exists. Every success event (`auth.mfa.challenge.succeeded`, `…recovery_code.used`, `…totp.enrolled`, `…recovery_codes.regenerated`, `auth.mfa.reset`, `auth.login.succeeded`, `auth.registered`, refresh events) stays `Required`.
  - `auth.session.revoked` stays `Required`. Its family now always comes from the session row's own non-null `FamilyId`: the single-session path already did; the credential-change path of `RevokeAllSessionsAsync` now reads it through `RETURNING "Id", "FamilyId"` instead of copying the membership family.
  - **Why not option (i)** (refuse a membership-less account before counting, with the unknown-account response): it cannot cover revocation (logout-all and credential-change revocations must revoke, not refuse), so (ii) would be needed anyway; and on the counting paths it would add a membership read before the counter on every attempt plus new refusal branches on five endpoints, each needing timing-class and body parity checks to avoid an account-existence oracle. Option (ii) changes no response, no status, no timing and no counting, so it creates no oracle: a membership-less account is counted, locked out, has its challenge killed and its sessions revoked exactly like a family account; only the audit rows lack the family.
  - Accepted consequence: on a membership-less account the *success* paths still fail closed (password login of a not-yet-enrolled account and the success paths of login/mfa, confirm and regenerate throw on the missing membership or on a `Required` success event, nothing commits, 500). `MfaReset` of a membership-less account throws `ArgumentException` and changes nothing (`auth.mfa.reset` keeps a required family). No security write is lost on those paths because the whole credential change rolls back with it. Brief 10 (membership removal) must define these cases; membership removal should itself revoke the account's sessions.
- **`Pattern` rules (R6).**
  - Every pattern is anchored with `\A` … `\z`. `^` … `$` is not allowed: in .NET `$` also matches before a final `\n`, so `"ABC-123\n"` would pass.
  - Every `Pattern` declares `maxLength`. The length is checked **before** the regex runs (ticket id 15, `operatorId` 35).
  - Regexes are built with `RegexOptions.CultureInvariant` and a match timeout of 100 ms. A `RegexMatchTimeoutException` counts as a rejection.
  - Character classes are explicit ASCII ranges (`[A-Z]`, `[0-9]`, `[a-z0-9]`), never `\d` or `\w`, which match non-ASCII digits and letters.
  - An architecture test enumerates every registered `Pattern` and rejects any pattern that is not wrapped in `\A` … `\z`, or that contains `.`, `\S`, `\w`, `\d`, `@`, or an unbounded quantifier (`*`, `+`, `{n,}`). Only bounded `{m,n}` quantifiers are allowed. Personal data such as emails or free text cannot be smuggled into audit `Data` through a permissive pattern.
- **`step` vocabulary** (one `AuthSteps` class, also used by the `MfaStepFailed` log lines, which today say `totp_setup`/`recovery_codes_regenerate`): `login`, `login_mfa`, `setup`, `confirm`, `regenerate`, `reset`.
- **Schemas** (R = required):

| Event | FamilyId required | Keys |
|---|---|---|
| `auth.mfa.challenge.failed` | when the account has a family (M-1) | `step` R ∈ {login_mfa, confirm, regenerate}; `reason` R ∈ MfaFailedReasons (includes `secret_unavailable`, decision 5); `method` ∈ {totp, recovery_code}; `attemptsRemaining` 0..`MfaChallenges.MaxFailedAttempts` (5; tied to the constant, S8b gate L-1) (login_mfa only; absent for `secret_unavailable`) |
| `auth.mfa.challenge.succeeded` | yes | `step` R = login_mfa; `method` R |
| `auth.mfa.recovery_code.used` | yes | `step` R = login_mfa |
| `auth.mfa.totp.enrolled` | yes | `step` R = confirm |
| `auth.mfa.recovery_codes.regenerated` | yes | `step` R = regenerate |
| `auth.mfa.reset` | yes | `step` R = reset; `reason` R matches `\A[A-Z]{2,6}-[0-9]{1,8}\z`, max length 15 (ticket id only); `operatorId` R matches `\Aop_[a-z0-9]{6,32}\z`, max length 35 |
| `auth.lockout.started` | when the account has a family (M-1) | `step` R ∈ {login, login_mfa, setup, confirm, regenerate}; `retryAfterSeconds` R 1..86,400 (a startup check keeps the Identity lockout duration within 86,400 s, S8b gate L-1) |
| `auth.login.failed` | no (see N-3) | `reason` R ∈ LoginFailedReasons; `step` R ∈ {login, setup} |
| `auth.login.succeeded` | yes | `method` R ∈ {pwd} |
| `auth.registered` | yes | none |
| `auth.session.revoked` | yes (the session row's own family) | `reason` R ∈ SessionRevokedReasons |
| `auth.sessions.revoked_all` | when the account has a family (M-1) | `reason` R ∈ SessionRevokedReasons; `sessionsRevoked` R 0..int.MaxValue until S8c (today the count includes expired unrevoked rows and nothing caps sessions; S8c may re-tighten once the count is live sessions only and capped, decision 3) |
| `auth.refresh.superseded`, `auth.refresh.reuse_detected` | yes | none beyond what they write today (the implementer lists them; no free values) |

- **N-3 (recorded in ADR-0004):** password-login `auth.login.failed` stays account-scoped (`ActorUserId`, no `FamilyId`; `unknown_account` has no user at all). Brief 07 resolves the family at query time through the membership. Reason: no extra query under the row lock for the most frequent failure.
- **Operator actor.**
  - `AuditActorType.Operator` (`operator`). The migration `AuditActorTypeOperator` replaces the `ck_audit_events_actor_type` check constraint.
  - `MfaReset.ResetAsync(userId, ticketId, operatorId, ct)` validates `ticketId` against the ticket pattern and `operatorId` against `Support:OperatorIds` (list of opaque ids matching `\Aop_[a-z0-9]{6,32}\z`, unique, at most 50; empty by default, which means the reset refuses to run). It writes `auth.mfa.reset` with `ActorType = operator`.
  - This closes the audit half of the MfaReset gate. The invocation path (CLI or admin tool) and the runbook stay open.
- **Where operator and ticket data live (R7).**
  - The application stores only the opaque `operatorId` and the ticket id. The **mapping `operatorId` → person** lives in the operator roster, a document owned by the support lead outside the application, its database and its logs. The **ticket contents** (the parent's request, the identity-verification notes) live in the support ticket system.
  - Readers: the roster can be read by the support lead and the security/privacy owner. A ticket can be read by the support staff assigned to it, the support lead and the security/privacy owner.
  - Retention: roster entries are kept at least as long as any audit row that names the id (12 months, M7), plus the dispute window decided in the legal review (brief 08). Tickets follow the support retention schedule, which goes into the PIA/retention schedule (M7). Tickets must never contain a password, TOTP secret, `otpauthUri` or recovery code. The runbook says so.
  - **The `Support:OperatorIds` allow-list is not operator authentication.** It only limits which opaque ids can appear in the audit row. Anyone who can invoke the reset path can claim any listed id. Operator authentication must come from the invocation path (CLI on a restricted host, or an admin tool with its own authentication), which is still open. **The MfaReset gate stays closed for production** until that path and the runbook exist.
- **Deferred (N-4):** a non-counting `auth.session.expired_use` event needs a session lookup on every bearer request (or a revoked-session cache). Not in S8; revisit with the revoked-session cache in ADR-0001.

### Tests (S8b)
- Matrix test: every event type in `AuthAuditEvents.All` has a registered schema, and every schema's event type is in `All`.
- Per event type, driven through the real endpoints (or the `MfaReset` service): `FamilyId` = the user's family and `Data.step` = the expected value. This includes each `reason` of `auth.mfa.challenge.failed` (`bad_code`, `bad_recovery_code`, `locked`, `contended`) for each step it can occur on, and `auth.lockout.started` from `login`, `login_mfa`, `setup`, `confirm`, `regenerate`. (`secret_unavailable` is covered in S8e.)
- Rejections (unit): unknown key, wrong-step value, `attemptsRemaining = 6`, `reason = "free text"` on `auth.mfa.reset`, an email-shaped `operatorId`, and a null `FamilyId` on an MFA event each throw, and the message does not contain the value.
- Pattern edge cases (R6): `"ABC-123\n"` (ticket id) and `"op_abcdef\n"` (`operatorId`) are rejected. So are a value one character over `maxLength`, full-width digits (`"ABC-１２３"`), and a leading or trailing space.
- Architecture (R6): every registered `Pattern` is wrapped in `\A` … `\z`, declares `maxLength`, and contains none of `.`, `\S`, `\w`, `\d`, `@`, `*`, `+`, `{n,}`. A deliberately bad test schema makes the check fail.
- Architecture (R6, S8b review L1): every registered `Pattern` uses only the allow-listed grammar (see the implementation notes). Range and escape bypasses (`[!-~]`, `[--z]`, `\x40`, `\u002E`, `\056`) fail both the production check and the independent test check.
- `MfaReset` refuses an operator id that is not configured, and refuses everything when the list is empty; the stored row has `ActorType = operator`.

### Implementation notes (S8b, 2026-12-03)
- Code: `Modules/Audit/AuditValueRules.cs` (`OneOf`, `IntRange`, `Pattern`, `AuditPatternSafety`), `AuditEventSchema.cs`, `AuditSchemaRegistry.cs`; `Modules/Identity/IdentityAuditSchemas.cs`, `AuthSteps.cs`, `Mfa/SupportOptions.cs`. Migration `AuditActorTypeOperator`.
- The registry is built at startup (`ValidateOnStart`); a duplicate event type or a pattern that breaks R6 fails startup, not the first write. `AuditPattern` refuses an R6-breaking expression in its constructor, and the architecture test checks the registered patterns again with an independent implementation.
- **Superseded by the allow-list below (S8b review L1):** beyond the ADR list, `AuditPatternSafety` also refused `\s`, `\W`, `\D`, `\p`, `\P`, negated classes `[^`, alternation `|` (an alternative can escape the leading anchor), inline groups/options `(?`, `^`, `$`, any non-ASCII character, and `maxLength` above 64 (the generic audit string limit). Nested bounded quantifiers stay allowed; a catastrophic one is bounded by the 100 ms timeout (tested: timeout = rejection).
- **Allow-list grammar (S8b review L1, replaces the deny-list).** A deny-list of tokens was bypassable with ranges (`[!-~]` is all printable ASCII, `[--z]` includes `.`, `/`, digits and `@`) and escapes (`\x40`, `\u002E`, `\056`). `AuditPatternSafety` now accepts only: `\A` at the very start and `\z` at the very end, and no other backslash escape anywhere; outside a class, literal `A-Z a-z 0-9 _ -`, plain `(` `)` groups and bounded `{m,n}` quantifiers (m <= n; `?`, `*`, `+`, `{n}` and `{n,}` are refused); inside `[...]`, ranges within one of `A-Z`, `a-z`, `0-9` (subranges such as `a-f` allowed), single letters and digits, `_`, and a literal `-` only as the first or last character (no negation, no nesting, no empty class). The ASCII-only and `maxLength` 1..64 checks stay. The architecture test re-implements the grammar as one whole-expression regex.
- The generic `AuditEntryRules` regexes (event type, code-like string) were also moved from `^…$` to `\A…\z`.
- `auth.mfa.totp.enrolled` no longer writes `method` (the schema has `step` only, as in the table). `attemptsRemaining` "login_mfa only, absent for `secret_unavailable`" is a cross-key condition the key-level schema does not express. `MfaAudit.ChallengeFailed` enforces it (S8b review L2: `ArgumentException`, no value echo), and the endpoint tests assert it is absent on confirm and regenerate.
- Revocations caused by a reset (`auth.session.revoked`, `auth.sessions.revoked_all`, reason `mfa_reset`) keep actor `system`; only `auth.mfa.reset` has actor `operator`. Revisit in S8g if brief 07 should render those as a support action too.
- `MfaReset.ResetAsync`: a malformed ticket or operator id throws `ArgumentException` without echoing the value; a well-formed id that is not in `Support:OperatorIds` (or an empty list) returns `MfaResetResult.OperatorNotAllowed` before any read or change, with log EventId 1046 (Warning, user id only). `Support:OperatorIds` is validated at startup (pattern, unique, at most 50; messages name the index only).
- Runbook stub: `docs/runbooks/mfa-reset.md` (R7 roster and ticket locations; the gate stays closed for production).
- `sessionsRevoked` is bounded 0..int.MaxValue, not 0..10,000 (S8b review M1, see the rule above): `RevokeAllSessionsAsync` counts every unrevoked row, expired ones included, and there is no session cap until S8c. Boundary test: logout-all over more than 10,000 unrevoked sessions returns 204, revokes them all and writes the `revoked_all` row.
- **S8b fix round 2 (security gate, 2026-12-03).** M-1 presence rule and flag as above. L-1: the `attemptsRemaining` bound is `MfaChallenges.MaxFailedAttempts`; `IdentityModule` validates on start that the lockout duration is positive and at most `IdentityAuditSchemas.MaxRetryAfterSeconds` (86,400 s), so a lockout can never produce a `retryAfterSeconds` the rule rejects. L-2: `SupportEnvironmentGuard` (a second `IValidateOptions<SupportOptions>`) fails startup when `Support:OperatorIds` is non-empty outside Development/Testing; it is removed only together with the operator-invocation-path ADR. Tests: `S8bMembershiplessAccountTests` (membership row deleted by SQL, real endpoints), `AuditSchemaTests`, `SupportOptionsValidatorTests`, `S8aStartupGuardTests`.
- **Migration rollback:** rolling back past migration `20261203101425_AuditActorTypeOperator` fails once `operator` rows exist (the restored check constraint does not allow them). Handle those rows by hand first, or treat the rollback as unsupported.

## Decision 5: Data Protection in production

### Options for key-at-rest protection
1. **X.509 certificate** (`ProtectKeysWithCertificate` + `UnprotectKeysWithAnyCertificate`). PFX mounted from the platform's secret store, password from a mounted secret file. Works on any Linux container host, with no vendor SDK. The certificate itself is a secret to manage and rotate.
2. **Azure Key Vault** (`Azure.Extensions.AspNetCore.DataProtection.Keys`, managed identity). The key-encryption key never leaves the vault, and rotation and access are audited by Azure. Azure only; adds two packages.
3. **AWS KMS.** No first-party ASP.NET Core package. It needs our own `IXmlEncryptor`/`IXmlDecryptor` around KMS Encrypt/Decrypt (small, but owned crypto glue), or SSM Parameter Store persistence.
4. **No key encryption**, relying on volume encryption and file permissions. Anyone with the volume or a backup reads the master keys. Rejected for production.

### Decision
A config switch with a hosting-agnostic default: **certificate**.
- `Auth:DataProtection:KeyProtection:Mode` = `None` | `Certificate` | `AzureKeyVault`. Default `None`. **Outside Development and Testing, `None` fails startup.**
- `Certificate`:
  - `Auth:DataProtection:KeyProtection:Certificate:Path`: absolute path to a PFX mounted read-only from a secret.
  - **Password (R8): never an environment variable or a config value.**
    - Either `:PasswordFile`: an absolute path to a secret file mounted from the platform secret store. It is read once at startup, one trailing `\n` or `\r\n` is stripped, and the contents are never logged.
    - Or no password: a passwordless PFX whose file mode is 0400 (or 0600), owned by the process uid.
    - There is **no** `:Password` key. If `Auth:DataProtection:KeyProtection:Certificate:Password` is present in configuration (for example from an environment variable), startup fails with a message that names `PasswordFile`.
    - The password file and a passwordless PFX get the same owner and mode checks as the key-ring directory (below).
  - `:PreviousPaths[]` (each with an optional `PasswordFile`): decrypt-only certificates during rotation.
  - Loaded with `X509CertificateLoader`.
  - Validation (path-free messages): the file exists; it has a private key; RSA ≥ 3072 bits; the password (file) opens it. **Certificate expiry does not fail startup.** Data Protection does not need a valid validity period to wrap or unwrap keys, and refusing to start would take TOTP down for every parent.
  - **Expiry warning:** `KeyProtectionCertificateExpiring` (EventId **1044**, Warning) at startup and once a day when the current certificate's `NotAfter` is 30 days away or less (including already expired). It carries the thumbprint and the days remaining. Gauge `familysafety.dataprotection.certificate.days_remaining`. Alert: ticket.
  - Startup logs `KeyProtectionConfigured` (EventId 1043, Information): the mode and the SHA-256 thumbprint (not secret), no path.
  - Rotation: add the new certificate as current, keep the old one in `PreviousPaths` for as long as any key encrypted with it exists (in practice: forever, or until keys are re-encrypted by a future tool).
- `AzureKeyVault` (built only if the user picks Azure, open question 1): `:AzureKeyVault:KeyId` (key URI; an HSM-backed key per the review recommendation). Authentication with the managed identity only (no client secrets in config). Key ring persistence stays on `KeysPath` (or moves to Blob Storage in that sub-slice).
- `AwsKms`: not built. If AWS is chosen, it needs an addendum to this ADR with a reviewed `IXmlEncryptor`.
- **Key lifetime and retention:**
  - The default 90-day key lifetime stays.
  - **Keys are never deleted or revoked.** TOTP secrets are long-lived ciphertext protected under whatever key was current at enrollment, so deleting a key makes those secrets unreadable. They then fail closed with 503 `mfa_unavailable`, without counting (below).
  - Runbook rule: no `RevokeAllKeys`, no manual key deletion.
- **Backup kept separate from the DB:**
  - The key-ring directory is backed up on every change (or at least daily) to storage that is separate from the database backups.
  - The certificate and its password file (or the KMS key) are escrowed separately again in the secret store.
  - A DB backup alone cannot read TOTP secrets; a key-ring backup alone is encrypted. Both are needed, plus the certificate.
  - **Database backups are encrypted** (brief 06), with a key that is not the Data Protection certificate.
  - **Separation of duties (R8).** The runbook lists three reader groups: (a) DB backup readers, (b) key-ring backup readers, (c) certificate/password-file readers. Nobody is in (a) together with (b) or (c), except a documented two-person break-glass procedure for restore drills and incidents. Access to each group is reviewed with the quarterly drill.
  - Retention: as long as the oldest TOTP secret, so effectively all keys are kept.
  - **Restore drill** before the first production release and quarterly: restore DB + key ring + certificate into an isolated environment; the startup self-check (below) must pass.
  - The runbook goes in `docs/runbooks/data-protection.md` (S8e).
- **Startup self-check (redesigned, R8):**
  - Hosted service, runs once after start (and again on demand from the runbook by restart), does not block startup. Config `Auth:DataProtection:SelfCheck:Enabled` (default `true`; replaces `StartupCheckSampleSize`).
  - It streams `Id, TotpSecretProtected` of every user with `TwoFactorEnabled` (no tracking, batches of 1,000, one column) and reads the **key id from each payload header**. A Data Protection payload is a 32-bit magic header `0x09F0C9F0`, then the 128-bit key id GUID, then the ciphertext. It collects the distinct key ids with one sample user id each.
  - It checks that each key id exists in the key ring (`IKeyManager.GetAllKeys()`), then decrypts **one sample per key id** (with that user's per-user purpose) and zeroes the plaintext immediately (`CryptographicOperations.ZeroMemory`).
  - Results are counts only: `keyIdsReferenced`, `keyIdsMissing`, `samplesFailed`, `headersUnparseable`. Any non-zero failure count logs `DataProtectionSelfCheckFailed` (EventId **1041**, Critical). A pass logs `DataProtectionSelfCheckPassed` (EventId **1045**, Information).
  - **Published as metrics:** gauge `familysafety.dataprotection.selfcheck.healthy` (1 = passed, 0 = failed, −1 = not run yet or disabled) and gauge `familysafety.dataprotection.selfcheck.missing_key_ids`. Alerting can use the gauge, not only the log line.
  - Startup does not fail: refresh and signed-in parents keep working (X2), and only TOTP steps are affected.
  - This finds every key id that the stored secrets need, not just the keys of the five most recent users, so a key ring that is missing an older or a newer key is caught before parents run into it.
- **Unreadable stored TOTP secret: non-counting "temporarily unavailable" (review recommendation, adopted; changes ADR-0002).**
  - Today a stored secret that cannot be decrypted is treated as a wrong code (1037). Every TOTP attempt then counts toward the account lockout and the challenge, so a lost key ring locks parents out of recovery-code login too (ADR-0002 Consequences). That residual is removed.
  - New rule: on `login/mfa` (TOTP method), confirm (pending secret) and regenerate, if the stored secret is missing while `TwoFactorEnabled` is true, or cannot be decrypted, **no code is compared**. The response is **503**, code **`mfa_unavailable`**, title "The second step can't be checked right now. Use a recovery code or try again later.", `Cache-Control: no-store`, no `Retry-After`, no `Set-Cookie`.
  - Nothing is counted. There is no `RecordFailureAsync`, the challenge's `FailedAttempts` is unchanged and the challenge is not consumed. A recovery code still works on the same challenge.
  - The lockout check under the lock still runs first: an already-locked account gets 423 as today.
  - Audit `auth.mfa.challenge.failed` with `reason = secret_unavailable` (step, `method = totp`, no `attemptsRemaining`) in the scope commit. Log 1037 (Error) as today. Metric outcome `unavailable`.
  - Why this is safe: no code is checked, so it gives no guessing advantage and no code oracle. Reaching the step needs the password (`mfaToken`) or a live session. The per-IP limit, the gate and (with M2) the per-account limiter still apply.
  - Dashboard (D2): `mfa_unavailable` shows the title text and offers the recovery-code option; it is not a "wrong code".
- **Alerting:**
  - Any **1037** `TotpSecretUnreadable` (Error) → alert (high, notify within 15 min; ≥ 3 in 5 min → page).
  - Any **1041**, or the self-check gauge at 0 → page.
  - **1042** (permission problem, below) and **1044** (certificate expiring) → ticket.
  - Alert payloads carry the EventId and counts only, never a user id (1037's log line has the user id; the alert rule must not forward it). See Deployment notes.
  - The alert rules are part of the deployment checklist; where they route is open question 4.
- **Owner-only permissions (security N-2), Unix only:**
  - `KeysPath` is created with `UnixFileMode` 0700.
  - Startup check: no `Other*` bits on the directory, and no `Group*` bits unless `Auth:DataProtection:AllowGroupAccess = true`. That switch is for platforms whose volume mounts force a group (for example Kubernetes `fsGroup`) and must be documented in the deployment notes.
  - **Owner check (R8):** the directory's owner uid must equal the process's effective uid. .NET has no built-in API for the owner, so this needs a small P/Invoke (`geteuid`, `stat`) or a vetted package. The implementer proposes one in S8e, and the reviewer checks it. The same owner and mode checks apply to the certificate's password file and to a passwordless PFX.
  - Violations fail startup outside Development and Testing, with a path-free message.
  - An `IXmlRepository` decorator around `FileSystemXmlRepository` sets 0600 on `key-*.xml` after each `StoreElement`, and a startup sweep tightens existing key files. If tightening fails, it logs `KeyRingPermissionsNotTightened` (EventId 1042, Warning, exception type only) and continues.
  - The container runs as a non-root user that owns the directory; the entrypoint sets `umask 0077`.
  - Windows (developer machines) skips the mode checks (ACLs are out of scope; production is Linux).
- **Enabling key protection on an existing ring:**
  - Keys created before key protection was enabled stay plaintext on disk.
  - Production must start with an empty key ring and protection already on.
  - For staging, the runbook gives the order: enable protection → new key → after one key lifetime, old plaintext keys remain readable but must not be copied to production.

### Tests (S8e)
- Mode `None` in Production fails startup. `Certificate` with a missing file, no private key, RSA 2048, or a wrong password file each fail with path-free messages (sentinel path and password absent from the message). A configured `Certificate:Password` key fails startup and names `PasswordFile`.
- An expired test certificate does **not** fail startup and logs 1044. A certificate 29 days from expiry logs 1044, and 31 days does not. The gauge reports the days.
- With a test certificate: a key created by host A is encrypted on disk (the XML contains `encryptedSecret`, not a `masterKey` value in clear). Host B with the same certificate decrypts it. Host C with a different certificate cannot; its TOTP step then logs 1037 and returns 503 `mfa_unavailable`. `PreviousPaths` lets a host whose new certificate is current read keys encrypted with the previous certificate.
- Non-counting (adopted recommendation): with an unreadable stored secret, 12 `login/mfa` TOTP attempts each return 503 `mfa_unavailable`. `AccessFailedCount` is unchanged, there is no lockout, the challenge's `FailedAttempts` is unchanged, and a recovery code on the same challenge then succeeds. The same holds for confirm and regenerate. An already-locked account still gets 423. One `secret_unavailable` audit row per attempt.
- Self-check: secrets under two key ids, one of them removed from the ring → 1041 Critical with `keyIdsMissing = 1` and no secret or user id in the log; gauge = 0. A corrupted header → `headersUnparseable = 1`. An intact ring → 1045 and gauge = 1. `Enabled=false` → no check and gauge −1. A test asserts the plaintext buffer is zeroed (through a test seam on the decrypt helper).
- Unix (Linux CI, skipped on Windows with an explicit reason): the created directory is 0700; key files are 0600 after a key is created; a 0777 directory fails startup in Production; 0770 passes only with `AllowGroupAccess`; a directory owned by another uid fails startup; a password file with other-bits fails startup.
- S6/S7 leftovers: an invalid `KeysPath` that makes `Directory.CreateDirectory` throw `ArgumentException` fails with the path-free message; the sweep test backdates a non-probe file and asserts it is kept; the sweep matches only `.write-probe-` + 32 hex characters.

## Decision 6: M2 escalating lockout and the "second factor failing" signal (design only; implementation stays a pre-production gate)

### Options
1. **One ladder for every lockout** (15 min → 1 h → 24 h). Simple, but anyone who knows an email (no password needed) can block new logins for 24 h at a time.
2. **Two ladders by evidence of password knowledge** (chosen).
   - Code failures can only happen after a correct password (`login/mfa` needs a challenge, which needs the password) or inside a live session (confirm, regenerate), so they prove password knowledge.
   - Lockouts whose window contains a code failure escalate further than password-only lockouts.
   - Password-only lockouts cap at 1 h.
3. **CAPTCHA or proof-of-work after N failures.** Third-party dependency or client work, and it does not stop a human with the password. Deferred.

### Decision (numbers)
- **Per-account limiter:**
  - 5 attempts per minute per account (sliding, 6 segments), on `login`, `login/mfa`, setup, confirm and regenerate. Never on refresh, logout or logout-all (X2).
  - Key = HMAC-SHA-256(`Auth:RateLimits:AccountKey` (≥ 32 bytes, secret), normalized email). For invalid emails the trimmed lowercase input is used, so unknown and invalid addresses are limited exactly like known ones. MFA steps use the user's `NormalizedEmail`, so one account has one key across all steps.
  - It is checked in the handler before any hashing, for known and unknown emails alike. Rejection: 429 `rate_limited`, identical to the per-IP 429.
  - **Bounded partitions (R5).** Random emails create one partition each. The limiter therefore has a hard cap, `Auth:RateLimits:AccountPartitionLimit` (default 100,000, about 10–20 MB at most). Idle partitions must be evicted: `PartitionedRateLimiter.Create` disposes limiters that have been idle (all permits back) for a while. The M2 slice confirms this with a test (partition count falls back after the window plus the idle interval, on a fake clock where possible), or replaces it with an own bounded dictionary if it does not hold.
  - At the cap, new keys **skip** the per-account check (fail open for this limiter only). Metric `familysafety.auth.account_limiter.overflow`, Warning EventId 1052 at most once per minute. Per-IP limits, the gates and the lockout still apply. Failing closed (a shared overflow partition) would let a distributed flood of random emails block every parent's login.
- **Ladders** (`LockoutLevel` 1..3). A new lockout escalates one level if the previous `LockoutEnd` is at most **24 h** before now; otherwise it starts at level 1.
  - Password-only window: level 1 = 15 min, level ≥ 2 = **1 h** (cap).
  - Window with ≥ 1 code failure (`login/mfa`, confirm, regenerate; TOTP or recovery code; **not** `secret_unavailable`): 15 min → 1 h → **4 h** (cap, R5). The cap rises to **24 h** only once out-of-band notification (email) **and** a password reset/change path exist. Until the parent is told out of band and can change the password, a 24 h block helps an attacker who has the password more than it helps the parent.
  - The 10-failure threshold stays.
- **Reset of the lockout state** (not of the signal): at full authentication (the same commit as `ResetFailuresAsync`), `AccessFailedCount = 0`, `LockoutLevel = 0`, `CodeFailureInWindow = false`.
- **Parent-visible signal, redesigned (R5).** The earlier design reset the failure counter at full authentication. The signal then disappeared exactly when an attacker succeeded. New design:
  - `identity.users`:
    - `SecondFactorFailuresTotal int not null default 0`: never reset. Every counted code failure increments it in the same atomic UPDATE.
    - `SecondFactorLastFailureAt timestamptz null`.
    - `SecondFactorFailuresAtLastSignIn int not null default 0` and `LastFullSignInAt timestamptz null`.
    - `SignInAfterFailuresAt timestamptz null`, `SignInAfterFailuresCount int null`, `SignInAfterFailuresSessionId uuid null`: the latest "new sign-in after second-factor failures" flag.
  - `identity.auth_sessions`:
    - `SecondFactorFailuresSeen int not null` and `SecondFactorFailuresSeenSince timestamptz not null`: the per-session baseline. At creation they are `SecondFactorFailuresAtLastSignIn` and `LastFullSignInAt` (or the user's `CreatedAt`) **as they were before this sign-in**, so failures just before the sign-in are shown. After that they change **only** when the parent explicitly acknowledges.
    - `SecurityNoticeAcknowledgedAt timestamptz null`.
  - **At full authentication** (same commit): `failuresBefore = Total − AtLastSignIn`. If `failuresBefore ≥ Auth:Mfa:SignInAfterFailuresThreshold` (default **3**, range 1..10), the user's `SignInAfterFailures*` columns are set (time, count, the new session id) and audit `auth.mfa.sign_in_after_failures` is written (`FamilyId`, `step` ∈ {login_mfa, confirm}, `failuresBefore` 1..1,000,000; outcome success). Then `AtLastSignIn = Total` and `LastFullSignInAt = now`.
  - **`/api/me`** gains `security`:
    - `secondFactorFailures` = `Total − session.SecondFactorFailuresSeen`, with `since` = `session.SecondFactorFailuresSeenSince` and `lastSecondFactorFailureAt`. This is live: every signed-in device sees ongoing guessing, and an attacker's success no longer erases it from the parent's existing sessions.
    - `signInAfterFailures: { at, failuresBefore } | null`. It is shown to **every session other than the one that signed in** (`SignInAfterFailuresSessionId ≠ sid`), when it is newer than this session's `SecurityNoticeAcknowledgedAt` and less than 30 days old. A parent's new browser therefore also sees an attacker's earlier sign-in.
  - **Acknowledge:** `POST /api/me/security/acknowledge` (`ParentMfa`, bearer only, no cookie, so no CSRF header; `auth-refresh` rate limit; idempotent, 204). It sets **only the caller's session**: `SecondFactorFailuresSeen = Total`, `SeenSince = now`, `SecurityNoticeAcknowledgedAt = now`. An attacker who acknowledges in their own session cannot hide the notice from the parent's sessions. No audit row (it changes only the caller's own display).
  - **Wording** (must not overstate; brief rule 2 spirit):
    - Count: "N incorrect second-step codes were entered after your password since <time>. If this wasn't you, change your password."
    - Flag: "A sign-in on <time> came after N incorrect second-step codes. If this wasn't you, sign out everywhere and change your password."
    - Neither text claims who entered the codes or that the account was taken over.
  - Brief 07 access history lists `auth.mfa.challenge.failed`, `auth.lockout.started` and `auth.mfa.sign_in_after_failures` by `FamilyId` and `step` (S8b provides the first two shapes; M2 registers the new schema entry).
  - Email notification at the first code failure after a sign-in, at each code-failure lockout and at each `sign_in_after_failures`, once an email channel exists.
  - No new personal data: these are counts, timestamps and a session id of the parent's own account.
- **Data model summary** (`identity.users`): `LockoutLevel smallint not null default 0` (check 0..3), `CodeFailureInWindow boolean not null default false`, the signal columns above. `identity.auth_sessions`: the baseline and acknowledgement columns above. All counting stays in `AccountAttemptScope.RecordFailureAsync` (one atomic UPDATE with `CASE` expressions, under the row lock, behind the existing lockout-method architecture test).
- **Effect.**
  - Steady-state TOTP guessing with the 4 h cap: about 10 guesses per 4 h ≈ 60 per day ≈ 1,800 per month. Success ≈ 1 − (1 − 3×10⁻⁶)^1,800 ≈ **0.5% per month** (about 6% per year), against about 8% per month today. With the 24 h cap (once notification and password reset exist): about 300 per month ≈ **0.09% per month**.
  - Password guessing without the password: at most about 10 guesses per hour (about 240 per day), and the per-account limiter makes bursts slower.
  - The never-reset total plus the sign-in flag means a successful guess is visible on every other session of the parent.
- **Cost (DoS).**
  - Someone without the password can block new logins for 1 h at a time (today 15 min).
  - Someone with the password can block them for 4 h at a time (24 h later).
  - Signed-in parents stay signed in (X2).
  - The signal is only actionable if the parent can change the password. **Phase 1 has no password-change endpoint**, so open question 3 recommends adding an authenticated password change (old password through the guard, revoke-all, challenge kill; ADR-0001 cross-module rule) together with M2, before production.

## Decision 7: End-to-end secret-in-logs test

- **Host:** `ApiFactory` with `Logging:LogLevel:Default=Trace` (all categories, including EF Core and Npgsql command logging), `FakeTimeProvider`, `RecordClientInfo=false`, `X-Test-Remote-Ip: 203.0.113.77` (a sentinel IP that must never appear). The test connection string carries sentinel values for the password and `Application Name`.
- **Fixed data source name (R9).** Production code builds the Npgsql data source through `NpgsqlDataSourceBuilder` with a fixed `Name` (`familysafety`) and passes it to `UseNpgsql(dataSource)`. Npgsql uses the data source name as the pool name in metric and trace tags, and when no name is set it is derived from the connection string. S8f asserts the tag value is the fixed name. This is a small S8f code change in `Program.cs`/Infrastructure.
- **Flow:**
  1. register (email E, password P)
  2. setup (P) → secret S and `otpauthUri` U
  3. wrong confirm code
  4. confirm (code C1) → recovery codes R1..R10, cookie RT1, access token A1
  5. refresh → RT2/A2
  6. replay RT1 (reuse path)
  7. login (E, P) → `mfaToken` M1
  8. `login/mfa` with a wrong code, then with C2 → RT3/A3
  9. regenerate (C3) → R'1..R'10
  10. login → M2
  11. `login/mfa` with recovery code R'1 → RT4/A4
  12. a malformed `mfaToken`; an unknown-email login; a wrong-password login
  13. an over-cap body (413) containing P
  14. a CSRF-less login (403)
  15. logout, then logout-all with A4
  16. **S8 paths:** a per-IP 429 (login with P); a gate 503 `service_busy` (login with E and P under saturation); a pool-timeout 503 on refresh; enough logins to trigger a `session_cap` eviction; an `MfaReset` through the service (ticket id, operator id); a 503 `mfa_unavailable` (secret made unreadable, after S8e)
  17. **Forced 500:** a test-only decorator around a service on the login path (for example `SessionIssuer` or `IAuditLog`, registered with `ConfigureTestServices`) throws a fixed-message exception after the request body (with E and P) has been bound. The host runs as `Production`-like (not `Development`) for this step.
- **Sentinels:**
  - E (as sent, upper-case, and its local part when ≥ 6 characters) and P
  - S (base32) and the raw secret as hex and base64, and U
  - every submitted code: C1–C3 and the wrong codes, matched as a whole token with the boundary regex `(?<![0-9A-Za-z.])code(?![0-9A-Za-z])`, plus the "123 456" grouped form. The `.` exclusion avoids false positives on fractional seconds.
  - all recovery codes in display and normalized form
  - each access token, plus its payload and signature segments
  - each refresh-token value and each `mfaToken`, plus the SHA-256 of each as hex and base64url
  - the test signing secret
  - the DP master keys read from the key-ring XML, and the test certificate's password
  - the stored `TotpSecretProtected` ciphertext
  - the sentinel IP
  - the connection-string sentinels (password, `Application Name`)
- **Surfaces:**
  1. Every captured log record: message, structured state, scopes, exception. For exceptions, the **whole chain**: message, inner exceptions (recursively, including `AggregateException.InnerExceptions`), and every `Exception.Data` key and value.
  2. Every audit row of the test's user and the anonymous rows written during the run: all columns, plus `Data` as JSON. `IpAddress` and `UserAgent` must be null.
  3. Every non-2xx response: body and headers. The forced 500 body has only `type`, `title`, `status`, `code`, `traceId` (no `detail`, exception type, message or stack trace outside Development).
  4. Every 2xx body contains only its own expected secret: setup → S/U; login → M; refresh/login/confirm → only their access token. The refresh token is never in a body.
  5. **Every 2xx response header:** `Set-Cookie` carries only that response's own new refresh token (and the cookie attributes), and no sentinel appears in any other header.
  6. All text columns of `identity.*` contain no plaintext refresh token, `mfaToken` or recovery code (hashes only), and **no plaintext password P, raw TOTP secret (base32, hex, base64) or `otpauthUri` U**.
  7. **Metrics:** a `MeterListener` subscribed to **every** meter (including Npgsql, ASP.NET Core hosting, rate limiting, `System.Net`, and `FamilySafety.*`) records every measurement's tag keys and values. No sentinel appears in any tag value, and the Npgsql pool-name tag is the fixed data source name.
  8. **Traces:** an `ActivityListener` for all sources records every activity's display name, tags, events (with their tags) and baggage. No sentinel appears.
- **Architecture test (R9):** if `AddHttpLogging` or `AddW3CLogging` is ever registered, its options must not log the `Authorization`, `Cookie` or `Set-Cookie` headers, nor request or response bodies (`LoggingFields` without `RequestBody`/`ResponseBody`; those headers not in `RequestHeaders`/`ResponseHeaders`). Today neither is registered, so the test guards future changes.
- **Failure output** names the sentinel kind, the surface, the category and the EventId (or meter/instrument, or activity source), never the sentinel value.
- **Redaction-guard leftovers** (S6/S7 info) go in the same sub-slice: include global-namespace types; match `.Migrations` only as a whole namespace segment; unwrap `Nullable<>`; cover `IEnumerable<KeyValuePair<string,string>>`; add a sentinel-value check of each guarded record's printed output.

## Decision 8: Cheap pre-production items pulled into S8

- **L1:** already implemented (`DatabaseOptionsValidator`, tests for Production, Staging and Testing). S8a only adds a test for the `Include Error Detail=true` spelling with spaces, then marks L1 **closed**.
- **L4** (S8a):
  - `UseHsts` outside Development and Testing: `Http:Hsts:MaxAge` default 365 days (validated ≥ 1 day; < 180 days logs a warning), `IncludeSubDomains` default **false** (topology open), `Preload` false.
  - `AllowedHosts`: outside Development and Testing, startup fails if it is empty, `*`, or contains a wildcard entry. `appsettings.json` keeps `*` only for local runs, and `appsettings.Production.json` is not committed with real host names.
  - Runbook note: load-balancer health probes must send an allowed `Host`.
  - **HSTS test note (review, S8a):** `UseHsts` emits the header only for HTTPS requests (and never for localhost/loopback hosts). The test must therefore send an **HTTPS** request to a non-loopback allowed host: a `https://` base address on the test client, or `X-Forwarded-Proto: https` from a configured trusted proxy, which `ForwardedHeadersSetup.cs:112` trusts. A plain-HTTP request getting no header is a second assertion, not the positive test. `X-Forwarded-Host` stays **untrusted** (not in `ForwardedHeaders`), so a client cannot get past `AllowedHosts` with it. A test asserts that an unlisted `Host` with an allowed `X-Forwarded-Host` still gets 400.
  - The environment guard (decision 2) is a `ValidateOnStart` options validator, like the other startup guards (as implemented in `EnvironmentGuard.cs`).
- **L2:** Decision 4 (S8b).
- **Not pulled in:** L3 (DB roles, deployment work), L6, L9, M6, M7, M8.
- **`AuthProblems` move:** not triggered (no new non-endpoint callers besides the 403 handler); stays.

## Deployment notes

- **Edge protection.** The in-process gates, per-IP limiters and pool budget protect the database pool and the auth paths of one instance. They are not DDoS protection. Real volumetric and L7 flood protection belongs at the edge (WAF/CDN or the platform's load-balancer protection, with rate rules in front of `/api/auth/*`). The forwarded-headers settings (M1) must match that edge.
- **Alert payloads** carry the EventId (or metric name) and counts only, never user ids, emails, IPs or session ids. Some log lines carry a user id for investigation (for example 1037); the alert rule must not copy it into the notification, and investigators read it from the log store under its own access control.
- **Alert sources:** metrics (`gate.rejected`, `db.connection_open_timeouts`, `dataprotection.selfcheck.healthy`, `dataprotection.certificate.days_remaining`, `account_limiter.overflow` once M2 exists) plus log rules (1037, 1041, 1042, 1044, 1051, 101).
- **Secrets on disk:** the certificate password comes from a mounted secret file (`PasswordFile`) or the PFX is passwordless at 0400; never an environment variable. Database backups are encrypted, and the readers of DB backups are separate from the readers of the key ring and the certificate (decision 5).
- **HSTS:** `IncludeSubDomains` stays off on the API host. Preload, if wanted, is set later on the apex domain, once every subdomain is ours and HTTPS-only (open question 2).

## Consequences

- The auth hot paths get bounded resources (three gate kinds, session cap) and fail closed or busy instead of exhausting the pool. Clients must handle 503 `service_busy` (dashboard D1/D2: generic "busy, try again", honour `Retry-After`), now also on register and on any path when the pool is exhausted.
- Clients must also handle 503 `mfa_unavailable` on the TOTP steps (offer the recovery code). A lost or unreadable key ring no longer locks parents out of recovery-code login.
- Revoke-all writes `RevokedAt` on expired rows too (silently), so a racing refresh can never revive a session after a credential change.
- A hot account can still pin gate permits for up to `RowLockTimeout` each until M2's per-account limiter exists (bounded residual, recorded).
- Audit writes now fail fast on any schema drift. Every new event type or key needs a schema entry (reviewed change), which is the intent of L2. Patterns are strictly anchored and bounded.
- Production deployment needs: a certificate with a password file (or Azure KV key), explicit `Maximum Pool Size`/`Timeout`, exact `AllowedHosts`, key-ring permissions and owner, separate backups with separate readers, encrypted DB backups, edge DDoS protection, and alert rules. Startup refuses to run without most of these.
- One migration in S8b (actor-type check constraint). M2 later needs a second one (user and session columns, now including the never-reset signal and the per-session baseline).
- Parents can be signed out of an eleventh-oldest browser without warning (audited, visible in access history).
- The precedence differs from the reviewer's proposal (binding before CSRF), as the framework orders it; documented and tested.

## What would change these decisions

- Multiple API instances: the gates and the per-account limiter become per-instance; a distributed limiter (Redis or PostgreSQL advisory-lock based) needs its own ADR, and the pool budget becomes per instance against `max_connections`.
- Measured p99 `lock_hold` > 200 ms, or gate saturation from a single account in production: lower `RowLockTimeout` per the rule above, or pull the M2 per-account limiter forward.
- Hosting on AWS: KMS encryptor addendum. A platform that cannot give owner-only mounts: document the mode and set `AllowGroupAccess`.
- Brief 07 needing per-family password-failure history without a query-time join: add `FamilyId` to password-login failures (revisit N-3).
- A requirement that cross-site requests be rejected before any body parsing: move the CSRF check from an endpoint filter to a middleware keyed on `CsrfHeaderRequiredMetadata` (precedence then 403 → 400).
- A self-check that takes too long on a large user table: sample per key id with a SQL-side filter instead of streaming every row (the key id sits at a fixed offset of the decoded payload).
- Out-of-band notification and a password reset path existing: raise the code-failure ladder cap from 4 h to 24 h.

## Open questions for the user (defaults apply until answered; nothing blocks S8a–S8d)

1. **Hosting provider, region and key-at-rest protection.** Reviewer recommendation: host in an **EU region**. The briefs do not name a hosting jurisdiction. Brief 08 names North Macedonia "and any target markets" and requires a legal review of cross-border processing before deployment, so an EU region is a recommendation that the legal review must confirm (North Macedonia is not an EU member state). If Azure: `AzureKeyVault` with a managed identity and an **HSM-backed key**. Otherwise: `Certificate` with a **password file**. AWS needs a KMS encryptor addendum. Needed before S8e is closed for production (S8e builds `Certificate` either way).
2. **Production host names and HSTS scope.** Exact `AllowedHosts`. Reviewer recommendation: `IncludeSubDomains` **off on the API host**, and preload (if wanted) later at the apex domain once every subdomain is ours and HTTPS-only (ties to the same-origin topology recommendation).
3. **M2 scope before production.** Reviewer recommendation: build M2 **and** an authenticated password-change endpoint before production, with the code-failure ladder capped at **4 h** until out-of-band notification and password reset exist (then 24 h), plus the redesigned never-reset signal. Without password change the signal is not actionable.
4. **Alert routing.** Reviewer recommendation: route through **metrics and logs** (the metric and log sources listed in Deployment notes) in whatever monitoring stack the platform has. Alert payloads carry the EventId and counts only. Still needed from you: the monitoring stack and the on-call contact. The deployment checklist blocks release until the rules exist.
5. **Session cap value.** Default **10** per parent, least-recently-used eviction; the reviewer confirmed 10. Change only if parents are expected to use more than 10 browsers.
6. **Unenrolled-account takeover (new, outside S8, product decision).** Until TOTP is enrolled, the password alone gives access to a pre-enrollment session, so anyone who knows (or guesses) the password of a registered but unenrolled account can enroll **their own** TOTP and lock the owner out. Options:
   - (a) Email verification before enrollment: confirm needs a code sent to the mailbox. This needs the email channel, which is not chosen yet.
   - (b) Expire unenrolled accounts: abandoned-enrollment login is refused after a short deadline (for example 24 h after registration, with the same generic 401 as a wrong password), and a cleanup job deletes such accounts (M8 deletion rules and audit apply). This also frees squatted emails.
   - **Recommendation: (b) now, and add (a) as soon as an email provider exists.** (b) needs no new data and shrinks the window from unlimited to a day. (a) then closes it for anyone who does not control the mailbox.

## Review log

- 2026-12-01: Proposed by solution-architect for S8 (G-pool, G-testing-env, L8, MFA audit/L2, Data Protection production, M2 design, end-to-end secret test, L1/L4).
- 2026-12-01: Revised after the security-privacy design review.
- 2026-12-01: Accepted after S8a passed QA, code review and security review (security re-check of the revised design: approve with changes, carried by S8b–S8g).
  - R1 (High, S8c): revoke-all updates every unrevoked row, audits and counts live rows only (`RETURNING` live flag), with a race test.
  - R2 (Medium, S8d): third `register` gate (4 permits) in the budget (52), plus `lock_timeout` on registration.
  - R3 (Medium, S8d): pool-acquisition timeout → 503 `service_busy` on every path, EventId 101 with the type only.
  - R4 (Low, S8d): binding runs before endpoint filters. The precedence is corrected to the verified order (binding before CSRF, which differs from the reviewer's proposal, documented), the oracle test includes malformed JSON, and EventId 1051 is a once-per-minute Warning while alerting uses the metric.
  - R5 (High, M2 design): never-reset total, per-session acknowledged baseline, sign-in-after-failures flag, non-overstating wording, 4 h cap until notification and password reset exist, bounded account-limiter partitions.
  - R6 (Medium, S8b): `\A…\z` patterns, `maxLength`, match timeout, architecture test, `\n`-suffix tests.
  - R7 (Low, S8b): operator roster and ticket location, readers and retention; the allow-list is not authentication; the reset stays gated.
  - R8 (Medium, S8e): password file, no expiry failure (1044), self-check by key id with gauges (1045), owner check, separation of duties, encrypted DB backups.
  - Adopted recommendation: unreadable TOTP secret → non-counting 503 `mfa_unavailable` (changes ADR-0002).
  - R9 (Medium, S8f): headers, metrics, traces, forced 500 with the full exception chain, identity plaintext checks, S8 paths, HttpLogging architecture test, fixed Npgsql data source name.
  - S8a notes: HSTS over HTTPS, `X-Forwarded-Host` untrusted, publish artifact check, `ValidateOnStart` guard.
  - Deployment notes added (edge DDoS, alert payloads). New open question 6 (unenrolled-account takeover). Open questions updated with the reviewer's recommendations.
- 2026-12-03: S8b implemented (pending QA and security gates); implementation notes added under decision 4.
- 2026-12-03: S8b review fix round (code review: approve with changes). M1 `sessionsRevoked` bound widened and the general rule added to decision 4; L1 pattern check switched to an allow-list grammar; L2 `attemptsRemaining` cross-key rule enforced in `MfaAudit`; migration rollback note added.
