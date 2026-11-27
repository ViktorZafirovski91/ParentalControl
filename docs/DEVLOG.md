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

### 2026-11-27 — ADR-0001..0004 updated after security review; MFA mandatory at registration; client info off by default
- **Area**: docs / security
- **By**: solution-architect
- **Change**: ADRs set to Accepted (with pre-production conditions). Password step on UserManager (H1); refresh re-reads user/membership/MFA state and credential changes revoke sessions (H2); pinned JWT validation and key-strength rules (H3); client-address/forwarded-headers rules with startup guard and IPv6 /64 partitions (M1); superseded-refresh audit (M3); CSRF header on all six cookie endpoints, exact-origin CORS (M4); new `family_role` claim; MFA mandatory and non-configurable, 1 h pre-enrollment sessions, enrollment replaces the session; `Audit:RecordClientInfo=false` by default with retention schedule. New `docs/decisions/auth-slice-plan.md` (S0–S8, dashboard D1–D3, pre-production gates).
- **Why**: security-privacy review findings and user decisions (mandatory MFA at registration; client info off until legal review).
- **Verification**: Design only; no code changed.
- **Gates**: security re-review of the updated ADR text recommended before S4.
- **Follow-ups**: ADR-0001 needs the new 413 `payload_too_large` code; S6 and S7 must ship together; lockout during refresh returns 423 but keeps the session (trade-off recorded).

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
