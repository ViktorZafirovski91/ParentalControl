# Auth slice plan S0–S8 (parent identity, Phase 1)

- Source ADRs: ADR-0001 (auth/tokens, per-account attempt guard, revocation rules), ADR-0002 (mandatory TOTP MFA, S6/S7 checklist), ADR-0003 (tests), ADR-0004 (persistence, scoping, audit)
- Updated: 2026-12-01, after the S6/S7 reviews (on top of: security-privacy review H1–H3, M1–M8, L1–L9; two user decisions (MFA mandatory at registration; `Audit:RecordClientInfo=false` by default); security re-review C1–C3, X1–X3; S4 reviews; three S5 reviews; S5 commit 2a4e194)
- Each slice is done only when its acceptance tests (listed in the ADRs) pass, `dotnet build` has 0 warnings, and a DEVLOG entry exists. S4–S7 also need the security-privacy-reviewer gate.

## Status

| Slice | Status |
|---|---|
| S0–S3 | done |
| S4 | DONE (6c981db) |
| S5 | DONE (2a4e194) |
| S6 + S7 | **DONE** (cc784ac + gate-fix commit; 764 tests; all gates passed 2026-12-01) |
| S8 | **next slice** (required list below) |

## Dependency and ordering

```
S0 ─ S1 ─ S2 ─ S3 ─ S4 ─ S5 (refresh/logout, RevokeAllSessions) ─ [S6 (enrollment) + S7 (MFA login)] ─ S8 (hardening, gate)
```

- Order is **S4, then S5, then S6 + S7 together (X1)**. S6 depends on S5: confirm calls the shared `RevokeAllSessions` service and its tests need the refresh endpoint (the old refresh cookie must be rejected after enrollment; the new session must refresh).
- **S6 and S7 ship together** to any shared environment (merge S6 only together with S7, or S7 immediately after). After S6, an enrolled parent can only log in through `login/mfa`. An environment with S6 but without S7 locks every enrolled parent out.
- **No non-auth feature endpoint** (Devices, Policies, and so on) merges before S6 + S7. With mandatory MFA such endpoints cannot be reached end to end before then. The S4 endpoint-enumeration test also protects them.
- Dashboard work starts after S4. The register → enroll flow needs S5 and S6 as well.

## Backend slices (backend-developer)

### S0 Foundations: done
TimeProvider, ProblemDetails with `code`/`traceId`, validated options, 429 shape, `no-store` on `/api/auth/*`, Testcontainers fixture, ApiFactory, log capture.

### S1 Identity model and first migration: done
`IdentityUserContext<ParentUser, Guid>`, Family, FamilyMembership, AuthSession, RefreshToken, MfaChallenge, RecoveryCode, `InitialIdentityAndAudit`. Sessions and refresh tokens cascade-delete with the user.

### S2 Audit module: done
`IAuditLog.Record` / `RecordAndSaveAsync`, `audit.audit_events`, key allow-list. `Audit:RecordClientInfo` defaults to `false` in code (`AuditOptions` and `appsettings.json`).

### S3 Registration: done (completed in S4)
Validation, user + family + Owner membership + audit in one transaction, 409 handling, the 8 KB body cap on `/api/auth/*` (413 `payload_too_large`, L8 body half), CSRF header (M4), pre-enrollment session + refresh token in the same transaction, `AuthenticatedResponse` with `mfaSatisfied: false, mfaEnrollmentRequired: true` and the cookie.

### S4 Token issuance, login, `/api/me`, policies: **DONE** (commit 6c981db, 420 tests; follow-ups done with S5)
- JWT issuer with `family_role` and `kid`; pinned validation (H3); signing-key validation (test key admitted only in `Testing`).
- Explicit `family_role` mapping that fails closed; sessions, refresh cookie, pre-enrollment lifetime.
- Login per the H1 order; `AddSignInManager()` removed; MFA users get an `MfaChallenge` (no counter reset); not-yet-enrolled users get a pre-enrollment session.
- **Per-account attempt guard** (`Modules/Identity/Lockout/`): per-user transaction, `SELECT ... FOR UPDATE`, reload, atomic counter update, lockout on the injected `TimeProvider`, 10 / 15 min, reset only at full authentication with the session, `contended` fail-closed, already-locked → 423 without increment.
- Policies (`FallbackPolicy` and `DefaultPolicy` both `ParentMfa`), 403 `mfa_required`, `ICurrentParent`, `GET /api/me`, CSRF filter, CORS allow-list, client-address resolver and forwarded-headers guard (M1).
- **S4 follow-ups (done with S5)**: hash verified before the row lock; `BeginAsync` takes a `CredentialSnapshot`, re-check under the lock with one re-verify (max 2 rounds) then `contended`; `RowLockTimeout` default 2 s, validated 1 ms .. 30 s; `CancellationToken.None` after verification; `55P03` on any statement → `contended`; `AccountAttemptScope.ExecuteAsync(Func<Task<T>>)` for in-scope DB work; `LockoutEnabled = false` ignored with a warning; audit reason `password_too_long`; the lockout-method architecture test.

### S5 Refresh rotation and logout: **DONE** (commit 2a4e194, 534 tests, three reviews)
- `token/refresh` in the ADR-0001 order: cookie parsed with `OpaqueToken.TryHash` (base64url alphabet validated, never throws), malformed → 401 `invalid_refresh_token` (QA D1); deleted user → `invalid_refresh_token` (cascade; `user_invalid` unreachable); grace/superseded with the M3 audit and no `Set-Cookie`; reuse detection; H2 user/membership/MFA-state re-read; single conditional consume, **loser always `refresh_token_superseded`, also with `RotationGracePeriod = 0`**; slide guarded by `RevokedAt IS NULL` and capped at the absolute expiry; reuse/H2 revokes with `CancellationToken.None`; `RotationGracePeriod` validated 0 .. 60 s.
- **No lockout check and no user row lock on refresh, logout, or logout-all (X2).**
- `logout` (204, idempotent, malformed cookie never 500), narrowed per **L-d**: the cookie's session is revoked; the bearer-`sid` session is revoked as well only when there is no usable cookie or both sessions belong to the same user.
- `logout-all` (`Parent`): **`auth-refresh` bucket**; writes `auth.sessions.revoked_all` only when something was revoked. Credential-change triggers (MFA enrollment, MFA reset, password change/reset) always write it, also with a count of 0, plus one `auth.session.revoked` per session.
- Login/register revoke the presented cookie's session with reason **`logout`** (hygiene; pairs with the L8 session cap).
- `SessionRevocation`: joins an existing ambient transaction (no nested `BeginTransaction`; the caller's commit persists the UPDATE and the audit); log lines written after commit.
- Audit semantics: on anonymous refresh/login events `ActorUserId` is the **subject** user.
- Accepted and recorded: revoked sessions' access tokens stay valid up to 10 min; anonymous 401 on unknown route / 405 / 415; grace boundary tested at 15 s − 1 ms and 16 s (microsecond storage).

### S6 TOTP enrollment (depends on S5; ships with S7): **DONE** (cc784ac + gate fixes)
**Definition of done: ADR-0002 "S6/S7 implementation checklist".** Key preconditions:
- Every verifying step runs inside an `AccountAttemptScope`; setup passes a `CredentialSnapshot`.
- **All in-scope DB work goes through `AccountAttemptScope.ExecuteAsync`**, including `SessionRevocation` for the revoke-all, so `55P03` maps to `contended`.
- **Confirm checks the live `sid`** first (401 `session_expired`) and re-checks it plus `TwoFactorEnabled` under the lock.
- **Confirm revokes all sessions (`mfa_enrolled`) in the same scope commit** as enabling MFA (L-c); tests assert every old session revoked and every old refresh cookie rejected (enrollment replaces the session).
- `contended`: setup 401 `invalid_credentials`, confirm 401 `invalid_mfa_code`, audit `contended`, no state change.
- Data Protection: persisted key ring path; startup guard outside Development that also checks `KeysPath` is **writable**; **a test proves the key ring survives a host restart**; purpose `FamilySafety.Identity.Totp.v1` with the **per-user sub-purpose (required)**. TOTP secret, `otpauthUri`, and codes never logged.

### S7 MFA login, recovery codes, manual reset (ships with S6): **DONE** (cc784ac + gate fixes)
**Definition of done: ADR-0002 "S6/S7 implementation checklist".** Key preconditions:
- `login/mfa`: `mfaToken` parsed **only** with `OpaqueToken.TryHash` (malformed → 401 `mfa_challenge_expired`, never 500); scope + challenge re-read under the lock; challenge `FailedAttempts` (kill at 5) + account counter + audit in one commit; success: consume, counter reset, session, audit in one commit. **The recovery-code path requires `TwoFactorEnabled`** (else `mfa_challenge_expired`, nothing counted).
- **Every challenge kill sets `ExpiresAt = CreatedAt`** (no clock-skew window).
- **Outstanding-challenge cap (3 per user)** in the login scope (touches `ParentLogin`).
- `contended`: 401 `invalid_mfa_code`, `attemptsRemaining` unchanged, audit `contended`.
- **Manual MFA reset revokes all sessions (`mfa_reset`) in the same commit** under the user row lock, via `ExecuteAsync`, kills outstanding challenges; revoke-all with `credentialChange` writes `revoked_all` (also with count 0) plus one `auth.session.revoked` per session; tests assert it. **The reset is a service operation only; it must not run in production until the operator gate exists** (see gates: MfaReset operator gate).
- Recovery codes: normalization, single use; `mfa/recovery-codes/regenerate` (`ParentMfa`, **requires a live `sid`**, 401 `session_expired`, inside a scope, no counter reset); replayed TOTP code rejected everywhere.
- Future password change/reset (not in Phase 1) must kill outstanding MFA challenges in the same scope commit (ADR-0002).

### S8 Hardening and security gate: **next slice**
Required list:
- End-to-end secret-in-logs test (register → enroll → login → MFA → refresh → logout).
- Run security-privacy-reviewer on S4–S7 and fix its findings.
- **G-pool**: global concurrency limiter on `auth-login` **and `auth-mfa`** (bounds in-flight attempts across all partitions), explicit `Maximum Pool Size` in the connection string sized above it; re-check `RowLockTimeout` (2 s) against measured attempt latency.
- **G-testing-env**: startup refuses environment `Testing` unless the host is test-hosted (marker only the test factory sets).
- **L8 session cap** (e.g. 10 per user, revoke the oldest with `session_cap`): bounds revoke-all audit volume and the lock hold time of revoke-all.
- **FamilyId and `Data.step` on every MFA audit event** (ADR-0004), so brief 07 access history works per family; test per event type. Includes setup password failures and password-login `auth.lockout.started` (security N-3, unless closed in the S6/S7 gate fix batch), and a FamilyId test per reason (`contended`, `locked`, lockout started from setup, confirm and `login/mfa`). Optional (N-4): a non-counting audit event when an access token from a dead session is used (for example `auth.session.expired_use`).
- **M2 design note** (ADR-0001): escalating lockout counts `login/mfa`, confirm, and regenerate failures, plus a parent-visible "password correct, second factor failing" signal. May ship as the design only; implementation stays a pre-production gate.
- **Data Protection**: production key-at-rest protection chosen with the hosting, a key-ring backup kept separate from the DB, and alerting on error log event 1037 (decrypt failure of a stored TOTP secret). Plus owner-only permissions on the key-ring directory and key files (Unix `UnixCreateMode` 0700, or a documented mount mode; security N-2).
- Closed in S5: commit-time / any-statement `55P03` → `contended`; `LockoutEnabled = false` cannot weaken lockout; lower `RowLockTimeout` (now 2 s).
- **S6/S7 gate leftovers (info, from the 2026-12-01 round-2 reviews)**:
  - Redaction guard: include global-namespace types; match `.Migrations` only as a whole namespace segment; unwrap `Nullable<>` and cover `IEnumerable<KeyValuePair<string,string>>`; optionally a sentinel-value check of the printed output.
  - Key-ring probe: backdate the non-probe file in the sweep test; optionally match only `.write-probe-<32 hex>`; catch `ArgumentException` from `Directory.CreateDirectory` so an invalid `KeysPath` fails with the path-free message.
  - Move `AuthProblems` out of `Endpoints` if more non-endpoint callers appear.
  - ADR-0004 note: password-login `auth.login.failed` is account-scoped (`ActorUserId`); the family is resolved at query time (security N-3 decision).
- Cheap pre-production items that may be pulled in here: L1 (Include Error Detail guard), L4 (HSTS, AllowedHosts), L2 (per-key audit value allow-lists, now keyed by event type, including the `auth.mfa.reset` ticket-only `reason` and `operatorId`).

## Cross-module rules (bind later slices and modules)
- **L-c**: any future code that removes a `FamilyMembership` or changes its role or family MUST revoke that user's sessions (`membership_changed`) in the same transaction. The H2 re-read on refresh is not atomic with the consume and does not see role changes within the same family.
- **Opaque tokens**: every presented opaque token (refresh cookie, `mfaToken`, any future one) is parsed only with `OpaqueToken.TryHash`.
- **In-scope DB work**: any code running inside an `AccountAttemptScope` makes its DB calls through `ExecuteAsync`.
- **Password change/reset**: verifies through the guard and, in the same scope commit, sets the new hash, revokes all sessions (`credentialChange`), **and kills all outstanding MFA challenges** (`ExpiresAt = CreatedAt`).
- **Challenge kill**: always `ExpiresAt = CreatedAt`.
- **M8**: the account-deletion design must audit the termination of the cascade-deleted sessions.
- **Brief 07 access history**: `ActorUserId` on anonymous auth events is the subject user; render by `ActorType` (including `operator`: "support action on your account", operator id not shown).

## Dashboard slices (dashboard-developer)

- **D1 (after S4 + S5 + S6)**: register and login screens; access token in memory only; `X-Requested-With: fs-dashboard` on every `/api/auth` call; registration routes straight to TOTP enrollment (client-side QR from `otpauthUri`, confirm, show recovery codes once). Route to enrollment whenever `mfaEnrollmentRequired` is true or any call returns 403 `mfa_required`. No other feature is rendered before enrollment. Handle 409 `mfa_already_enabled` on confirm (go to login or home) and 413 `payload_too_large` as a generic error. A 401 `invalid_credentials` can also mean "busy, try again" (contention); show the generic message, no special case.
- **D2 (after S7)**: MFA challenge screen (TOTP or recovery code, `attemptsRemaining`, expired-challenge restart, including a challenge superseded by a newer login), low-recovery-codes warning from `/api/me`, 423 `account_locked` with `retryAfter` on login and MFA steps. Regenerate: 401 `session_expired` means sign in again. Later (with M2): the "second factor failing" notice.
- **D3 (after S5)**: single-flight refresh (Web Locks or BroadcastChannel), silent refresh before expiry, handling for `refresh_token_superseded` (retry once after a short delay; also returned to the loser of a concurrent refresh) and the other refresh errors (`invalid_refresh_token`, `refresh_token_reused`, `session_expired`: go to login), logout and logout-everywhere (both 204). Refresh never returns 423, so no lockout handling is needed on the refresh path.
- **D-CSP (with D1, required)**: strict CSP per ADR-0001 (no inline script, no `unsafe-eval`, `connect-src` to the API origin, `frame-ancestors 'none'`), needed by brief 07.
- **Access history (brief 07, later)**: render anonymous auth events by `ActorType` ("attempt on your account", "session ended by the system", "support action on your account"), never as the parent's own action. Needs `FamilyId` on MFA events (S8).

## Android (android-developer)

No slice. The child agent uses device credentials, which need a separate pairing ADR. Parent auth is dashboard-only in Phase 1. Constraint for that ADR (L-e): device tokens get a separate audience/signing key, or all tokens carry a token-type claim the parent handler requires, so a device token can never pass `Parent`/`ParentMfa`.

## Pre-production gates (not slice-bound unless marked; all must be closed before production)

| Id | Item | ADR |
|---|---|---|
| M1 | Forwarded-headers values reviewed for the real topology (the guard only enforces that they are set) | 0001 |
| M2 | Per-email-hash login limiter and escalating lockouts. Escalation **must explicitly count `login/mfa`, confirm, and regenerate failures**, not only password failures (never refresh, X2), and a **parent-visible signal for "password correct, second factor failing"** is required. Rationale: long-run TOTP guessing at about 10 guesses per 15 min, indefinitely, succeeds roughly 8% per month. Until then: accepted lockout DoS by anyone who knows an email | 0001 |
| M5 | TOTP re-enrollment after recovery-code login (password through the guard, revoke in the same commit) | 0002 |
| M6 | Larger breached-password corpus; repeated/sequential pattern rejection | 0001 |
| M7 | Retention job (12 months audit; sessions 30 days; challenges and consumed refresh tokens 7 days), PIA/data-flow entries, IP truncation before client info is enabled | 0004 |
| M8 | Account/family deletion and export ADR (must audit termination of cascade-deleted sessions); consent/terms-version record | 0004, 0001 |
| L1 | Startup guard refusing Npgsql `Include Error Detail` outside Development | 0004 |
| L2 | Per-key audit value allow-lists, keyed by (`EventType`, key): `auth.mfa.reset` `reason` = ticket id only, `operatorId` = opaque id from the operator list; `step` from a fixed set | 0004 |
| L3 | DB roles: app without UPDATE/DELETE on audit; separate retention and migration roles | 0004 |
| L4 | HSTS, exact AllowedHosts | 0001 |
| L6 | Email normalization, ASCII-only local part, punycode domains | 0001 |
| L8 | **Session cap per user** (open; login/register already revoke the presented cookie's session; bounds revoke-all audit volume and lock hold time; S8). Body limit: **done** | 0001 |
| L9 | Redact `access_token` in logged request paths (SignalR) | 0001 |
| L-e | Device tokens: separate audience/key or required token-type claim, before the device-credential ADR | 0001 |
| G-pool | **S8**: global `auth-login` **and `auth-mfa`** concurrency limiter, explicit `Maximum Pool Size` (`RowLockTimeout` already lowered to 2 s) | 0001 |
| G-testing-env | **S8**: refuse environment `Testing` unless test-hosted | 0001 |
| MFA-audit | **S8**: `FamilyId` and `Data.step` on every MFA audit event (brief 07 access history) | 0002, 0004 |
| MfaReset | Lost-factor support process gate: operator identity (`ActorType = operator` + allow-listed `operatorId`), invocation path (CLI or admin tool, never a public route without its own review and ADR), runbook that waits out the 10-minute access-token residual (or an MFA epoch is added), ticket-id-only reason. The reset must not run in production before this exists | 0002, 0004 |
| ~~G-commit~~ | Closed in S5: `55P03` on any attempt statement → `contended` (`ExecuteAsync`) | 0001 |
| ~~G-lockout-flag~~ | Closed in S5: `LockoutEnabled` ignored (parents always lockable), warning logged | 0001 |
| DP | Data Protection key-at-rest protection (certificate or KMS), a **key-ring backup kept separate from the DB**, and **alerting on error log event 1037** (lost or unreadable key ring: TOTP attempts then fail closed and count toward the shared lockout, which also blocks recovery-code login for 15 min) | 0002 |
| Legal | Brief 08 legal review: decides whether `Audit:RecordClientInfo` may be enabled | 0004 |

## Accepted residuals (recorded in the S4, S5 and S6/S7 reviews)
- Known-account login path costs more DB round trips than the unknown path, and a known account under a burst queues on its row lock: a timing/contention signal for account existence. Accepted alongside the register 409 and login 423 enumeration; revisit with email verification.
- Lockout DoS: anyone who knows an email can block new logins for 15 minutes at a time (signed-in parents stay signed in, X2). Addressed by M2.
- Slow long-run TOTP guessing below the lockout rate (about 10 guesses per 15 min, indefinitely, roughly 8% per month) until M2 escalation and the parent-visible signal exist.
- Lost or unreadable Data Protection key ring: TOTP attempts count toward the shared lockout, which blocks recovery-code login for 15 minutes; recovery codes work when the account is not locked. Mitigated by the DP gate (backup, alert on 1037).
- Pool exhaustion under a burst: mitigated by hash-before-lock and the 2 s `RowLockTimeout`; closed by G-pool in S8.
- Access tokens of a revoked session stay valid for up to 10 minutes (confirm and regenerate check the live `sid`; a manual reset runbook waits the window out).
- Anonymous requests to unknown routes, or with a wrong method/content type, get the bare 401 (fallback policy) instead of 404/405/415.
- Grace-window boundary is tested at 15 s − 1 ms and 16 s because of microsecond timestamp storage, not at exactly 15 s.

## Open items (non-blocking for S4–S8)
Deployment topology (same origin recommended; sibling subdomains only without untrusted subdomains), HIBP range API (default no), email provider and verification/reset timeline (includes the accepted email-squatting risk), CI provider with Docker, lost-factor support process (now the MfaReset gate), MFA/credential epoch on sessions (defence in depth for H2 and for the reset access-token residual).

## Review log
- 2026-11-27: Plan created with ADR-0001/0002/0003/0004; updated after the security-privacy review and the security re-review (X1 ordering S4 → S5 → S6 + S7).
- 2026-11-27: S4 reviews. S4 marked DONE (commit 6c981db, 420 tests). Attempt guard recorded; S4 follow-ups listed. S5 design constraints added. S6/S7 rewritten around `AccountAttemptScope`, with the outstanding-challenge cap. S8 gates G-pool, G-commit, G-lockout-flag, G-testing-env plus L-e; accepted residuals section added.
- 2026-11-27: S5 reviews (three). S5 marked implemented, pending commit (461 tests). G-commit and G-lockout-flag closed; G-pool narrowed. S6/S7 preconditions made explicit. Cross-module rules added (L-c, M8, `ActorUserId`). New accepted residuals.
- 2026-11-27: S5 committed (2a4e194, 534 tests) and marked DONE. Normative details recorded: race loser superseded also with grace 0; logout-all on `auth-refresh`, silent when nothing revoked (credential-change triggers always audit); `ExecuteAsync` mandatory for in-scope DB work incl. S6/S7 revoke-all; logout narrowed (L-d); presented-cookie revocation reason `logout`; `OpaqueToken.TryHash` mandatory for presented tokens incl. the S7 `mfaToken`. S6/S7 now point to the ADR-0002 implementation checklist as their definition of done.
- 2026-12-01: S6/S7 reviews. S6/S7 marked IMPLEMENTED, review fixes in progress, pending commit; S8 is the next slice with its required list. Recorded: password change/reset kills outstanding MFA challenges in the same scope commit; challenge kill = `ExpiresAt = CreatedAt`; regenerate requires a live `sid`; recovery-code path requires `TwoFactorEnabled`; revoke-all with `credentialChange` writes `revoked_all` (even 0) plus one `auth.session.revoked` per session; key-ring persistence test and writable `KeysPath` check; lost-key-ring effect on the shared lockout and event 1037 alerting (DP gate); M2 counts every code-verifying step plus a parent-visible signal (about 8% per month at 10 guesses per 15 min); MfaReset operator gate (`ActorType = operator`, `operatorId`, CLI/admin tool, wait out the 10-minute residual, ticket-only reason); L8 session cap, `FamilyId`/`step` on MFA audit events, key-at-rest protection with a separate backup, G-pool covering `auth-mfa` added to S8 and the gates.
