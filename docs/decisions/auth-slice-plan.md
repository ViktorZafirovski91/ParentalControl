# Auth slice plan S0–S8 (parent identity, Phase 1)

- Source ADRs: ADR-0001 (auth/tokens, per-account attempt guard, revocation rules), ADR-0002 (mandatory TOTP MFA), ADR-0003 (tests), ADR-0004 (persistence, scoping, audit)
- Updated: 2026-11-27, after the security-privacy review (H1–H3, M1–M8, L1–L9), two user decisions (MFA mandatory at registration; `Audit:RecordClientInfo=false` by default), the security re-review (C1–C3, X1–X3), the S4 reviews (attempt guard, accepted residuals, S8 gates), and the three S5 reviews (guard contract, refresh, revocation rules, L-c)
- Each slice is done only when its acceptance tests (listed in the ADRs) pass, `dotnet build` has 0 warnings, and a DEVLOG entry exists. S4–S7 also need the security-privacy-reviewer gate.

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
- **S4 follow-ups (implemented with S5)**: hash verified before the row lock; `BeginAsync` takes a `CredentialSnapshot`, re-check under the lock with one re-verify (max 2 rounds) then `contended`; `RowLockTimeout` default 2 s, validated 1 ms .. 30 s; `CancellationToken.None` after verification; `55P03` on any statement → `contended`; `LockoutEnabled = false` ignored with a warning; audit reason `password_too_long`; the lockout-method architecture test.

### S5 Refresh rotation and logout: **IMPLEMENTED, pending commit** (461 tests green, three reviews done)
- `token/refresh` in the ADR-0001 order: malformed cookie → 401 `invalid_refresh_token` (QA D1); deleted user → `invalid_refresh_token` (cascade; `user_invalid` branch unreachable); grace/superseded with the M3 audit and no `Set-Cookie`; reuse detection; H2 user/membership/MFA-state re-read; single conditional consume, **loser always `refresh_token_superseded`**; slide guarded by `RevokedAt IS NULL` and capped at the absolute expiry; reuse/H2 revokes with `CancellationToken.None`; `RotationGracePeriod` validated 0 .. 60 s.
- **No lockout check and no user row lock on refresh, logout, or logout-all (X2).**
- `logout` (204, idempotent, malformed cookie never 500): cookie session and bearer-`sid` session each revoked under their own credential. `logout-all` (`Parent`): rate-limited with `auth-refresh`; writes `auth.sessions.revoked_all` only when something was revoked. Login/register revoke the presented cookie's session (hygiene; pairs with the L8 session cap).
- `SessionRevocation` (`RevokeSessionAsync` / `RevokeAllSessionsAsync`): **joins an existing ambient transaction** (no nested `BeginTransaction`; the caller's commit persists the UPDATE and the audit); inside an `AccountAttemptScope` a `55P03` maps to `contended`; log lines written after commit.
- Audit semantics: on anonymous refresh/login events `ActorUserId` is the **subject** user (brief 07 access history must not show it as the parent's own action).
- Accepted and recorded: revoked sessions' access tokens stay valid up to 10 min; anonymous 401 on unknown route / 405 / 415; grace boundary tested at 15 s − 1 ms and 16 s (microsecond storage).
- Remaining for "done": commit, DEVLOG entry.

### S6 TOTP enrollment (depends on S5; ships with S7)
**Preconditions / design constraints carried from the S4 and S5 reviews:**
- Every verifying step runs inside an `AccountAttemptScope` (ADR-0002 "Attempt guard rule"); setup passes a `CredentialSnapshot`.
- **Confirm checks the live `sid`** first (401 `session_expired`), and re-checks it plus `TwoFactorEnabled` under the lock.
- **Confirm revokes all sessions (`mfa_enrolled`) in the same scope commit** as enabling MFA (L-c: H2 sees MFA only as a boolean), via `RevokeAllSessions` joining the scope's transaction; tests assert every old session is revoked and every old refresh cookie rejected.
- **`contended` behaviour**: lock timeout / `55P03` on any statement → setup 401 `invalid_credentials`, confirm 401 `invalid_mfa_code`, audit `contended`, no state change.
- Scope: `mfa/totp/setup` (verify password before lock → scope → 423 → wrong password counts → 409 if enabled → 15-min pending secret, no counter reset); `mfa/totp/confirm` (CSRF → live `sid` → 409 → scope → 423 → pending checks → verify with replay rule → one commit: recovery codes, revoke-all, new MFA session and cookie, counter reset, audit).
- Data Protection: persisted key ring path with a startup guard outside Development; purpose `FamilySafety.Identity.Totp.v1` with a per-user sub-purpose (M5).
- Tests: ADR-0002 enrollment criteria, guard tests for setup and confirm, same-commit revoke-all, M4 (confirm, small body), wrong-user ciphertext, revoked-`sid` confirm, already-enabled confirm, parallel confirm, pre-enrollment reach.

### S7 MFA login, recovery codes, manual reset (ships with S6)
**Preconditions / design constraints:**
- `login/mfa` inside an `AccountAttemptScope`: challenge lookup → scope + challenge re-read under the lock → 423 → verify → failure: **challenge `FailedAttempts` (kill at 5) + account counter + audit in one commit** → success: consume challenge, counter reset, session, audit in one commit. MFA failures share the account counter.
- **Outstanding-challenge cap (3 per user)**, oldest killed on creation, written in the login scope (touches `ParentLogin`).
- **`contended` behaviour**: 401 `invalid_mfa_code`, `attemptsRemaining` unchanged, audit `contended`.
- **Manual MFA reset revokes all sessions (`mfa_reset`) in the same commit** as the reset (L-c), under the user row lock, and kills outstanding challenges; tests assert it.
- Recovery-code use; `mfa/recovery-codes/regenerate` (`ParentMfa`, inside a scope, no counter reset).
- Tests: H1 count reset after the MFA step, guard tests for `login/mfa` and regenerate, mixed password + code failures lock at 10, parallel wrong codes on one challenge never exceed 5, challenge cap, same-commit revoke-all on reset, M4 (login/mfa, small body), ADR-0002 login and reset criteria.

### S8 Hardening and security gate
- End-to-end secret-in-logs test (register → enroll → login → MFA → refresh → logout).
- Run security-privacy-reviewer on S4–S7 and fix its findings.
- **Required in S8 (from the S4/S5 reviews)**:
  - Global concurrency limiter on `auth-login` and `auth-mfa` (bounds in-flight attempts across all partitions), explicit `Maximum Pool Size` in the connection string sized above it; re-check `RowLockTimeout` (2 s) against measured attempt latency.
  - Startup refuses environment `Testing` unless the host is test-hosted (marker only the test factory sets).
  - Closed in S5: commit-time / any-statement `55P03` → `contended`; `LockoutEnabled = false` cannot weaken lockout; lower `RowLockTimeout` (now 2 s).
- Cheap pre-production items that may be pulled in here: L1 (Include Error Detail guard), L4 (HSTS, AllowedHosts), L8 session cap (the body-limit half is done), L2 (per-key audit value allow-lists).

## Cross-module rules (bind later slices and modules)
- **L-c**: any future code that removes a `FamilyMembership` or changes its role or family MUST revoke that user's sessions (`membership_changed`) in the same transaction. The H2 re-read on refresh is not atomic with the consume and does not see role changes within the same family.
- **M8**: the account-deletion design must audit the termination of the cascade-deleted sessions.
- **Brief 07 access history**: `ActorUserId` on anonymous auth events is the subject user; render by `ActorType`.

## Dashboard slices (dashboard-developer)

- **D1 (after S4 + S5 + S6)**: register and login screens; access token in memory only; `X-Requested-With: fs-dashboard` on every `/api/auth` call; registration routes straight to TOTP enrollment (client-side QR from `otpauthUri`, confirm, show recovery codes once). Route to enrollment whenever `mfaEnrollmentRequired` is true or any call returns 403 `mfa_required`. No other feature is rendered before enrollment. Handle 409 `mfa_already_enabled` on confirm (go to login or home) and 413 `payload_too_large` as a generic error. A 401 `invalid_credentials` can also mean "busy, try again" (contention); show the generic message, no special case.
- **D2 (after S7)**: MFA challenge screen (TOTP or recovery code, `attemptsRemaining`, expired-challenge restart, including a challenge superseded by a newer login), low-recovery-codes warning from `/api/me`, 423 `account_locked` with `retryAfter` on login and MFA steps.
- **D3 (after S5)**: single-flight refresh (Web Locks or BroadcastChannel), silent refresh before expiry, handling for `refresh_token_superseded` (retry once after a short delay; also returned to the loser of a concurrent refresh) and the other refresh errors (`invalid_refresh_token`, `refresh_token_reused`, `session_expired`: go to login), logout and logout-everywhere (both 204). Refresh never returns 423, so no lockout handling is needed on the refresh path.
- **D-CSP (with D1, required)**: strict CSP per ADR-0001 (no inline script, no `unsafe-eval`, `connect-src` to the API origin, `frame-ancestors 'none'`), needed by brief 07.
- **Access history (brief 07, later)**: render anonymous auth events by `ActorType` ("attempt on your account", "session ended by the system"), never as the parent's own action.

## Android (android-developer)

No slice. The child agent uses device credentials, which need a separate pairing ADR. Parent auth is dashboard-only in Phase 1. Constraint for that ADR (L-e): device tokens get a separate audience/signing key, or all tokens carry a token-type claim the parent handler requires, so a device token can never pass `Parent`/`ParentMfa`.

## Pre-production gates (not slice-bound unless marked; all must be closed before production)

| Id | Item | ADR |
|---|---|---|
| M1 | Forwarded-headers values reviewed for the real topology (the guard only enforces that they are set) | 0001 |
| M2 | Per-email-hash login limiter, escalating lockouts (password/MFA attempts only, never refresh, X2). Until then: accepted lockout DoS by anyone who knows an email | 0001 |
| M5 | TOTP re-enrollment after recovery-code login (password through the guard, revoke in the same commit); per-user DP sub-purpose (if not done in S6) | 0002 |
| M6 | Larger breached-password corpus; repeated/sequential pattern rejection | 0001 |
| M7 | Retention job (12 months audit; sessions 30 days; challenges and consumed refresh tokens 7 days), PIA/data-flow entries, IP truncation before client info is enabled | 0004 |
| M8 | Account/family deletion and export ADR (must audit termination of cascade-deleted sessions); consent/terms-version record | 0004, 0001 |
| L1 | Startup guard refusing Npgsql `Include Error Detail` outside Development | 0004 |
| L2 | Per-key audit value allow-lists | 0004 |
| L3 | DB roles: app without UPDATE/DELETE on audit; separate retention and migration roles | 0004 |
| L4 | HSTS, exact AllowedHosts | 0001 |
| L6 | Email normalization, ASCII-only local part, punycode domains | 0001 |
| L8 | Session cap per user (open; login/register already revoke the presented cookie's session). Body limit: **done** | 0001 |
| L9 | Redact `access_token` in logged request paths (SignalR) | 0001 |
| L-e | Device tokens: separate audience/key or required token-type claim, before the device-credential ADR | 0001 |
| G-pool | **S8**: global `auth-login`/`auth-mfa` concurrency limiter, explicit `Maximum Pool Size` (`RowLockTimeout` already lowered to 2 s) | 0001 |
| G-testing-env | **S8**: refuse environment `Testing` unless test-hosted | 0001 |
| ~~G-commit~~ | Closed in S5: `55P03` on any attempt statement → `contended` | 0001 |
| ~~G-lockout-flag~~ | Closed in S5: `LockoutEnabled` ignored (parents always lockable), warning logged | 0001 |
| DP | Data Protection key-at-rest protection and separate key-ring backup | 0002 |
| Legal | Brief 08 legal review: decides whether `Audit:RecordClientInfo` may be enabled | 0004 |

## Accepted residuals (recorded in the S4 and S5 reviews)
- Known-account login path costs more DB round trips than the unknown path, and a known account under a burst queues on its row lock: a timing/contention signal for account existence. Accepted alongside the register 409 and login 423 enumeration; revisit with email verification.
- Lockout DoS: anyone who knows an email can block new logins for 15 minutes at a time (signed-in parents stay signed in, X2). Addressed by M2.
- Pool exhaustion under a burst: mitigated by hash-before-lock and the 2 s `RowLockTimeout`; closed by G-pool in S8.
- Access tokens of a revoked session stay valid for up to 10 minutes (confirm checks the live `sid`).
- Anonymous requests to unknown routes, or with a wrong method/content type, get the bare 401 (fallback policy) instead of 404/405/415.
- Grace-window boundary is tested at 15 s − 1 ms and 16 s because of microsecond timestamp storage, not at exactly 15 s.

## Open items (non-blocking for S4–S8)
Deployment topology (same origin recommended; sibling subdomains only without untrusted subdomains), HIBP range API (default no), email provider and verification/reset timeline (includes the accepted email-squatting risk), CI provider with Docker, lost-factor support process, MFA/credential epoch on sessions (defence in depth for H2).

## Review log
- 2026-11-27: Plan created with ADR-0001/0002/0003/0004; updated after the security-privacy review and the security re-review (X1 ordering S4 → S5 → S6 + S7).
- 2026-11-27: S4 reviews. S4 marked DONE (commit 6c981db, 420 tests). Attempt guard recorded; S4 follow-ups listed. S5 design constraints added (`RevokeAllSessions` joins the ambient transaction; refresh never takes the row lock or applies lockout). S6/S7 rewritten around `AccountAttemptScope`, with the outstanding-challenge cap. S8 gates G-pool, G-commit, G-lockout-flag, G-testing-env plus L-e; accepted residuals section added.
- 2026-11-27: S5 reviews (three). S5 marked implemented, pending commit (461 tests). S4 follow-ups marked implemented. Refresh/logout behaviour recorded (malformed cookie, cascade on deleted user, race loser superseded, revocation credential separation, logout-all rate limit and silent no-op, presented-cookie revocation). G-commit and G-lockout-flag closed; G-pool narrowed. S6/S7 preconditions made explicit (live `sid`, ship together, same-commit revoke-all on enrollment/reset, challenge caps inside the scope, `contended` codes). Cross-module rules added (L-c membership/role revocation, M8 session-termination audit, `ActorUserId` subject semantics). New accepted residuals (10-minute access tokens, anonymous 401 on unknown routes, grace boundary test points).
