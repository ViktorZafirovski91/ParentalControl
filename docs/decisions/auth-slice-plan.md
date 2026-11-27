# Auth slice plan S0–S8 (parent identity, Phase 1)

- Source ADRs: ADR-0001 (auth/tokens), ADR-0002 (mandatory TOTP MFA), ADR-0003 (tests), ADR-0004 (persistence, scoping, audit)
- Updated: 2026-11-27, after the security-privacy review (H1–H3, M1–M8, L1–L9), two user decisions (MFA mandatory at registration; `Audit:RecordClientInfo=false` by default), and the security re-review (C1–C3, X1–X3)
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
`IdentityUserContext<ParentUser, Guid>`, Family, FamilyMembership, AuthSession, RefreshToken, MfaChallenge, RecoveryCode, `InitialIdentityAndAudit`. The review needs no schema change.

### S2 Audit module: done
`IAuditLog.Record` / `RecordAndSaveAsync`, `audit.audit_events`, key allow-list. `Audit:RecordClientInfo` already defaults to `false` in code (`AuditOptions` and `appsettings.json`, fixed in the S0–S3 review fixes). Nothing left to change here.

### S3 Registration: done as interim; completion is in S4
Implemented: validation, user + family + Owner membership + audit in one transaction, 409 handling, interim `201` without a body or cookie, and the 8 KB body cap on `/api/auth/*` (413 `payload_too_large`, L8 body half).
Completion (moved into S4 because it needs the token issuer): CSRF header required (M4); a pre-enrollment session (`PreEnrollmentLifetime`, 1 h) + refresh token in the same transaction; response `AuthenticatedResponse` with `mfaSatisfied: false, mfaEnrollmentRequired: true` and the cookie. Registration leads straight into enrollment.

### S4 Token issuance, login, `/api/me`, policies (required-before-S4 findings apply)
- JWT issuer with the `family_role` claim and `kid`; pinned validation (H3); signing-key options validation (≥ 32 bytes, distinct-byte check, one active key, test key refused outside Development/Testing).
- Explicit `family_role` mapping `owner`/`co_parent` ↔ `Owner`/`CoParent`; the issuer throws on an unmapped value; `OnTokenValidated` rejects unknown or missing values (401); `ICurrentParent` fails closed.
- Session and refresh-token creation, the `__Secure-fs_rt` cookie, pre-enrollment lifetime (register and abandoned-enrollment login). Sessions write `UserAgent`/`IpAddress` only when `Audit:RecordClientInfo = true`.
- Login per the H1 order on `UserManager`; remove `AddSignInManager()`; MFA-enabled users get an `MfaChallenge` + `MfaRequiredResponse` (no reset of the access-failed count); not-yet-enrolled users get a pre-enrollment session with `mfaEnrollmentRequired: true`.
- `AuthPolicies.Parent` / `ParentMfa`, **`FallbackPolicy` and `DefaultPolicy` both `ParentMfa` (C1)**, 403 `mfa_required` handler, `ICurrentParent` (with `FamilyRole`), `GET /api/me`.
- CSRF endpoint filter (register, login) and the CORS exact-origin allowlist (M4). Pipeline precedence stays 429 → 413 → CSRF 403.
- Client-address resolver, forwarded headers with cleared defaults, `ForwardLimit=1`, `Network:ForwardedHeaders:Mode` startup guard, IPv4 /32 and IPv6 /64 partition keys (M1).
- S3 completion.
- Tests: H1, H3, M1, M4 (register/login, small bodies), the policy tests (both policies pinned; effective-policy enumeration over all endpoints including `MapControllers`; `family_role` fail-closed), the mandatory-MFA tests from ADR-0002 (register response, abandoned-enrollment login, probe endpoint 403, 200 on `/api/me` with a `pwd`-only token, policy metadata for the rest of the allow-list), and the ADR-0003 harness (remote-IP filter, token forging, MFA user seeding).

### S5 Refresh rotation and logout (depends on S4)
- `token/refresh` in the ADR-0001 normative order: grace/superseded with the M3 audit and no `Set-Cookie`; reuse detection; H2 user/membership/MFA-state re-read; **no lockout check on refresh (X2)**; atomic consume; idle slide capped at the absolute expiry (pre-enrollment sessions never extended).
- `logout` (idempotent, 204), `logout-all`; CSRF header on refresh/logout. `token/refresh` and `logout` are `AllowAnonymous` at the bearer level and authenticate by cookie (or bearer `sid` for logout) in the handler; `logout-all` uses `Parent`.
- A shared `RevokeAllSessions(userId, reason)` service used by S6, S7, and future password change/reset (H2).
- Tests: H2 (including "refresh during lockout succeeds"), M3, M4 (refresh/logout, small bodies), concurrency (parallel refresh of one token), expiry boundaries with FakeTimeProvider, and pre-enrollment reach: a pre-enrollment session is not rejected with 403 `mfa_required` on refresh, logout, and logout-all.

### S6 TOTP enrollment (depends on S5; ships with S7)
- `mfa/totp/setup` (password re-entry in the H1 order, 15-min pending secret, 409 if already enabled), `mfa/totp/confirm` in the ADR-0002 normative order: CSRF → live `sid` check (401 `session_expired`) → 409 `mfa_already_enabled` → lockout 423 → pending checks → verify with replay rule → one transaction (recovery codes, revoke all sessions including the current one via `RevokeAllSessions`, new MFA session and cookie, reset the access-failed count). Parallel confirms resolved by the concurrency stamp (loser 409).
- Data Protection: persisted key ring path with a startup guard outside Development; purpose `FamilySafety.Identity.Totp.v1` with a per-user sub-purpose (M5, recommended now while no secrets exist).
- Tests: ADR-0002 enrollment criteria, M4 (confirm, small body), wrong-user ciphertext, revoked-`sid` confirm, already-enabled confirm, parallel confirm, pre-enrollment reach (setup and confirm not 403 `mfa_required` with a `pwd`-only token).

### S7 MFA login, recovery codes, manual reset (ships with S6)
- `login/mfa` (CSRF header, attempt cap, lockout check, reset the access-failed count only on success), recovery-code use, `mfa/recovery-codes/regenerate` (`ParentMfa`).
- Manual MFA reset service operation (no public endpoint), revoke-all `mfa_reset`, audit `auth.mfa.reset`.
- Tests: H1 count reset after the MFA step, M4 (login/mfa, small body), ADR-0002 login and reset criteria.

### S8 Hardening and security gate
- End-to-end secret-in-logs test (register → enroll → login → MFA → refresh → logout).
- Run security-privacy-reviewer on S4–S7 and fix its findings.
- Cheap pre-production items that may be pulled in here: L1 (Include Error Detail guard), L4 (HSTS, AllowedHosts), L8 session cap (the body-limit half is done), L2 (per-key audit value allow-lists).

## Dashboard slices (dashboard-developer)

- **D1 (after S4 + S5 + S6)**: register and login screens; access token in memory only; `X-Requested-With: fs-dashboard` on every `/api/auth` call; registration routes straight to TOTP enrollment (client-side QR from `otpauthUri`, confirm, show recovery codes once). Route to enrollment whenever `mfaEnrollmentRequired` is true or any call returns 403 `mfa_required`. No other feature is rendered before enrollment. Handle 409 `mfa_already_enabled` on confirm (go to login or home) and 413 `payload_too_large` as a generic error.
- **D2 (after S7)**: MFA challenge screen (TOTP or recovery code, `attemptsRemaining`, expired-challenge restart), low-recovery-codes warning from `/api/me`, 423 `account_locked` with `retryAfter` on login and MFA steps.
- **D3 (after S5)**: single-flight refresh (Web Locks or BroadcastChannel), silent refresh before expiry, handling for `refresh_token_superseded` (retry once after a short delay) and the other refresh errors (go to login), logout and logout-everywhere. Refresh never returns 423, so no lockout handling is needed on the refresh path.
- **D-CSP (with D1, required)**: strict CSP per ADR-0001 (no inline script, no `unsafe-eval`, `connect-src` to the API origin, `frame-ancestors 'none'`), needed by brief 07.

## Android (android-developer)

No slice. The child agent uses device credentials, which need a separate pairing ADR. Parent auth is dashboard-only in Phase 1.

## Pre-production gates (not slice-bound; all must be closed before production)

| Id | Item | ADR |
|---|---|---|
| M1 | Forwarded-headers values reviewed for the real topology (the guard only enforces that they are set) | 0001 |
| M2 | Per-email-hash login limiter, escalating lockouts (password/MFA attempts only, never refresh, X2) | 0001 |
| M5 | TOTP re-enrollment after recovery-code login; per-user DP sub-purpose (if not done in S6) | 0002 |
| M6 | Larger breached-password corpus; repeated/sequential pattern rejection | 0001 |
| M7 | Retention job (12 months audit; sessions 30 days; challenges and consumed refresh tokens 7 days), PIA/data-flow entries, IP truncation before client info is enabled | 0004 |
| M8 | Account/family deletion and export ADR; consent/terms-version record | 0004 |
| L1 | Startup guard refusing Npgsql `Include Error Detail` outside Development | 0004 |
| L2 | Per-key audit value allow-lists | 0004 |
| L3 | DB roles: app without UPDATE/DELETE on audit; separate retention and migration roles | 0004 |
| L4 | HSTS, exact AllowedHosts | 0001 |
| L6 | Email normalization, ASCII-only local part, punycode domains | 0001 |
| L8 | Session cap per user (open). Body limit: **done** (8 KB on `/api/auth`, 413 `payload_too_large`) | 0001 |
| L9 | Redact `access_token` in logged request paths (SignalR) | 0001 |
| DP | Data Protection key-at-rest protection and separate key-ring backup | 0002 |
| Legal | Brief 08 legal review: decides whether `Audit:RecordClientInfo` may be enabled | 0004 |

## Open items (non-blocking for S4–S8)
Deployment topology (same origin recommended; sibling subdomains only without untrusted subdomains), HIBP range API (default no), email provider and verification/reset timeline (includes the accepted email-squatting risk: without verification, anyone can register another person's email and enroll TOTP on it, blocking the real owner; manual support is the only remedy until then), CI provider with Docker, lost-factor support process.
