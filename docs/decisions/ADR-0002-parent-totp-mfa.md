# ADR-0002: Parent TOTP MFA (mandatory at registration), recovery codes, and secret protection

- Status: **Accepted** (2026-11-27), with conditions: the Data Protection key-at-rest protection and the M5 items are pre-production gates (see below).
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted), 2026-11-27 (security re-review fixes)
- Deciders: solution-architect, user (MFA mandatory at registration), security-privacy-reviewer
- Related: brief 08 ("Parent MFA and secure device pairing"), brief 07 (dashboard routing), ADR-0001 (tokens, policies, error codes, H1/H2/M4, lockout scope), ADR-0003 (endpoint-enumeration harness), ADR-0004 (audit, retention); `docs/decisions/auth-slice-plan.md`

## Context

Brief 08 requires parent MFA. **User decision (final): MFA is mandatory at registration.** A parent cannot reach any feature beyond the pre-enrollment allow-list (`GET /api/me`, `mfa/totp/setup`, `mfa/totp/confirm`, `token/refresh`, `logout`, `logout-all`) until TOTP is enrolled, and registration must lead straight into enrollment. Otp.NET is installed. Identity's built-in authenticator support stores the TOTP key, and recovery codes, **in plain text** in `AspNetUserTokens`. That is unacceptable for an account that guards child data.

## Options considered

1. **Identity built-in authenticator + recovery codes.** Least code. But the secret and codes are stored in plain text, there is no replay protection, and attempt caps are hard to add. Rejected.
2. **Otp.NET + secret encrypted with ASP.NET Core Data Protection + hashed recovery codes in our own table.** Uses well-reviewed authenticated encryption with built-in key rotation. The key ring must be persisted and protected.
3. **Otp.NET + AES-GCM with our own key list from options (secret store).** The encryption key never lives next to the data, and it is managed like the JWT key. But it is a hand-written crypto envelope (nonce handling, versioning), which is more review risk.

For enforcement, two shapes were considered:
- **A. No token until enrollment** (registration returns a short-lived enrollment ticket, not a session). Strictest, but needs a second token type and a second auth path for setup/confirm/logout.
- **B. Restricted pre-enrollment session** (`amr=["pwd"]`, `Parent` policy only, short absolute lifetime). Reuses the normal session, refresh, and logout machinery. The fallback policy already blocks everything else.

## Decision

Option 2 for secret storage (option 3 is the fallback if Data Protection key management cannot be secured in the chosen hosting). Enforcement shape **B**.

### Enforcement (mandatory at registration, normative)
- Enforcement is **not configurable**. The previous `Auth:Mfa:Enforcement` switch is removed: an "optional" mode would be an insecure toggle that one config mistake could enable.
- Tokens issued before enrollment carry `amr=["pwd"]` and satisfy `AuthPolicies.Parent` only. Both the fallback policy and the default policy are `ParentMfa` (ADR-0001, C1), so an endpoint with no metadata and an endpoint with a bare `[Authorize]` / `RequireAuthorization()` both require MFA.
- **Pre-enrollment allow-list** (the only endpoints a `pwd`-only token or a pre-enrollment session can use): `GET /api/me`, `POST /api/auth/mfa/totp/setup`, `POST /api/auth/mfa/totp/confirm`, `POST /api/auth/token/refresh`, `POST /api/auth/logout`, `POST /api/auth/logout-all`. They are enforced in two ways:
  - `Parent` policy: `GET /api/me`, `mfa/totp/setup`, `mfa/totp/confirm`, `logout-all`.
  - `AllowAnonymous` at the bearer level, authenticated by the refresh cookie (or the bearer `sid` for logout) in the handler: `token/refresh`, `logout`.
  Every other endpoint, in every module, returns 403 `mfa_required`. The endpoint-enumeration test (ADR-0001 "Authorization policies", harness in ADR-0003) checks the **effective** policy of every endpoint, including `MapControllers` endpoints: `AllowAnonymous` only on the anonymous auth endpoints (`register`, `login`, `login/mfa`, `token/refresh`, `logout`) and `/health`; the `Parent` policy only on the four `Parent` entries above; everything else must carry the MFA requirement.
- **Registration leads straight into enrollment**: `register` returns `AuthenticatedResponse` with `mfaSatisfied: false, mfaEnrollmentRequired: true` and a pre-enrollment session cookie. The dashboard must route directly to the enrollment screen and must not render any other feature. It also routes there on any 403 `mfa_required`, and when `MeResponse.mfaEnrollmentRequired` is true.
- **Abandoned enrollment**: a registered but not-yet-enrolled parent who logs in gets the same pre-enrollment response (`mfaEnrollmentRequired: true`, a new pre-enrollment session) and is routed to enrollment again.
- **Pre-enrollment sessions are short**: `AbsoluteExpiresAt = CreatedAt + Auth:Session:PreEnrollmentLifetime` (default 1 hour), for sessions created by `register` and by abandoned-enrollment `login`. Refresh never extends a session beyond its absolute expiry, so an abandoned pre-enrollment session dies within the hour.
- **Enrollment replaces the session**: on successful confirm, **all** of the user's sessions, including the current pre-enrollment session, are revoked (`mfa_enrolled`), and a **new** session is created with `MfaSatisfiedAt` set and the normal idle/absolute lifetimes. The new `sid` carries `amr=["pwd","mfa"]`. A session never changes its `amr` in place.
- Disabling MFA is not offered. The only path to a TOTP-less account is the manual reset below, which revokes everything.

### TOTP parameters
RFC 6238 with SHA-1, 6 digits, 30 s period (maximum authenticator-app compatibility). Secret: 20 random bytes (160 bits), base32 for display. Verification window: 1 step back, 1 step forward (handles about ±30 s phone clock drift; server time comes from the injected `TimeProvider`, always UTC).
**Replay protection**: store `TotpLastUsedStep`. Reject a code whose matched step is `<=` the last used step. Update it with a conditional `ExecuteUpdateAsync(... WHERE TotpLastUsedStep IS NULL OR TotpLastUsedStep < @step)` so two parallel submissions of the same code cannot both succeed.

### Secret storage
- Columns on `ParentUser`: `TotpSecretProtected` (text, null), `TotpPendingSecretProtected` (text, null), `TotpPendingExpiresAt` (timestamptz, null), `TotpEnabledAt` (timestamptz, null), `TotpLastUsedStep` (bigint, null). Identity's `TwoFactorEnabled` stays the single "is MFA on" flag.
- Encrypted with `IDataProtector` purpose `FamilySafety.Identity.Totp.v1`. The plaintext secret exists only in memory during setup and verification. It is returned once from `setup` (`Cache-Control: no-store`) and never logged.
- **Per-user sub-purpose (M5, recommended in S6)**: `CreateProtector("FamilySafety.Identity.Totp.v1").CreateProtector(userId.ToString("N"))`. This binds each ciphertext to its user, so a ciphertext copied into another user's row (SQL injection, a bad admin script) cannot be decrypted there. No TOTP secrets exist yet, so implementing it in S6 costs nothing. Doing it later would need a re-encryption migration.
- **Key ring persistence is mandatory**: `Auth:DataProtection:KeysPath` (file system, mounted volume) in Phase 1, plus `SetApplicationName("FamilySafety")`. On Linux containers the default key ring is ephemeral: a restart would make every TOTP secret undecryptable. So in non-Development environments, startup fails if no persistence path is configured.
- **Key-at-rest protection** in production (`ProtectKeysWithCertificate` or a cloud KMS): pre-production gate, chosen with the hosting. Do not persist the keys into the application database without key encryption: that would put keys and ciphertext in the same backup.

### Enrollment flow
1. `POST /api/auth/mfa/totp/setup { currentPassword }` (policy `Parent`). Re-entering the password stops a stolen short-lived access token from binding an attacker's authenticator. The password check follows the ADR-0001 H1 order (`IsLockedOutAsync` → `CheckPasswordAsync` → `AccessFailedAsync` on failure). If MFA is already enabled: 409 `mfa_already_enabled`. Otherwise generate a new pending secret (replacing any earlier one) that expires after 15 min, and return `{ secret, otpauthUri, expiresAt }`. The URI is `otpauth://totp/{Issuer}:{email}?secret=..&issuer={Issuer}&algorithm=SHA1&digits=6&period=30`, with `Auth:Mfa:Issuer` defaulting to `FamilySafety`. The QR code is rendered client-side from the URI; the server does not generate images.
2. `POST /api/auth/mfa/totp/confirm { code }` (policy `Parent`, CSRF header required, ADR-0001 M4). Normative order after CSRF:
   1. **Live session check (a)**: load the `AuthSession` for the token's `sid`. If it is missing, revoked, or expired (idle or absolute), return 401 `session_expired` and change nothing. Reason: access tokens of a revoked session stay valid for up to 10 minutes (ADR-0001), and confirm mints a new full MFA session, so a token from a logged-out or revoked session must not be able to upgrade itself.
   2. **Already enabled (a)**: if `TwoFactorEnabled = true`, return 409 `mfa_already_enabled` and change nothing.
   3. Lockout: `IsLockedOutAsync` → 423 `account_locked` (ADR-0001 lockout scope).
   4. Pending secret missing → 409 `mfa_setup_not_started`; expired → 409 `mfa_setup_expired`.
   5. Verify the code against the pending secret (replay rule). Wrong code: `AccessFailedAsync`, 401 `invalid_mfa_code` (or 423 if this failure started a lockout).
   6. In one transaction: move pending to active, set `TwoFactorEnabled = true`, `TotpEnabledAt`, `TotpLastUsedStep`, generate recovery codes, **revoke all sessions including the current one** (`mfa_enrolled`), create the new MFA session and its refresh token, reset the access-failed count, and write audit `auth.mfa.totp.enrolled` and `auth.sessions.revoked_all`. The user update is concurrency-checked (Identity `ConcurrencyStamp`), so of two parallel confirms only one commits; the loser gets 409 `mfa_already_enabled`.
   Return `AuthenticatedResponse` (`amr=["pwd","mfa"]`, `mfaEnrollmentRequired: false`) plus `recoveryCodes` (shown once) and set the new session cookie.
- A failed confirm counts as an access failure (lockout counter) and is rate limited.

### Login with MFA
1. `POST /api/auth/login`, password OK (ADR-0001 H1 order), `TwoFactorEnabled`. Create an **MfaChallenge**: Id, UserId, TokenHash (SHA-256 of 32 random bytes, unique), CreatedAt, ExpiresAt (+5 min), ConsumedAt?, FailedAttempts (int). Return `MfaRequiredResponse` and do not issue a session yet. The access-failed count is **not** reset here.
2. `POST /api/auth/login/mfa { mfaToken, code | recoveryCode }` (CSRF header required). The challenge must be valid and unconsumed, with FailedAttempts < 5. Check `IsLockedOutAsync` first (locked → 423 `account_locked`). On failure: increment FailedAttempts, call `UserManager.AccessFailedAsync`, audit `auth.mfa.challenge.failed`, and return 401 `invalid_mfa_code` with `attemptsRemaining` (or 423 if this failure started a lockout). At the cap, the challenge is dead (`mfa_challenge_expired`) and the user must log in with the password again. On success: consume the challenge atomically (conditional update), **then** `ResetAccessFailedCountAsync` (the first point of full authentication), and create a session with `MfaSatisfiedAt`. Issue tokens with `amr=["pwd","mfa"]`.

### Recovery codes
- 10 codes. Each is 16 characters from a Crockford base32 alphabet (80 bits), displayed as `XXXX-XXXX-XXXX-XXXX`. Input is normalized: hyphens and spaces stripped, uppercased, and I/L/O mapped to 1/1/0.
- Table **RecoveryCode**: Id, UserId, CodeHash (SHA-256, 32 bytes), CreatedAt, UsedAt?. Unique index (UserId, CodeHash). With 80-bit entropy a fast hash is safe even against offline brute force.
- Each code is single use (conditional update on `UsedAt IS NULL`). Audit `auth.mfa.recovery_code.used`. `MeResponse.mfa.recoveryCodesRemaining` lets the dashboard warn when the count is low.
- `POST /api/auth/mfa/recovery-codes/regenerate { code }` (policy `ParentMfa` + current TOTP code) deletes the old set and returns a new one.

### Manual MFA reset (support path)
- No self-service bypass in Phase 1. A reset happens only after out-of-band identity verification (process: open item, see below).
- The reset is a service operation (not a public endpoint in Phase 1). In one transaction it clears the TOTP columns, sets `TwoFactorEnabled = false`, deletes all recovery codes, **revokes all sessions** (`mfa_reset`, ADR-0001 H2), and writes `auth.mfa.reset` (actor `system`, `Data.reason` = a ticket reference code, never free text with personal data). The parent's next login is a pre-enrollment login and leads straight back into enrollment.
- The same support process is the only Phase 1 remedy for a squatted email (someone registered and enrolled TOTP on an address they do not own; ADR-0001 accepted risk (c), closed by email verification).

### Acceptance criteria (tests)
- Register returns `mfaSatisfied: false`, `mfaEnrollmentRequired: true`, and a session whose absolute expiry is `PreEnrollmentLifetime` (S4).
- **Abandoned-enrollment login (S4)**: a registered, not-yet-enrolled user who logs in gets 200 `AuthenticatedResponse` with `mfaEnrollmentRequired: true`, `mfaSatisfied: false`, a refresh cookie, an access token with `amr=["pwd"]`, and a new session whose `AbsoluteExpiresAt = CreatedAt + PreEnrollmentLifetime`.
- **Pre-enrollment reach (C3)**:
  - S4: a `pwd`-only token gets 403 `mfa_required` on a `ParentMfa` endpoint (the test-only probe endpoint until real ones exist) and 200 on `GET /api/me`. For the other allow-listed endpoints, S4 checks only the policy metadata through the enumeration test, because they do not exist yet.
  - Each later slice asserts that a `pwd`-only token or a pre-enrollment session is **not** rejected with 403 `mfa_required` on its own allow-listed endpoints: S5 for `token/refresh`, `logout`, `logout-all`; S6 for `mfa/totp/setup`, `mfa/totp/confirm`.
- Endpoint-enumeration test over `EndpointDataSource` on the **effective** policy, including `MapControllers` endpoints, as specified in ADR-0001 (S4, runs in every later slice). `DefaultPolicy` and `FallbackPolicy` are both asserted to be `ParentMfa`.
- Refresh of a pre-enrollment session cannot extend it past `PreEnrollmentLifetime` (S5).
- Confirm revokes the current and all other sessions, issues a new `sid` with `amr` containing `mfa`, and the old refresh cookie is then rejected (S6).
- Confirm with an access token whose `sid` was revoked (for example after logout) returns 401 `session_expired` and enables nothing; confirm when MFA is already enabled returns 409 `mfa_already_enabled`; of two parallel valid confirms exactly one succeeds (S6).
- Confirm and setup TOTP replay, expiry, and wrong-user ciphertext (per-user sub-purpose) tests (S6).
- `login/mfa`: success resets the access-failed count; failure increments both counters; the cap kills the challenge; lockout during MFA returns 423 (S7).
- Manual reset revokes all sessions and the next login returns `mfaEnrollmentRequired: true` (S7).

### Pre-production gates
- Data Protection key-at-rest protection chosen and configured for the hosting; key ring backed up separately from the database.
- **M5**: a TOTP re-enrollment path after a recovery-code login (for a lost phone or a lost key ring): a session authenticated by recovery code within the last few minutes may call a re-enrollment endpoint that requires the current password, replaces the TOTP secret, regenerates recovery codes, and revokes all other sessions. Needs its own short design note before it is built. Per-user Data Protection sub-purpose, if not already done in S6.
- Support process for a parent who has lost both the authenticator and every recovery code (identity verification steps, who may run the reset, audit review). It also covers squatted emails until email verification exists.

### Out of scope (Phase 1)
Disabling MFA, WebAuthn/passkeys (a good Phase 4 candidate), SMS/email OTP (weaker, and needs providers).

## Consequences
- Every parent account has TOTP before it can touch family or child data. Registration has one extra mandatory step. That is intended.
- No backend feature endpoint can be exercised end to end before S6 (enrollment) and S7 (MFA login) exist. S6 also needs S5 (`RevokeAllSessions`, refresh). Slice ordering is S4, then S5, then S6 + S7 together.
- If the Data Protection key ring is lost, no stored TOTP secret can be decrypted. Recovery codes keep working, because they are hashed rather than encrypted, so affected parents can still sign in with a recovery code, but they cannot re-enroll until M5 exists. Back up the key ring separately from the database.
- Password re-entry at setup adds one step of friction, once per account.
- Lockout counting MFA failures lets an attacker who knows the password lock the account. This is acceptable: knowing the password is already a compromise signal. Lockout never affects refresh (ADR-0001 X2), so a signed-in parent is not logged out by it.
- Without email verification, an attacker can register someone else's email and enroll TOTP on it, blocking the real owner. Accepted for Phase 1 (ADR-0001 open item).

## Alternatives
Options 1 and 3 above, and enforcement shape A (no token until enrollment). Passkeys may replace TOTP as the primary factor later. That will need its own ADR.

## What would change this decision
Hosting with no safe place for the key ring (then use option 3 with a KMS-held key), a product decision to support passkeys from the start, or evidence that the 1-hour pre-enrollment window is abused (then switch to shape A).

## Review log
- 2026-11-27: Proposed by solution-architect with "optional then required" enforcement and a configurable `Auth:Mfa:Enforcement`.
- 2026-11-27: User decision: MFA mandatory at registration. Enforcement made non-configurable; pre-enrollment allow-list, 1-hour pre-enrollment sessions, and "enrollment replaces the session" added; registration and abandoned-enrollment login route straight to enrollment.
- 2026-11-27: security-privacy-reviewer findings incorporated: H1 (access-failed count reset only after the MFA step; `UserManager` password order in setup), H2 (manual MFA reset revokes all sessions), M4 (CSRF header on `login/mfa` and `confirm`). M5 recorded as a pre-production gate, with the per-user sub-purpose recommended for S6. Status set to Accepted.
- 2026-11-27: Security re-review fixes. C1: `DefaultPolicy` pinned with `FallbackPolicy`; enumeration test checks the effective policy including controllers; allow-list split into `Parent` and cookie-authenticated anonymous entries. C3: "200 on every allow-listed endpoint (S4)" replaced (S4: 200 on `/api/me` + metadata; later slices: not 403 `mfa_required` on their own endpoints); abandoned-enrollment login test added to S4. X1: S6 depends on S5. X3: Context allow-list now matches the full list. (a) confirm order made normative: live `sid` check (401 `session_expired`), 409 `mfa_already_enabled`, lockout, pending, verify; parallel-confirm race resolved by concurrency stamp. (c) squatted-email risk recorded.
