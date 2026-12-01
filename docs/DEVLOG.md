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

### 2026-12-01 — S6/S7 gate fixes, round 2 (C-1 redaction guard, Low-1..3)
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **C-1 / Low-1 redaction guard** (`Unit/RedactionGuardTests`): scans every record in the `FamilySafety.Api` assembly (namespaces containing `.Migrations` excluded; nested types included). Regex is case-insensitive: `Token|Password|Secret|Code|Codes|Uri|Email|Hash|Stamp|Key|Credential|Otp|Pin|Jwt|Bearer|Nonce|Salt|Phone|Ticket|Cookie|Passcode`. It covers public instance properties and fields, inherited members included, of types `string`, `char[]`, `byte[]`, `ReadOnlyMemory<byte|char>`, `Memory<byte|char>`, `IEnumerable<string>`, `IEnumerable<byte[]>`. A non-sealed record needs its own `PrintMembers` (a `ToString` override alone is not enough, since derived records call the base `PrintMembers`); a sealed record or record struct may override either. A derived record is compliant only if it declares no sensitive member itself and its base is compliant. Result of the widened scan: 19 sensitive records, all already redacted; **no new type was flagged**, so no new redaction and the allow-list stays empty. `AuthenticatedResponse.TokenType` (a plain "Bearer" label) matches the name list, but the record is redacted anyway because of `AccessToken`. New tests: whole-assembly scan check, non-sealed vs sealed rule, derived-record rule, member and type coverage (fields, `char[]`, memory types, `IEnumerable<byte[]>`).
  - **Low-2** one source of truth for the 403 `mfa_required` body: `MfaRequiredResultHandler` now calls `AuthProblems.MfaRequired()`. New test `S6S7GateFixTests.The_policy_level_and_the_endpoint_level_mfa_required_403_have_identical_bodies` compares both paths (trace id excluded).
  - **Low-3** `KeyRingDirectoryValidator`: if the probe was created but the write or flush throws, the probe is deleted best effort before the not-writable failure is reported. Event 1040 is now **Information** (still no path, exception type only). A successful probe sweeps `.write-probe-*` files older than 10 minutes (best effort; younger files are left alone so a concurrent startup's probe is safe). New internal write seam for tests. `ADR-0002` line 48 changed from "event 1040 at Debug" to "at Information".
- **Why**: security condition C-1 and code-review Low-1..3 from the "S6/S7 gate fixes" entry below.
- **Verification**:
  - `dotnet build backend --no-incremental`: 0 warnings, 0 errors.
  - `dotnet test backend` (Testcontainers Postgres): **764 passed, 0 failed, 0 skipped** in each of 2 consecutive full runs (756 before, plus 8 new: guard +4, probe +3, 403 body +1). No stray `testhost` was running before the runs.
  - Mutation: renamed the `PrintMembers` override of `RecoveryCodesResponse` away; `Every_record_with_a_sensitive_looking_member_declares_its_own_PrintMembers_or_ToString` failed and named `RecoveryCodesResponse (RecoveryCodes)`; reverted. Not mutation-tested: the Low-2 body test, the Low-3 cleanup and sweep tests.
  - `KeyRingProbeDeleteTests` now has 6 tests: the 1040 level assertion is Information; new tests cover write-failure cleanup, write failure plus cleanup failure (1040 without path), and the stale sweep (stale deleted, fresh and other files kept).
- **Gates** (2026-12-01; the reviewers read only, QA alone ran tests):
  - QA: **pass**. Build 0 warnings. Full suite 764 passed, 0 failed, 0 skipped, in 2 runs. Mutations, each caught and reverted: the 403 body made to differ (403-identity test failed); write-failure cleanup disabled (2 probe tests failed); stale sweep disabled (sweep test failed); a temporary `TempPairing(string PairingPin)` record outside Identity (guard failed and named it). Tree verified identical afterwards (diff hash, `cmp`).
  - Security: **approve**, **C-1 closed**. Info only: global-namespace records skipped; nullable memory and string-map types not covered; `.Migrations` substring match too broad; the sweep test does not backdate the non-probe file; optional strict GUID-name match in the sweep.
  - Code review: **approve**. Low-1, Low-2, Low-3 closed. Notes: global-namespace blind spot (same as security); the `Authorization` -> `Endpoints.AuthProblems` dependency; the guard checks that an override exists, not what it prints (covered by `SecretRedactionTests`); a pre-existing `ArgumentException` from `Directory.CreateDirectory` on an invalid `KeysPath` could put the path into the startup crash message. The suspected collection-expression compile issue did not occur.
  - **Result: S6 + S7 done.** The info items are recorded in the S8 list of `auth-slice-plan.md`.
- **Follow-ups**:
  - Non-record types with secrets (for example classes) are outside this guard; none exist now.
  - Optional security items not done: sentinel-value content check, ADR note on password-login `FamilyId`.

---

### 2026-12-01 — S6/S7 gate fixes (N-1 and code-review lows)
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **N-1 `LoginOutcome.MfaRequired` redaction** (security condition N-1, QA defect): `Login/ParentLogin.cs` overrides `PrintMembers` (`MfaToken = [redacted]`, `ExpiresAt` plain). Added to `SecretRedactionTests.SecretBearingRecords`; the QA test `Unit/LoginOutcomeRedactionQaTests` is kept and now passes.
  - **Reflection guard** `Unit/RedactionGuardTests`: every record in `FamilySafety.Api.Modules.Identity` (sub-namespaces and nested types) with a string, string-collection, or `byte[]` property whose name matches `Token|Password|Secret|Code|Codes|Uri|Email|Hash|Stamp` must declare its own (not compiler-generated) `PrintMembers` or `ToString`. Allow-list exists but is empty (no false positives found). Sanity tests: the scan finds known records in several namespaces (at least 15), and it tells a synthesized `PrintMembers` from an override.
  - **Email redaction**: `Domain/ParentUser.cs` overrides `ToString()` to return the Id only (`IdentityUser.ToString` returned `UserName` = email). `Endpoints/AuthContracts.cs` `MeResponse` overrides `PrintMembers` (`Email = [redacted]`, other members plain).
  - **`FamilyId` on setup password failures** (code review low, security N-3): `MfaAudit.PasswordFailed` takes `Guid? familyId`. Setup reads the membership under the lock through `ExecuteAsync` for `locked` and `bad_password`, and with no lock held for `password_too_long` (before the scope) and `contended` (after the rollback and `ChangeTracker.Clear`). The password-login `auth.lockout.started` now also carries `FamilyId` (read under the lock through `ExecuteAsync`, same `MfaAudit.LockoutStarted` entry shape, actor still anonymous). No restructuring was needed. Password-login `auth.login.failed` is unchanged (no `FamilyId`).
  - **Key-ring probe** (`Mfa/KeyRingDirectoryValidator.cs`): create + write is the writability proof; the delete is best effort. A failed delete logs EventId 1040 `KeyRingProbeNotDeleted` at Debug with the exception type only (no path, no message) and startup continues. The validator now takes an `ILogger` and has an internal delete seam for tests. `NotWritableMessage` text no longer mentions deletion.
  - **Regenerate with MFA off under the lock**: new `RegenerateOutcome.MfaNotEnabled` → 403 `mfa_required` (`AuthProblems.MfaRequired`, same body as the policy-level 403). It is checked after the 423 check and before the code is verified (ADR-0002 "Recovery codes" order), so nothing is counted, changed, or audited as a failure.
- **Why**: S6/S7 re-gate. Security condition N-1 (plus N-3), QA `LoginOutcomeRedactionQaTests`, and the code-review low items (setup `FamilyId`, probe delete, regenerate `mfa_required`, `ParentUser`/`MeResponse` email). ADR-0002 test list items from the "ADR-0002 text synced" entry.
- **Verification**:
  - Killed stray processes first: no `testhost` was running; the only `dotnet.exe` was an MSBuild node (left alone).
  - `dotnet build backend --no-incremental`: 0 warnings, 0 errors.
  - `dotnet test backend` (Testcontainers Postgres, Docker 29.7.2): **756 passed, 0 failed, 0 skipped** in each of 2 consecutive full runs (734 before, plus 22 new).
  - New tests:
    - `Unit/RedactionGuardTests` (4).
    - `Unit/SecretRedactionTests`: `LoginOutcome.MfaRequired` and `MeResponse` theory cases, and the facts `LoginOutcome_MfaRequired_and_MeResponse_still_print_their_non_secret_members` and `ParentUser_ToString_is_the_id_and_never_the_email`.
    - `Unit/KeyRingProbeDeleteTests` (3): a throwing delete passes validation and logs Debug 1040 without the path; a real `File.Delete` failure (probe held open without `FileShare.Delete`, Windows) passes; a normal probe leaves no file and logs nothing.
    - `Integration/S6S7GateFixTests` (10): setup `auth.login.failed` `FamilyId` for `bad_password`, `locked`, `password_too_long`, `contended`; password-login lockout `FamilyId`; regenerate with MFA off → 403 `mfa_required`, nothing counted or audited; setup with a revoked session's token before enrollment returns a secret while confirm with that token is 401 `session_expired`; reset kills challenges created ten years behind and ten years ahead (reset run on a host at real time) with `ExpiresAt == CreatedAt`, consumed one untouched; `login/mfa` with a TOTP code and MFA off → 401 `mfa_challenge_expired`, no counters, no session, no step used; the TOTP verifier's own MFA-off guard directly.
  - ADR test-list check: items 7, 8, and 9 had no test before (the existing confirm test revokes the session after setup; the existing reset test used one clock; the MFA-off tests covered only recovery codes).
  - Mutation checks (each reverted, suite green after):
    - `MfaRequired` override renamed away: guard test, QA test, the `SecretRedactionTests` theory case, and the format fact fail.
    - `MeResponse` override renamed away: the guard fails and names `MeResponse (Email)`.
    - Regenerate MFA-off check disabled: the regenerate test fails.
    - `PasswordFailed` dropping `familyId`, plus `null` on the password-login lockout: all 5 `FamilyId` tests fail.
    - TOTP verifier guard removed: the verifier test fails; the HTTP test still passes because of the login-flow layer.
    - Login-flow MFA-off check removed: the HTTP TOTP test fails (`invalid_mfa_code` instead of `mfa_challenge_expired`).
    - Probe delete failure turned back into a startup failure: 2 probe tests fail.
- **Gates** (2026-12-01; the reviewers only read and built, QA alone ran tests):
  - Code review: **approve with condition**. The condition (Low-4, a stale DEVLOG follow-up) was fixed by the lead. Low-1: the redaction guard only covers Identity, properties only, a narrow type set and a narrow word list. Low-2: the 403 `mfa_required` body is duplicated (`AuthProblems` and `MfaRequiredResultHandler`). Low-3: a probe file is left behind after a partial write, and 1040 at Debug hides accumulating probe files.
  - QA: **pass**. Build 0 warnings. Full suite 756 passed, 0 failed, 0 skipped, in 2 runs. All new tests read and confirmed. QA's own mutation (disabling the regenerate MFA-off check) was caught by 1 test, then reverted and verified. Not run: the `MeResponse` mutation (read only); no CI run.
  - Security: **N-1 closed; approve with condition C-1**: widen the redaction guard to the whole assembly (excluding migrations) and make the word match case-insensitive with `Key|Credential|Otp|Pin|Jwt|Bearer|Nonce|Salt|Phone`, before any pairing/device record exists. N-3 closed; password-login `auth.login.failed` stays account-scoped by design. Optional: walk inherited members, a sentinel-value content check, an ADR note on password-login `FamilyId`.
  - Next: one small fix round (C-1 together with Low-1, Low-2, Low-3), then a QA re-run.
- **Follow-ups**:
  - ADR-0002 "Secret storage" says the startup check is to "create and delete a probe file, or equivalent". The delete is now best effort (create + write is the proof). Done: the lead updated ADR-0002 line 48 to say so (best-effort delete, event 1040).
  - Password-login `auth.login.failed` still has no `FamilyId` (out of scope; it is written before the membership is read in most paths).
  - N-2 (owner-only key-ring permissions) and N-4 (audit of use on a dead session) remain as tracked (DP gate, S8).

---

### 2026-12-01 — ADR-0002 text synced with the S6/S7 review fixes
- **Area**: docs
- **By**: solution-architect (edit), family-safety-lead (check and log)
- **Change**: `docs/decisions/ADR-0002-parent-totp-mfa.md` only. Docs only; the design is unchanged.
  - `login/mfa` step 4, order of checks, error table and test list: if the reloaded account has MFA off, the challenge is dead for **both** TOTP and recovery code (401 `mfa_challenge_expired`, nothing counted, no session). The verifier-level guard is kept as the second layer.
  - Setup explicitly has **no** live-`sid` check (it only stores a 15-minute pending secret behind the password; confirm re-checks the `sid`). Endpoints table, order of checks and a new test item updated.
  - Kill rule: the reset selects challenges with `ExpiresAt > CreatedAt` and does not compare against a clock. The outstanding-cap selection still uses the injected clock but writes the same fixed value. Reset paragraph, outstanding cap and implementation rules updated.
  - New review-log line dated 2026-12-01.
- **Why**: DEVLOG follow-up "ADR-0002 text" from the S6/S7 review fixes entry below. Each point was checked against `ParentMfaLogin.cs`, `TotpEnrollment.cs`, `MfaReset.cs` and `MfaChallenges.cs`.
- **Verification**: the architect rewrote the whole file (no Edit tool). The lead checked that all 20 headings are still present and that the diff against 2a4e194 grew by about 4 lines net. No code was changed and nothing was run.
- **Gates**: code-review / QA / security: n/a (docs only). The S6/S7 re-review is running separately.
- **Follow-ups**:
  - The ADR test list now names three cases that may not have tests yet: setup with a revoked-session token still works while confirm returns 401; the reset run on a clock far behind and far ahead; the MFA-off guard on the TOTP path at verifier level. To be compared with the QA re-gate; add any missing tests before the S6/S7 commit.
  - `MfaReset.cs` audits `ActorType = System`, while the ADR requires `operator` plus `operatorId`. This is already a tracked pre-production gate (MfaReset operator gate), not new drift.

---

### 2026-12-01 — S6/S7 review fixes
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **Regenerate requires a live session** (QA S6S7-1, security L-1, code review #2). `mfa/recovery-codes/regenerate` checks the token's `sid` before the lock and again under it (through `ExecuteAsync`). A missing, revoked, or expired session gets 401 `session_expired`: nothing is changed, counted, or audited as a failure. The check is now shared as `Sessions/SessionLiveness.cs` (confirm uses the same helper). Setup is unchanged: it keeps its password requirement and the window the ADR accepts. Adding the check there would change a pinned QA behaviour (409 for an old pre-enrollment token).
  - **Key ring** (security M-A, QA S6S7-2, security L-7). New `Mfa/KeyRingDirectoryValidator.cs` is a second `IValidateOptions<AuthOptions>` and runs under the existing `ValidateOnStart`. `KeysPath` must be a directory that exists or can be created, and a probe file must be creatable, writable, and deletable there. A path that is a file fails startup. The messages never include the path or an exception text.
  - **Redacting `ToString`** (security L-4). `Identity/Redaction.cs` plus `PrintMembers` overrides print `[redacted]` (or `null`) for every secret member. Covered: `RegisterRequest`, `LoginRequest`, `LoginMfaRequest`, `TotpSetupRequest`, `TotpCodeRequest` (the confirm and regenerate body), `TotpSetupResponse`, `TotpEnrolledResponse`, `RecoveryCodesResponse`, plus `AuthenticatedResponse`, `MfaRequiredResponse`, `IssuedSession`, `IssuedAccessToken`, `OpaqueTokenValue`, `CredentialSnapshot`, `TotpSetupOutcome.Started`, `TotpConfirmOutcome.Enrolled`, and `RegenerateOutcome.Regenerated`. Email is redacted too.
  - **Recovery codes require `TwoFactorEnabled`** (code review #1), in two independent layers:
    - `MfaCodeVerifier.UseRecoveryCodeAsync` returns false when MFA is off.
    - `ParentMfaLogin` treats a challenge whose reloaded account has MFA off as dead (401 `mfa_challenge_expired`, nothing counted, no session), per ADR-0002 "Login with MFA" step 4. This applies to both methods.
  - **Challenge kill is `ExpiresAt = CreatedAt`** (code review #3). This covers the outstanding cap (`MfaChallenges.KillOldestLiveAsync`), the manual reset (its filter no longer uses a clock: `ExpiresAt > CreatedAt`), and now also the 5-attempt cap: the failure that reaches 5 sets `ExpiresAt = CreatedAt` in the same UPDATE. `MfaReset` no longer takes a `TimeProvider`.
  - **FamilyId on MFA audit events** (security L-3). The membership is read under the lock, or after the rollback on `contended`. `auth.mfa.challenge.failed` (`login/mfa`, confirm, regenerate, all reasons), `auth.mfa.recovery_codes.regenerated`, and `auth.lockout.started` raised by setup, confirm, `login/mfa`, or regenerate now carry it. No `step` key was added (it needs an allow-list change).
  - **Nits**: the revoke-all SQL is built from `IdentitySchema.Name` plus the new `IdentitySchema.AuthSessionsTable`. It is a const string, and the values are still parameters. `ToTable` uses the same constant, so the model is unchanged and no migration is needed. The shared test key ring is deleted at process exit.
- **Why**: S6/S7 code review (approved, findings #1, #2, #3, #5, #6, #7), QA (pass with S6S7-1 and S6S7-2), security (approve with conditions M-A, L-1, L-3, L-4, L-7). ADR-0002 checklist.
- **Verification**:
  - Baseline before the changes: `dotnet build` 0 warnings, 0 errors. `dotnet test`: 698 passed, 0 failed, 1 skipped (699).
  - After: `dotnet build --no-incremental` 0 warnings, 0 errors. `dotnet test`: 734 passed, 0 failed, 0 skipped, in each of 3 consecutive full runs. Testcontainers Postgres.
  - New tests:
    - `Host/DataProtectionKeyRingTests` (6):
      - a fresh `KeysPath` gets `key-*.xml` after one Protect, and `XmlRepository` is a `FileSystemXmlRepository` on that directory;
      - a restart on the same path unprotects, and another empty path does not;
      - a missing directory is created at startup;
      - a path to a file, an uncreatable directory, and a read-only directory (Windows ACL deny / Unix mode) fail startup with path-free messages.
    - `Unit/SecretRedactionTests` (17 records plus 2 facts).
    - `Integration/S6S7ReviewFixTests` (9): regenerate after logout-all and on an idle-expired session; leftover recovery rows with MFA off; the verifier guard directly; the 5-attempt kill value; the outstanding-cap kill against a second host with a lagging clock; reset kill values (consumed challenges untouched); `FamilyId` on failure, regenerated, and lockout events.
    - `MfaGuardTests`: regenerate with the session revoked between the pre-check and the lock (hook).
  - Changed tests:
    - QA `Regenerate_and_setup_with_a_logged_out_sessions_access_token_observed` is un-skipped. It now asserts 401 `session_expired`, codes untouched, and the old codes still working; setup in the accepted window answers 409.
    - QA key-ring probe now asserts fail-fast startup.
    - `MfaResetTests` asserts that the per-session `auth.session.revoked` ids equal the revoked sessions, with actor `system` and `FamilyId`, and none when nothing was revoked.
    - The 20-way burst tests (4 in `MfaGuardTests`, 1 in `MfaLoginTests`) use `RowLockTimeout` 10 s; their counted-failure assertions are unchanged.
  - Mutation checks (each reverted, suite green after):
    - **Recovery-code guard**:
      - verifier guard removed: the verifier test fails; the HTTP test still passes because of the login layer;
      - login-flow check removed: the HTTP test fails (`invalid_mfa_code` instead of `mfa_challenge_expired`);
      - both removed: the HTTP test fails (200, a session is minted).
    - **Regenerate under-lock `sid` re-check** removed: the hook test fails (200). Removing only the pre-check is not caught, by design: the under-lock check alone gives the same outcome.
    - **Kills reverted to `now`**: the 5-attempt and outstanding-cap tests fail. The lagging-host assertion also fails on its own (200 instead of `mfa_challenge_expired`).
    - **Key-ring validator unregistered**: 4 startup tests fail.
- **Gates** (re-review 2026-12-01; the code had already been committed by the user as cc784ac "Parental control" before the gates ran):
  - Code review: **approve**. #1, #2, #3, #5, #6, #7 closed. New low items: no `FamilyId` on setup `auth.login.failed`; a failed delete of the startup probe file fails startup; regenerate with MFA off counts a wrong code instead of 403 `mfa_required` (ADR mismatch); `ParentUser.ToString` and `MeResponse` print the email. Info: the limit of the `CreatedAt` kill under clock skew.
  - QA: **pass with findings**. Independent runs: build 0 warnings; full suite 734 passed, 0 failed, 0 skipped, in 3 runs (Docker Postgres, no flakiness). S6S7-1 and S6S7-2 closed. A new failing test `Unit/LoginOutcomeRedactionQaTests` shows that `LoginOutcome.MfaRequired.ToString()` prints the `mfaToken`. Harness note: stray `testhost` processes and parallel runs caused "deps.json not found" crashes, not code defects.
  - Security: **approve with condition**. M-A, L-1, L-3, L-7 closed. L-4 is only partly closed. **Condition N-1**: redact `LoginOutcome.MfaRequired` and add a reflection guard test (same defect as QA). N-2 (owner-only permissions on the key-ring directory and files): DP pre-production gate. N-3 (`FamilyId` on setup password failures and on password-login lockout) and N-4 (optional audit of use on a dead session): S8.
  - Result: S6/S7 is **not done** until the N-1 fix lands and passes the re-gates.
- **Follow-ups**:
  - ADR-0002 text (architect, in parallel): setup keeps no live-`sid` check; the `login/mfa` MFA-off dead-challenge rule now applies to both methods; the reset kill filter is clock-free.
  - Regenerate does not return 403 `mfa_required` when `TwoFactorEnabled` is false under the lock (ADR order). A wrong code is counted instead. Since a reset revokes every session, the new live-`sid` check makes this practically unreachable. It is not changed here.
  - `Data.step` on MFA events still needs the L2 allow-list change.
  - The startup writability probe writes and deletes a `.write-probe-*` file in `KeysPath` on every start.

---

### 2026-11-27 — Auth slices S6 + S7: TOTP enrollment, MFA login, recovery codes, manual MFA reset
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **S6 enrollment** (`Modules/Identity/Mfa/TotpEnrollment.cs`):
    - `POST /api/auth/mfa/totp/setup` (`Parent`, `auth-mfa`): the password is verified before the lock with a `CredentialSnapshot`, then a 15-minute pending secret is stored; returns `{ secret, otpauthUri, expiresAt }` once.
    - `POST /api/auth/mfa/totp/confirm` (`Parent`, CSRF, `auth-mfa`) runs in the ADR-0002 order: live `sid`, 409, then the scope (re-check enabled and `sid`), 423, pending missing/expired, verify (replay). Then one scope commit: enable (conditional on `ConcurrencyStamp`/pending), 10 recovery-code hashes, revoke-all `mfa_enrolled` through `ExecuteAsync`, a new MFA session and cookie, counter reset, and audit.
  - **S7 MFA login** (`Login/ParentMfaLogin.cs`): `POST /api/auth/login/mfa` (anonymous, CSRF, `auth-mfa`).
    - The `mfaToken` is parsed with `OpaqueToken.TryHash`. The challenge is re-read under the lock.
    - Failure: challenge `FailedAttempts`, account counter, and audit in one commit. The challenge is dead at 5.
    - Success: conditional consume, TOTP step or recovery-code `UsedAt`, counter reset, MFA session, and audit in one commit. A presented cookie's session is revoked as `logout`.
  - **Outstanding-challenge cap**: `ParentLogin` kills the oldest live challenges (sets `ExpiresAt = now`) so at most 3 stay live, in the login scope commit.
  - **Recovery codes**: `Mfa/RecoveryCodes.cs` (10 × 16 Crockford base32, SHA-256 of the normalized code, I/L/O→1/1/0). `POST /api/auth/mfa/recovery-codes/regenerate` (`ParentMfa`, TOTP code with replay rule) replaces the set in one commit.
  - **Manual MFA reset** (`Mfa/MfaReset.cs`, a service with no route): under the user row lock, one commit clears the TOTP columns, deletes the codes, kills the challenges, revokes all sessions (`mfa_reset`, actor system), and writes `auth.mfa.reset` (reason = ticket code, validated as a code) and `auth.sessions.revoked_all`.
  - **Secrets**: `TotpSecretProtector` uses purpose `FamilySafety.Identity.Totp.v1` with a per-user sub-purpose (`userId:N`). Data Protection uses `SetApplicationName("FamilySafety")` and a file key ring at `Auth:DataProtection:KeysPath`, which is required outside Development (startup fails without it). `Auth:Mfa:Issuer` is validated.
  - **Shared changes**:
    - `SessionRevocation.RevokeAllSessionsAsync(..., credentialChange: true)` always writes `revoked_all` (also count 0) plus one `auth.session.revoked` per session, using `UPDATE ... RETURNING`.
    - `SessionIssuer.CreateMfaSession`; non-generic `AccountAttemptScope.ExecuteAsync`.
    - `auth-mfa` rate limit (10/min).
    - Problem codes `invalid_mfa_code`, `mfa_challenge_expired`, `mfa_already_enabled`, `mfa_setup_not_started`, `mfa_setup_expired`.
    - Audit constants with allow-lists; EventIds 1030–1039.
  - **Guard bug fixed** (found by the S6 tests): `AccountAttemptScope.IsLockTimeout` checked only one inner exception. A 55P03 inside `SaveChanges` arrives as `InvalidOperationException` → `DbUpdateException` → `PostgresException`, so a lock timeout on the final save was a 500 instead of `contended`. It now walks the whole chain.
- **Why**: ADR-0002 (including the final S6/S7 checklist), ADR-0001 revocation rules and guard contract, auth-slice-plan S6/S7.
- **Verification**:
  - `dotnet build --no-incremental`: 0 warnings, 0 errors. `dotnet test`: **661/661 passed** (534 before plus 127 new), Testcontainers Postgres.
  - New test classes: `TotpEnrollmentTests`, `MfaLoginTests`, `MfaGuardTests`, `RecoveryCodeRegenerationTests`, `MfaResetTests`, `MfaCsrfAndSecrecyTests`, `MfaPrimitivesTests`, `LockTimeoutDetectionTests`, plus enumeration, validator, and startup-guard additions.
  - Mutation-checked (each makes at least one test fail, then reverted):
    - pure replay check (unit test);
    - both replay layers (3 integration tests);
    - per-user sub-purpose;
    - no revoke-all on confirm or on reset;
    - `ExecuteAsync` 55P03 mapping;
    - `SaveChanges` 55P03 mapping;
    - one-level `IsLockTimeout`;
    - challenge re-check under the lock;
    - outstanding-cap off by one;
    - no counter reset on `login/mfa`;
    - no locked check on `login/mfa`;
    - no live-`sid` check on confirm;
    - enabled re-check plus conditional enable both removed.

    Removing only one of the last pair is not caught, by design: either layer alone holds.
- **Gates**: pending (security-privacy-reviewer and QA for S4–S7, per the slice plan).
- **Follow-ups**:
  - Failure events: confirm and regenerate code failures are audited as `auth.mfa.challenge.failed` (actor parent, with `SessionId`), because the ADR has no separate event for them.
  - Per-session `auth.session.revoked` is written only on credential/MFA triggers. Logout-all keeps the S5 behaviour (aggregate only).
  - An undecryptable stored secret (lost key ring) counts as a wrong TOTP code (fail closed, error log 1037). Recovery codes still work.
  - DP key-at-rest protection remains a pre-production gate.

---

### 2026-11-27 — S5 review fixes (QA D1, security M-1..M-3, L-b, L-d, L-e, L-f, code review #1..#7)
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - `OpaqueToken.TryHash` checks the alphabet first and catches `FormatException`. A 43-character cookie containing `+ / . !` is now 401 `invalid_refresh_token`, and logout with it is 204. The fix covers every caller, including S7 challenge tokens.
  - `AuthOptionsValidator` rejects `RotationGracePeriod` values outside 0..60 s. A bare `15` binds as 15 days.
  - Logout-all now shares the `auth-refresh` rate limit, and `RevokeAllSessionsAsync` writes no `auth.sessions.revoked_all` row when nothing was revoked.
  - New `AccountAttemptScope.ExecuteAsync(work)` maps a lock timeout (55P03) raised inside the scope to `AccountAttemptContendedException`. S6/S7 must call revocations through it.
  - Refresh changes:
    - Token and session are read in one join, so a cascade delete gives `InvalidToken`.
    - The race-loser branch (consume matched 0 rows) always returns superseded, whatever the grace period.
    - If the token row is gone it returns `InvalidToken`.
    - Reuse and H2 revocations run with `CancellationToken.None`.
  - `SessionRevocation` logs `SessionRevoked`/`SessionsRevokedAll` only after its own commit. In an ambient transaction it logs `...Staged` instead (1024/1025, Debug).
  - Logout revokes the cookie's session and the bearer `sid` session when both belong to the same user. Mixed users still revoke only the cookie's session.
  - Login and register revoke the session of a refresh cookie they replace.
  - Comments document that `ActorUserId` on superseded/reuse rows is the subject, not the actor.
- **Why**: S5 code review (changes requested), QA (FAIL on D1), security (approve with conditions).
- **Verification**:
  - `dotnet build --no-incremental`: 0 warnings, 0 errors. `dotnet test`: 534/534 passed. That is the 496 before (488 passed, 8 QA D1 failures) plus 38 new tests.
  - New tests use deterministic interceptors and blockers: a hook before the consume UPDATE, a failing commit, a row lock on the session, and a password hasher that rewrites the credential.
  - Mutation-checked: removing `Matches`, the race-loser rule, the alphabet check, the scope mapping, the count-0 guard, log-after-commit, and the conditional slide each fail their tests.
- **Gates**: pending re-review.
- **Follow-ups**:
  - L-d is narrowed because a QA probe pins mixed-user logout to revoke only the cookie's session.
  - The ADR text should mention the race-loser rule and that revoked_all is not written when the count is 0.

---

### 2026-11-27 — S4 follow-ups (verify before lock, guard hardening) and auth slice S5 (refresh rotation, logout, logout-all, RevokeAllSessions)
- **Area**: backend / security
- **By**: backend-developer
- **Change**:
  - **Part A, S4 follow-ups**:
    - **Verify before lock.** `ParentLogin` verifies the password with the injected `IPasswordHasher` **before** any transaction or row lock, so the lock covers only a few statements and no pooled connection is held through PBKDF2. `AccountAttemptGuard.BeginAsync(user, CredentialSnapshot, ct)` then locks, reloads, and returns null when `PasswordHash`/`SecurityStamp` changed; the login re-verifies once, then fails closed as `contended`. A locked account still answers 423 whatever the verification said. Counting, audit, and response bodies are unchanged.
    - **Cancellation.** After verification all writes use `CancellationToken.None`.
    - **Rehash.** `SuccessRehashNeeded` is written under the lock (`UpdatePasswordHashAsync`).
    - **RowLockTimeout.** Validated 1 ms to 30 s at startup; default lowered to 2 s.
    - **Lock timeouts.** 55P03 on any statement under the scope (count, reset, save, commit) maps to contended.
    - **LockoutEnabled.** `LockoutEnabled = false` is ignored (parents are always lockable), with warning EventId 1015.
    - **Audit reasons.** `contended` and the new `password_too_long` are now in `AuthAuditEvents.LoginFailedReasons`.
    - **Architecture test.** `LockoutArchitectureTests` fails if `IsLockedOutAsync`, `AccessFailedAsync`, `ResetAccessFailedCountAsync`, or `SetLockoutEndDateAsync` appear outside `Modules/Identity/Lockout`.
    - **Test fixes.** The clock test starts 30 days in the past and asserts `LockoutEnd` = fake now + 15 min. The burst test asserts the final counter against the audit order. The over-128 test asserts the `password_too_long` reason.
    - **New tests.** No connection or transaction is open during hashing (probe hasher); lockout-disabled user is still locked; startup fails for `RowLockTimeout` 0 and 31 s; the default is 2 s.
  - **Part B, S5**:
    - **Refresh.** `Sessions/SessionRefresh.cs` implements `POST /api/auth/token/refresh` (anonymous at bearer level, CSRF, `auth-refresh` 30/min fixed window). The steps follow the ADR-0001 order:
      - token and session lookup;
      - revoked or expired session;
      - consumed token: superseded within the grace window (M3: 401 `refresh_token_superseded`, no token, no `Set-Cookie`, no revocation, `auth.refresh.superseded` info), otherwise reuse (revoke `reuse_detected`, `auth.refresh.reuse_detected` warning plus `auth.session.revoked`, 401 `refresh_token_reused`, cookie cleared);
      - H2 re-read of user, membership/fid, and MFA state (revoke `user_invalid`/`membership_changed`/`mfa_state_changed`, 401 `session_expired`);
      - atomic conditional consume (`ExecuteUpdate ... WHERE ConsumedAt IS NULL`, 0 rows = lost race = step 4), idle slide capped at absolute expiry, new token with `ReplacedById` link, all in one transaction;
      - new access token with the session amr and the current `family_role`.

      No lockout check and no user row lock (X2). Routine refreshes are not audited.
    - **Revocation.** `Sessions/SessionRevocation.cs` has `RevokeSessionAsync` and `RevokeAllSessionsAsync` (`auth.session.revoked` / `auth.sessions.revoked_all` with `sessionsRevoked`). It **joins an ambient transaction** (the caller saves and commits) and never nests; without one it commits on its own.
    - **Logout.** `Sessions/ParentLogout.cs` and `POST /api/auth/logout` (anonymous, CSRF, `auth-refresh`): revokes the session by cookie, or by bearer `sid` only if that sid belongs to the token's `sub`; always 204 and the cookie cleared.
    - **Logout-all.** `POST /api/auth/logout-all` (`Parent` policy, no CSRF): revokes all sessions, 204, cookie cleared.
    - **Supporting changes.** `RefreshTokenCookie.Clear/Read`, `OpaqueToken.TryHash`, all ADR revocation reasons, problem codes `invalid_refresh_token`/`refresh_token_superseded`/`refresh_token_reused`, LoggerMessage EventIds 1020-1023.
    - **Tests.**
      - `RefreshTests` covers rotation, superseded inside the grace window, reuse after it, 2- and 10-way simultaneous refresh (exactly one success), idle slide/expiry, the pre-enrollment absolute cap with cookie Max-Age, MFA-session 7 d/30 d defaults (seeded session), invalid cookies, membership deleted or moved, MFA state change, user deleted, role change, refresh during lockout, no user row lock, and CSRF on refresh/logout.
      - `LogoutTests` covers cookie and bearer logout, idempotency, forged sid, logout-all, pre-enrollment reach, the accepted revoked-token window, and the ambient-transaction contract.
      - Also new: `RefreshLoggingTests`, an `auth-refresh` limit test, and S5 endpoint-enumeration assertions.
- **Why**: S4 re-review follow-ups; ADR-0001 refresh section, H2, M3, M4, X2; ADR-0002 pre-enrollment reach; auth-slice-plan S5.
- **Verification**: `dotnet build --no-incremental` 0 warnings, 0 errors. `dotnet test` 461 passed, 0 failed, 0 skipped (was 420 at S4 commit; 427 after Part A). Concurrency suites re-run 3 times, green. Mutation checks: dropping `ConsumedAt IS NULL` from the consume fails both simultaneous-refresh tests (restored, green).
- **Gates**: code-review / QA / security-privacy-reviewer not run on Part A or S5.
- **Follow-ups**: (1) ADR-0001 says refresh after user deletion returns `session_expired`, but sessions and tokens cascade-delete with the user, so step 2 returns `invalid_refresh_token` (test documents it). (2) Architect's draft guard text says default `RowLockTimeout` 10 s and "fail closed, no retry" on a credential change; code uses 2 s and one re-verify. (3) The exact 15 s grace boundary is not portable (Postgres stores microseconds); tests use 15 s - 1 ms and 16 s. (4) No real `ParentMfa` endpoint exists yet; the 403 `mfa_required` real-pipeline test still uses the probe. (5) Access tokens of revoked sessions stay valid up to 10 min (accepted, test documents it). (6) S7: outstanding MFA challenge cap.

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

### 2026-11-27 — ADR notes for S5 details and S6/S7 checklist (docs only)
- **Area**: docs / security
- **By**: solution-architect
- **Change**: ADR-0001/0002 and auth-slice-plan now state as normative: race loser always superseded; logout-all in the auth-refresh bucket and silent when nothing revoked (credential-change triggers always write revoked_all); `AccountAttemptScope.ExecuteAsync` maps 55P03 to contended for all in-scope DB work incl. SessionRevocation; narrowed logout (L-d); login/register revoke the presented cookie's session (reason `logout`); `OpaqueToken.TryHash` is the only parser for presented tokens incl. the S7 mfaToken. ADR-0002 gains the S6/S7 implementation checklist (endpoints, check order, error codes, audit events, required tests).
- **Verification**: Design only.

### 2026-11-27 — Auth ADRs reconciled with S5 + S4 follow-ups (docs only)
- **Area**: docs / security
- **By**: solution-architect
- **Change**: Guard contract as implemented (CredentialSnapshot, RowLockTimeout 2 s validated 1 ms..30 s, verify before lock, one re-verify then `contended`, 55P03 → `contended`, CancellationToken.None after verify, LockoutEnabled ignored). Refresh: malformed cookie → 401 / logout 204; deleted user → `invalid_refresh_token` via cascade; race loser always superseded; slide guarded by RevokedAt IS NULL; grace period 0–60 s. Revocation rules: membership/role writers and S6/S7 MFA changes revoke all sessions in the same transaction; SessionRevocation joins the ambient transaction. ActorUserId on refresh_reused/superseded = subject user. S5 marked implemented; S6/S7 preconditions listed.
- **Verification**: Design only.
- **Follow-ups**: ADR text still to note: logout-all rate-limited and silent when nothing revoked (code done), `AccountAttemptScope.ExecuteAsync` rule for S6/S7, L-d narrowed to same-user sessions, L-e uses reason `logout`.

### 2026-11-27 — Auth ADRs aligned with the S4 lockout implementation (docs only)
- **Area**: docs / security
- **By**: solution-architect
- **Change**: ADR-0001 H1 now specified on AccountAttemptScope (per-user tx, row lock, atomic counter, TimeProvider lockout, 401 `contended` on lock timeout, 423 without increment when already locked); Identity lockout methods banned outside Modules/Identity/Lockout/; audit reasons add `contended` and `password_too_long`. ADR-0002: every password/code step runs inside the scope; MFA failures share the counter; challenge attempt cap, kill and a 3-outstanding-challenge cap in the same scope. ADR-0003: attempt-guard and architecture tests. auth-slice-plan: S4 DONE (6c981db, 420 tests), S5 constraints, S8 gates (pool/limiter, commit-time 55P03, LockoutEnabled, Testing-env switch, device-token separation L-e).
- **Verification**: Design only.
- **Follow-ups**: ADR text to be reconciled with code (RowLockTimeout default 2 s, verify-once-then-reverify on credential change, deleted user refresh = invalid_refresh_token).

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
