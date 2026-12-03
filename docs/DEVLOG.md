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

### 2026-12-03 — S8b: audit schema (L2), FamilyId + step on MFA events, operator actor
- **Area**: backend / security
- **By**: senior-software-developer (backend). `backend/`, ADR-0004, ADR-0005, auth-slice-plan.md, the new runbook stub and this log only. Not committed. The uncommitted S8a changes in the working tree were left as they were.
- **Change**:
  - **Audit module**: per-event schema registry (ADR-0005 decision 4). `AuditEventSchema(EventType, FamilyIdRequired, Keys)` with value rules `OneOf`, `IntRange` and `Pattern(regex, maxLength)`, registered through `services.AddAuditSchemas(...)`; `AuditSchemaRegistry` is built at startup (`ValidateOnStart`) and `AuditLog.Record` checks every entry against it, on top of `AuditEntryRules`. It rejects an unregistered event type, a null `FamilyId` where required, a key outside the event's schema, a missing required key, and an out-of-rule value. Messages never contain the value. `AuditLog.SchemaVersion` / `AuditEvent.CurrentSchemaVersion` = **2**. New global keys `step` and `operatorId`. `AuditActorType.Operator`. The generic `AuditEntryRules` regexes moved from `^…$` to `\A…\z`.
  - **R6**: `AuditPattern` checks the length before the regex, uses `CultureInvariant` and a 100 ms timeout (timeout = rejection), and refuses in its constructor any expression that `AuditPatternSafety` flags: not `\A…\z`-wrapped, maxLength outside 1..64, non-ASCII, or containing `.`, `\S`, `\s`, `\w`, `\W`, `\d`, `\D`, `\p`, `\P`, `@`, `*`, `+`, `|`, `[^`, `(?`, `^`, `$` or `{n,}`. This goes beyond the ADR list; the ADR-0005 implementation notes give the reasons.
  - **Identity**: `IdentityAuditSchemas.All` (the ADR table, one entry per `AuthAuditEvents.All` type); `AuthSteps` (`login`, `login_mfa`, `setup`, `confirm`, `regenerate`, `reset`), also used by the `MfaStepFailed` (1031) log lines (previously `totp_setup`, `totp_confirm`, `recovery_codes_regenerate`). `step` + required `FamilyId` on every MFA event; `step` on `auth.lockout.started` (all five steps) and on `auth.login.failed` (`login`/`setup`). Password-login `auth.login.failed` stays account-scoped (N-3). `MfaFailedReasons.SecretUnavailable` added (emitted from S8e). `SessionRevokedReasons.All`, `MfaMethods.All`, `LoginMethods.Password`. `auth.mfa.totp.enrolled` now writes only `step` (dropped `method`, as in the ADR table).
  - **Operator actor**: `MfaReset.ResetAsync(userId, ticketId, operatorId, ct)`. Ticket `\A[A-Z]{2,6}-[0-9]{1,8}\z` (max 15) and operator `\Aop_[a-z0-9]{6,32}\z` (max 35), with the same `AuditPattern` instances as the schema; a malformed id → `ArgumentException` without echo. `Support:OperatorIds` (`SupportOptions` + validator: pattern, unique, at most 50, messages name the index only; empty by default, also in `appsettings.json`). An id that is not listed, or an empty list → new `MfaResetResult.OperatorNotAllowed` before any read, log **EventId 1046** `MfaResetRefused` (Warning, user id only). `auth.mfa.reset` is written with `ActorType = operator`, `step = reset`, `reason = ticket id`, `operatorId`. The reset's session revocations keep actor `system`.
  - **Migration** `20261203101425_AuditActorTypeOperator`: replaces `ck_audit_events_actor_type` to allow `operator`. Its Down fails if operator rows exist (expected).
  - **Docs**: ADR-0005 decision 4 "Implementation notes (S8b)" + review-log line; ADR-0004 N-3 note, and a correction of the "no migration needed" line for `operator`; new runbook stub `docs/runbooks/mfa-reset.md` (R7 roster/ticket locations, readers, retention; the allow-list is not operator authentication; the gate stays closed for production); auth-slice-plan S8b status.
  - **Tests updated**: `MfaResetTests`, `S6S7GateFixTests`, `S6S7ReviewFixTests` (new signature, test operator via `MfaTestHost.WithTestOperator()`, ticket ids changed to the new pattern, reset actor now `operator`); `AuditLogTests` (entries valid under the schema; schema version 2).
  - **Tests added (119)**: `Unit/AuditSchemaTests` (matrix both ways, also from the running host's registry; MFA/lockout require `FamilyId` + `step`; step vocabulary; rejections with no echo: unregistered type, key outside the schema, out-of-set step, missing step, `attemptsRemaining` 6 and -1, string for int, free-text reset reason, email-shaped/uppercase operator id, null `FamilyId` on each of the 7 MFA/lockout events; ticket/operator edge cases: `"ABC-123\n"`, `"\r\n"`, leading/trailing space, full-width digits/letters, one over maxLength, `"op_abcdef\n"`; maxLength enforced where the regex would match; options/timeout asserted; a real catastrophic-backtracking input times out and is a rejection). `Unit/AuditPatternArchitectureTests` (every registered pattern passes an independent ADR check and the production check; 13 deliberately bad patterns fail both checks and construction; 7 further escape hatches fail the production check; a schema with a bad pattern cannot be built). `Unit/SupportOptionsValidatorTests` (including startup failure without echo). `Integration/S8bAuditSchemaTests` (real endpoints: `FamilyId` + `step` for each reason per step, including `contended`, `locked`, and lockout started from login, setup, confirm, `login/mfa` and regenerate; success events; `unknown_account`; refresh superseded/reuse and revocations carry the family; reset stored as `operator` (read back through raw SQL, so the new constraint is exercised); refused for an unlisted operator and for the empty list with nothing changed; malformed ticket/operator ids rejected before any change without echo; `MfaStepFailed` steps ⊆ `AuthSteps`; per-row sweep of each user's audit rows).
- **Why**: ADR-0005 decision 4 (L2, R6, R7), pre-production gates L2 and MFA-audit, and the audit half of MfaReset; brief 07 access history needs `FamilyId` and `step`; brief 08 / CLAUDE.md rule 6 (no personal data or free text in audit).
- **Verification** (2026-12-03, this machine, Testcontainers Postgres via Docker):
  - `dotnet build FamilySafety.slnx --no-incremental`: 0 warnings, 0 errors.
  - `dotnet test FamilySafety.slnx`: **961/961 passed**, 0 skipped (2 m 55 s). That is 842 existing + 119 new. The 842 baseline is not a discrepancy: it comes from the S-UID work that landed after S8a (832 at S8a + 9 `UserIdInResponsesTests` + 1 follow-up test). I did not run the suite before my changes; the first run (842/842) came after the source change and the existing-test adaptations, with no new tests yet.
  - Migration: generated with `dotnet ef migrations add AuditActorTypeOperator` and applied by the Testcontainers fixture (`MigrateAsync`); `MigrationTests` (no pending migrations or model changes) passes, and an `operator` row was stored and read back.
  - Not run: no manual or browser run, no `dotnet publish` check, no mutation testing.
- **Gates**: QA pending; security-privacy-reviewer pending; code review pending.
- **Follow-ups**:
  - Decide in S8g whether the `mfa_reset` revocation events should also use actor `operator` (brief 07 rendering).
  - ~~`attemptsRemaining` "login_mfa only" is a cross-key condition; only the endpoint tests enforce it.~~ Closed in the fix round (L2).
  - The MfaReset gate stays open: authenticated invocation path (CLI/admin tool + ADR), roster and ticket-system locations filled into the runbook, and the 10-minute wait.
  - ~~832 vs 842 baseline~~: explained above (S-UID tests), no reconciliation needed.
  - N-4 (`auth.session.expired_use`) stays deferred, as planned.

#### 2026-12-03 — S8b fix round (code review: approve with changes)
- **By**: senior-software-developer (backend). Not committed; S8c untouched; other uncommitted work left as it was.
- **Change**:
  - **M1** `IdentityAuditSchemas`: `sessionsRevoked` on `auth.sessions.revoked_all` widened from 0..10,000 to **0..int.MaxValue**. `RevokeAllSessionsAsync` counts every `RevokedAt IS NULL` row, expired ones included, and nothing caps sessions until S8c; above 10,000 the audit write threw inside the revocation transaction and rolled it back (logout-all 500; MFA reset and enrollment revocations failed). General rule added to ADR-0005 decision 4: a data-dependent value rule must never be tighter than what the write path can produce. auth-slice-plan S8c: S8c may re-tighten once the count is live-only and capped.
  - **L1** `AuditPatternSafety` (`AuditValueRules.cs`): the token deny-list is replaced by an allow-list grammar. Only `\A` at the start and `\z` at the end (no other backslash escape); outside classes only literal `[A-Za-z0-9_-]`, `(`, `)` and `{m,n}` (m <= n); inside `[...]` only ranges within A-Z / a-z / 0-9, single letters/digits, `_`, and `-` first or last. ASCII-only and maxLength 1..64 checks kept. Both registered patterns still pass. The architecture test gained an independent whole-expression grammar regex.
  - **L2** `MfaAudit.ChallengeFailed`: throws `ArgumentException` (parameter `attemptsRemaining`, message names the rule only, no values) when `attemptsRemaining` is set on a step other than `login_mfa`, or together with `secret_unavailable`.
  - **L3** `S8bAuditSchemaTests` sweep: looks up each row's schema in `IdentityAuditSchemas.All` and asserts the family where required, the `step` in that event type's allowed `OneOf` set (present where required), and no `step` where the schema has none. It no longer compares the step with itself. Class summary reworded to match.
  - **L4** `AuditModule`: comment corrected (the startup check only verifies duplicates via the registry constructor and `Count > 0`; missing registrations are guarded by the `AuditSchemaTests` matrix tests).
  - **L5** auth-slice-plan brief 07 access-history note: session rows with reason `mfa_reset` render as "support action on your account".
  - **L6** ADR-0005 S8b implementation notes and `docs/runbooks/mfa-reset.md`: rollback past `20261203101425_AuditActorTypeOperator` fails once operator rows exist (Down restores the constraint without `operator`); handle those rows by hand or treat rollback as unsupported.
  - **Tests added (16)**: `Integration/S8bReviewFixTests` (1: 10,050 expired unrevoked sessions inserted via SQL plus the live one, logout-all → 204, 0 unrevoked left, one `logout_all` `revoked_all` row with `sessionsRevoked` = 10,051 and the family); `Unit/MfaAuditTests` (6: four non-`login_mfa` steps refused without echo, `secret_unavailable` + `attemptsRemaining` refused on `login_mfa`, allowed shapes still build); `Unit/AuditPatternArchitectureTests` (9 new bad patterns, each failing the independent check, the production check and construction: `[!-~]`, `[--z]`, `\x40`, `\u002E`, `\056`, an escape inside a class, `\A` mid-pattern, `[a-z-0-9]`, a lazy `?`).
- **Verification** (2026-12-03, this machine, Testcontainers Postgres via Docker):
  - `dotnet build FamilySafety.slnx --no-incremental`: 0 warnings, 0 errors.
  - `dotnet test FamilySafety.slnx`: **977/977 passed**, 0 skipped (about 2 min). 961 before + 16 new.
  - Revert checks (each fix temporarily undone, test run, fix restored and rebuilt): **M1** bound set back to 10,000 → the boundary test fails (`Assert.Equal` after the logout-all call; the status is no longer 204). **L1** the previous deny-list `AuditPatternSafety` restored verbatim → all 9 new bad-pattern cases fail. **L2** guard disabled → 5 of the 6 `MfaAuditTests` fail (the allowed-shapes test passes, as expected). L3 is a test-only fix and was not revert-checked against a faulty schema; L4–L6 are comments/docs.
  - Not run: no manual or browser run, no `dotnet publish` check, no mutation testing beyond the revert checks above.
- **Gates**: code review: fix round for its "approve with changes"; re-review, QA and security-privacy-reviewer pending.
- **Follow-ups**: S8c may re-tighten `sessionsRevoked` once the count is live-only and capped (with a boundary test at the new limit).

#### 2026-12-03 — S8b fix round 2 (security-privacy gate: approve with conditions)
- **By**: senior-software-developer (backend). `backend/`, ADR-0005, auth-slice-plan.md and this log only. Not committed; S8c untouched; other uncommitted work left as it was.
- **Change**:
  - **M-1 (fail-open in lockout)**: a membership-less account (no `FamilyMembership` row; latent today, brief 10 will add removal) made `MfaAudit.FamilyIdOfAsync` return null, and the required-`FamilyId` schemas then threw inside the attempt transaction, rolling back the lockout counter (login, setup, confirm, regenerate), the challenge `FailedAttempts`/kill (login/mfa) and revoke-all (logout-all, credential change): 500 every time, counter stuck at max - 1, unlimited guessing; sessions survived logout-all. Fix (option ii): `AuditEventSchema` takes `AuditFamilyIdPresence` (`Optional`/`Required`/`WhenAccountHasFamily`; the `bool` constructor is kept and maps to the first two). `auth.lockout.started`, `auth.mfa.challenge.failed` and `auth.sessions.revoked_all` are `WhenAccountHasFamily`: the writer still sets the membership family whenever one exists, a null is accepted. `auth.session.revoked` stays `Required`; the credential-change path of `RevokeAllSessionsAsync` now takes each row's family from the session row (`RETURNING "Id", "FamilyId"`) instead of the membership. No response, status, timing or counting changes, so no account-existence oracle. Rule added to ADR-0005 decision 4: a required field whose source is a nullable read must not gate a security write; the choice of (ii) over (i) is explained there.
  - **L-1**: `attemptsRemaining` bound = `IntRange(0, MfaChallenges.MaxFailedAttempts)`. `IdentityAuditSchemas.MaxRetryAfterSeconds` (86,400) made public; `IdentityModule` validates `IdentityOptions` on start (`LockoutFitsAuditSchema`: 0 < lockout duration <= 86,400 s).
  - **L-2 (implemented, not only recorded)**: `SupportEnvironmentGuard`, a second `IValidateOptions<SupportOptions>`: a non-empty `Support:OperatorIds` fails startup outside Development/Testing (message names no id). Remove only with the operator-invocation-path ADR.
  - **Tests updated**: `Unit/AuditSchemaTests` (the null-family rejection theory now covers the 5 success events; the family/step matrix splits success vs security-write events); `Integration/S8bAuditSchemaTests` sweep asserts the family for `Required` and `WhenAccountHasFamily` events (those accounts have a family, so the brief 07 "family whenever it exists" goal stays pinned).
  - **Tests added (31 cases)**: `Integration/S8bMembershiplessAccountTests` (8; membership row deleted by SQL, real endpoints): 10 bad passwords → 9 × 401 then 423, correct password then 423, `LockoutEnd` set, one `lockout.started` without family, no Error log; login/mfa 5 bad codes → `FailedAttempts` 5, challenge killed (`ExpiresAt = CreatedAt`), correct code refused afterwards and not counted, 5 failure rows without family with `attemptsRemaining` 4..0; logout-all with 2 live sessions → 204, all revoked, `revoked_all` (count 2, no family); credential-change revoke-all via the service → commits, per-session row has the session's family, `revoked_all` without family; setup, confirm and regenerate: 9 × 401 each counted, 10th 423, correct value then 423, nothing enabled/regenerated; `MfaReset` of a membership-less account throws and changes nothing (pins the fail-closed behaviour). `Unit/AuditSchemaTests` (+13: null family accepted on 6 security-write shapes; exactly 3 events carry the flag and only `auth.login.failed` is optional; `attemptsRemaining` bound = cap; running host lockout = 15 min and within the rule; lockout above the cap fails host startup; boundaries 86,400 / 86,401 / 0). `Unit/SupportOptionsValidatorTests` (+7) and `Host/S8aStartupGuardTests` (+3: Production and Staging refuse to start with an operator id, no echo; Development starts).
- **Verification** (2026-12-03, this machine, Testcontainers Postgres via Docker):
  - `dotnet build FamilySafety.slnx`: 0 warnings, 0 errors.
  - `dotnet test FamilySafety.slnx`: **1006/1006 passed**, 0 skipped (3 m 45 s). 977 before + 31 new cases - 2 removed (the null-family rejection theory lost its `challenge.failed` and `lockout.started` rows).
  - Revert checks, done in a copy of `backend/` under the session scratchpad (not in the shared tree, because QA was mutating it concurrently): **M-1** the three schema entries set back to `familyIdRequired: true` → 7 of the 8 membership-less tests fail (logout-all and the 10th login answer 500 instead of 204/423); the reset test passes, as expected, since it pins pre-existing fail-closed behaviour. **Per-session family** `FamilyId = familyId` restored in `RevokeAllSessionsAsync` → the credential-change test fails (`auth.session.revoked requires a FamilyId`). **L-2** guard registration removed → both Production/Staging host tests fail. **L-1** startup validation replaced with `_ => true` → the startup test fails. The `attemptsRemaining` tie to the constant is the same value (5), so it has no behavioural revert check.
  - Interference seen: during my first targeted run `AuditSchemaRegistry.cs` and, in a later build, `SupportOptionsValidator` were temporarily mutated by the concurrent QA run (6 and 1 unexpected failures); both files matched git again afterwards, a rebuild and re-run were green, and I did not change either file.
  - Not run: no manual run, no `dotnet publish` check.
- **Gates**: security-privacy-reviewer: fix round for "approve with conditions" (M-1, L-1, L-2); QA re-run pending; security re-check pending.
- **Follow-ups** (also in auth-slice-plan.md, S8b):
  - **L-3** brief 07 / S8g dashboard: render access history by `ActorType`; `auth.mfa.reset` as "support action on your account"; never show the `operatorId`; membership-less rows have no family.
  - **L-5** brief 08 PIA/retention list (record only; the brief was not edited): add `operatorId` and support ticket id as audit data categories (12-month audit retention, roster/ticket locations per ADR-0005 R7).
  - **S8c**: `credentialChange` revocation writes one `auth.session.revoked` row per revoked session, unbounded until the live-only count and the session cap land.
  - **Brief 10**: membership removal must define login/enroll/regenerate/`MfaReset` for a membership-less account (success paths fail closed with a 500 today) and should revoke the account's sessions.

#### 2026-12-03 — S8b fix round 3 (final conditions)
- **By**: senior-software-developer (backend). Tests and docs only; no production code changed. Not committed.
- **Change**:
  - **LOW-A (tests)**: 5 tests added to `Integration/S8bMembershiplessAccountTests` (membership row deleted by SQL, real endpoints) that pin the accepted "fails closed with 500, no partial state" behaviour on the success paths: correct-password login of an unenrolled account; `login/mfa` with a correct TOTP code; `login/mfa` with a correct recovery code; confirm with a correct code; regenerate with a correct code. Each asserts HTTP 500, no `Set-Cookie`, a body with no token, recovery codes, exception text, stack trace or family id, and a before/after snapshot: session count, total audit row count (so no success row and no partial row), `AccessFailedCount`, `TotpLastUsedStep`, `TwoFactorEnabled`, and every recovery-code hash and used flag. Per path: login/mfa challenge `ConsumedAt` stays null (recovery-code test also checks `UsedAt` null); confirm leaves `TwoFactorEnabled` false and no recovery rows; regenerate leaves the old codes in place and returns none; the success audit event type is absent.
  - **LOW-B (docs)**: ADR-0004 gets a blocking precondition for dropping the unique `FamilyMembership.UserId` index (replace the five `SingleOrDefaultAsync` membership reads or drop the family from those events, with a two-membership-rows-by-SQL test). `auth-slice-plan.md` S8b follow-ups get the same precondition plus I-1, I-3, I-4 and I-5 as written in the request.
- **Why**: security gate final conditions (LOW-A, LOW-B); the 500 is accepted for now, so it must be pinned and the multi-family hazard recorded before anyone drops the index.
- **Verification** (2026-12-03, this machine, Testcontainers Postgres via Docker):
  - `dotnet build FamilySafety.slnx --no-incremental`: 0 warnings, 0 errors.
  - Targeted run of `S8bMembershipless*`: 13/13 passed (8 existing + 5 new).
  - `dotnet test FamilySafety.slnx`: **1011/1011 passed**, 0 skipped (3 m 25 s). 1006 + 5 new.
  - Revert check, in a copy of `backend/` under the session scratchpad (deleted afterwards; shared tree untouched): in `ParentLogin` the unenrolled path no longer throws for a missing membership and returns an outcome instead. The new password-login test fails (expected 500, got 200); the other 12 still pass. Note: setting `familyIdRequired: false` on `auth.login.succeeded` and `auth.mfa.totp.enrolled` alone did NOT flip any test, because the 500 originates earlier, in the explicit missing-membership throw and the family lookup, not in the audit schema. So these tests pin the whole fail-closed behaviour, not the schema flag. I did not mutate the other four paths one by one.
  - Not run: no manual run, no `dotnet publish` check, no per-path mutation for confirm, regenerate and the two `login/mfa` tests.
- **Gates**: security final conditions addressed; QA/security re-check pending.
- **Follow-ups**: the precondition and I-1, I-3, I-4, I-5 are in `docs/decisions/auth-slice-plan.md` and ADR-0004 for brief 10 and the invocation-path ADR.

### 2026-12-02 — D1-R5: session state machine (ADR-0008)
- **Area**: dashboard / security
- **By**: senior-software-developer (dashboard). `dashboard/`, ADR-0006 and this log only; no backend or brief change. Resumed from an earlier agent cut off by a usage limit. It had written `session-machine.ts`, its spec, the explorer, the runner/facade and the ported production code; this session ported the remaining specs, added the mutation tests, and did the docs and verification.
- **Change**:
  - **New pure core** `core/auth/session-machine.ts`: `step(model, event) → { model, effects }`, no Angular/RxJS/timers. Phases SignedOut / Restoring / SignedIn{epoch, userId, token, tokenVersion} / SigningOut, one command queue per tab, guards evaluated at the head. A sign-out preempts: rotation-only requests are aborted, session-creating ones detached (15 s writer wait). Rule 5.3 (a)–(c), with aborted settlements ending `signout-unconfirmed`. The detached gate rejects login/register/loginMfa/restore `busy` at enqueue and at the head. S-UID check: lower-case GUID regex, exact-string compare, `other-account` with no logout. `signed-out-elsewhere` on another tab's bit.
  - **Rewritten** `auth-session.ts`: the facade (signals, Promise commands that never reject) and effect runner. It owns every session HTTP subscription, timers, storage writes and navigation; a `SESSION_EXCLUSIVE` hook is ready for D3 Web Locks.
  - **New** `session-epoch.ts` (`takeWhileEpoch`), `notices.ts` (`SIGN_OUT_NOTICE`, texts, new keys). **Deleted** `sign-out.ts` (`SignOutFlow`) and `session-generation.ts`. `sign-out-pending.ts`: F6 (a removal, or `key === null`, is authoritative also for a memory-only bit) plus `watch()`.
  - Ported: `auth.interceptor.ts` (epoch at send; no 401/403 handling for `SESSION_COMMAND`; never navigates for a session end), `guards.ts` (`endLocally`, return false), `startup.ts` (`session.start()`, `online` listener after it), `app.ts/html` ("Try again" joins and is disabled on `detachedOpen()`), login / register / enroll (session-owned commands; "Finishing the previous request…"; `discardOrphanedSession` removed), `auth-api.ts` (`SESSION_COMMAND`, `EXPLICIT_BEARER`, `OMIT_BEARER`), `userId` in models and fixtures.
  - Specs rewritten for the new API: `auth-session.spec` (runner tests), `interceptors.spec` (401 part), `guards.spec`, `startup.spec`, `app.spec`, `login.spec`, `register.spec`, `enroll.spec`. `sign-out-pending.spec` gained F6 and `watch()` tests. The explorer gained two mutation tests ("abort session-creating on preempt" → I1 violation found; "detached gate off" → gate violation found). It also gained two deeper scenario prefixes, so the explorer itself kills M07a, M10 and M12: "signing out, confirm committed, first logout done", and "two tabs, tab 1 signed in as another parent" (only tab 0's commands explored).
  - `docs/decisions/ADR-0006`: "Amendments to ADR-0006" 1–7 applied.
- **Why**: ADR-0008 (Accepted). Closes round-4 findings F1–F6 and L1 by construction, and H1 (cookie storage after cancel) through detaching.
- **Verification** (2026-12-02, this machine):
  - `npm ci` ok; `npx ng build` ok, 0 warnings; `npx ng lint` clean; `npm audit --omit=dev` 0 vulnerabilities.
  - `npx ng test --watch=false`: 537/537, twice (52 s and 66 s vitest duration; 58 s and 76 s wall). 15 files. The counts were 273 before D1-R5; the table-driven reducer spec alone has 244 cases. The explorer file alone takes about 45 s (9 single-tab scenarios and 1 two-tab scenario, exhaustive to depth 5, plus 2,000 seeded random walks of 25 steps over two tabs, plus the 2 mutation tests).
  - Mutation table (full suite per mutation; each restored byte-identically):
    | Mutation (ADR-0008 list) | Full suite: tests failed | Explorer catches it |
    |---|---|---|
    | M01 abort session-creating requests on preempt | 48 | yes (I1) |
    | M02 detached gate off | 11 | yes (gate invariant) |
    | M03 no abort of rotation-only requests on preempt | 12 | yes |
    | M04 bit written after the abort and the logout request | 19 | no (order within one step; runner and reducer tests) |
    | M05 bit set on failure | 16 | yes (random walks) |
    | M06 guard evaluated at enqueue instead of at the head | 23 | yes |
    | M07a identity check skipped (refresh) | 4 (+1 explorer after the new two-tab scenario) | yes, after the new scenario |
    | M07b identity check skipped (confirm) | 2 | no (the model server never answers confirm for another user) |
    | M08 epoch bumped on refresh | 9 | no (not an explorer invariant) |
    | M09 storage removal ignored when memory-only (store) | 2 | n/a (storage store is outside the explorer) |
    | M10 `signed-out` without the post-settlement logout | 13 (+1 explorer) | yes, after the new scenario |
    | M11 detached response adopted | 14 | yes |
    | M12 an aborted detached request ending `signed-out` | 6 (+1 explorer) | yes, after the new scenario |

    Full-suite counts were taken before two explorer scenarios were added. The "explorer" column comes from a later explorer-only run with those scenarios. Every mutation fails at least one test.
  - Browser smoke: **run**, headless Chrome 158 over CDP. Backend: a scratchpad copy of the working tree (S-UID is not committed yet), so no build output went into `backend/`. Isolated Postgres 17 container on 127.0.0.1:55435, migrations applied, throwaway signing key passed through the environment, backend on :5300, dev server on :4312 (proxy to :5300). All of it was stopped and removed afterwards. 23/23 checks:
    - Scenario 1 (confirm held, then sign out): the first logout carried the bearer; "Signing out…" and the bit appeared at once; the confirm was not cancelled (200); no cookie-only logout was sent while the first logout was still held; after it, one cookie-only logout followed; "You have signed out." appeared only after both 204s; localStorage empty; a reload got refresh 401; the account was enrolled.
    - Scenario 2 (two tabs, one jar): parent B registered from tab 2; tab 1's next bearer rejection (injected 401 on setup) refreshed into B's session, so tab 1 showed `other-account` (URL `/login?notice=other-account` only) and sent no logout. After both tabs reloaded as B, tab 1's sign-out signed tab 2 out locally with `signed-out-elsewhere` and no request from tab 2; the bit was cleared.
    - Zero CSP or Trusted Types violations, no console errors or exceptions (only the expected network 401s).
- **Fix round** (2026-12-02, senior-software-developer; `dashboard/`, ADR-0008, ADR-0006 and this log only). Every fix has a test, and a mutation that removes the fix fails it (table below).
  - Code review M1: the runner dismisses a `navigation` ConnectionProblem on every `navigate` effect (every transition out of SignedIn and every sign-out start) and in the fail-closed path. Runner tests for user sign-out, `endLocally`, another tab's sign-out, a terminal refresh and an other-account refresh; a temporary refresh failure keeps it; a restore problem is left alone.
  - Code review M2: ADR-0008 I1, section 6.1 and section 10 amended. In D1, I1 covers this tab's requests only; another tab's session-creating request in flight when this tab's sign-out starts is a residual until D3 (A can show "You have signed out" while B's confirm still stores a cookie; if B closes first, nothing writes the bit). The explorer narrowing is kept and referenced. Review-log line added.
  - Security L1: the **registration page shows the bit-backed notice** (`signout-unconfirmed` + "Try signing out again"), via a new shared `SignOutUnconfirmedNotice` component that the sign-in page now uses too. Navigating `if-on-login` sign-outs from `/register` was rejected: ADR-0008 section 7 shows the notice per page from the bit, and a background retry must not move the parent off a form. ADR-0008 section 7 and ADR-0006 say so.
  - L1: outside SignedIn, `endLocally` resolves `null` and `confirm` is rejected at enqueue; `signOut('user')` in SignedOut is queued as `retry` (same table row), so it no longer ends a session that a sign-in running ahead of it creates. ADR-0008 section 4 lists these enqueue-time exceptions.
  - L2: a failed sign-in (error, hard timeout, malformed 2xx) clears the phase notice and `urlNoticeAllowed` (same phase and epoch); a set bit still shows "could not confirm".
  - L3: `clear()` sets `memoryOnly = true` when `removeItem` throws (the stale stored "1" is not read back); while memory-only, another tab's set (`newValue === '1'`) is adopted and storage is followed again.
  - L4: a session request that completes without a value settles as a status-0 error (`EMPTY_RESPONSE_ERROR`): temporary for refresh, error for sign-in, possibly-cookie for detached, unconfirmed for logout.
  - L5: the hard-timeout timer starts at send, outside `exclusive()`; a rejected `exclusive()` (the D3 lock) settles the request as a timeout.
  - L6: if `step` throws, the runner fails closed: nothing of that step is applied, queued events are dropped, new SignedOut epoch (token dropped), callers released with neutral results, only still-open detached requests kept, navigation to `/login` if a session ended, error to the app ErrorHandler (SafeErrorHandler).
  - L7: on destroy, and for a command asked of a destroyed session, every caller resolves with a neutral result (`superseded`, `discarded`, `signed-out` or `null`).
  - L8: `start()` keeps the page-load URL (`Location.path(true)`, plain in-app path only, otherwise `/`) as the restore problem's retry URL; a later "Try again" report keeps the showing problem's URL.
  - Mismatches: the detached gate is evaluated in SignedOut only (`restore` in SigningOut is `discarded` per the table). `urlNoticeAllowed` is restricted to the page-load restore (the start-up restore, or a "Try again" that joined it); a separate "Try again" restore no longer allows a URL notice. The others are documented as deviations below.
  - QA gaps: positive login-page test for `?notice=signed-out` after a page-load restore ending with a terminal 401 (plus its "Try again" counterpart and the L2 case); a test that `userId` never reaches the console (all console methods spied through sign-in, refresh, `/api/me`, F3, sign-out, SafeErrorHandler fed errors carrying the ids, and a machine failure); an isolated reducer test of `detachedOpen()` while the integrity sign-out is queued behind a running login; SignedOut detached rows for status 0 and the hard timeout.
  - Dead code removed: `RunBase.startedEpoch`, `SigningOutPhase.trigger` and `.bearer` (the bearer is no longer held in the model during a sign-out), `Detached.kind`, `SessionCreatingKind`, `isSessionCreating` (the explorer keeps its own oracle set). `USER_ID_PATTERN`, `isValidUserId` and `timerKey` are no longer exported. `isBearerRejection` exists once (machine, on `ApiError`); the interceptor and guards use it. Each evaluator names its ADR table column(s).
  - **Explorer finding (not a regression)**: after the L1 change the seeded random walks took a different path (a confirm in SignedOut is now rejected at enqueue) and found an I1 violation. Cause: a register that was the **running** command hit its hard timeout and was aborted (counted an error, per the ADR). Its cookie was stored after the abort, and a later `online` sign-out confirmed "You have signed out". By trace analysis the pre-fix machine behaves the same on this path, so the seed had not reached it before. The explorer now records sessions whose cookie arrives after a timeout abort (`ServerSession.lateCookie`). I1 does not count them if the request was still running, or if the "signed out" claim comes from a later sign-out than the one that saw a detached abort. M12 is still caught by the explorer. ADR-0008 section 10 lists this residual, and the option to treat a running hard-timeout abort as possibly-cookie (aborted) is left for the security review (**decision needed**).
  - Line endings: one Python edit wrote CRLF; every `.ts`/`.html`/`.css` file under `dashboard/src/app` is LF now (some untouched files had CRLF before; `core.autocrlf=true` normalises on commit).
  - Not done (optional): moving the explorer to a separate vitest project/CI tag; `structuredClone` for cloning. All walks still run in the default `npm test`.
- **Fix-round verification** (2026-12-02, this machine): `npx ng build` ok, 0 warnings; `npx ng lint` clean; `npm audit --omit=dev` 0 vulnerabilities; `npx ng test --watch=false` 576/576 twice (46 s and 50 s vitest duration; 52 s and 56 s wall), 15 files (537 before the fix round). Mutations, each restored byte-identically:
  | Mutation | Scope | Tests failed |
  |---|---|---|
  | M01 abort session-creating on preempt | full / explorer only | 51 / 2 |
  | M02 detached gate off | full / explorer only | 11 / 1 |
  | M10 `signed-out` without the post-settlement logout | full / explorer only | 14 / 1 |
  | M12 aborted detached request ending `signed-out` | full / explorer only | 8 / 1 |
  | M1 navigation problem not dismissed | full | 5 |
  | L3a `memoryOnly` not set when `removeItem` throws | full | 1 |
  | L3b another tab's set ignored while memory-only | full | 1 |
  | L1 endLocally / confirm / `signOut('user')` queued in SignedOut (3 mutations) | machine spec | 1 each |
  | L2 notice kept after a failed sign-in | machine + login spec | 5 |
  | Gate evaluated in every phase | machine spec | 1 |
  | `urlNoticeAllowed` on any restore | machine + login spec | 6 |
  | L4 no `complete` handler | runner spec | 2 |
  | L5 lock rejection swallowed / hard timer inside `exclusive()` | runner spec | 1 / 2 |
  | L6 `step` exception escapes | runner spec | 2 |
  | L7 callers left hanging on destroy | runner spec | 1 |
  | L8 retry URL always `/` | runner spec | 1 |
  | Security L1 register page without the bit notice | register spec | 2 |

  Browser smoke not rerun in the fix round.
- **Gates** (2026-12-02; the reviewers read only):
  - Security: **approve with conditions**. H1, rule 5.3, bit order, storage authority, the userId check, the CSRF header, `?notice=` handling and Trusted Types were verified in code.
    - Conditions: (1) M3 timeouts tracked in brief 16 (done by the lead: an OPS-9 release gate, refresh < 30 s and session-creating endpoints < 15 s); (2) L1, the register page shows no unconfirmed-sign-out notice; (3) L2, cross-tab bit ownership recorded as an ADR-0008 residual and a D3 acceptance test (done by the lead); (4) verdict recorded (this entry).
  - QA: **pass**. Build, lint, audit clean; 537/537 twice, about 50 s, deterministic seeds. 96 transition rows. QA's mutations were all caught: an upper-case userId accepted (5 tests), the URL notice after a temporary failure (11), the bit cleared on an unconfirmed logout (12+).
    - Gaps: no positive test of `?notice=` after a terminal 401; no userId-in-console test; the integrity-queued `detachedOpen()` window is only indirectly covered; no SignedOut detached rows for status 0 or the hard timeout.
    - Undocumented deviation: `signOut('user')` in Restoring is a no-op, where the ADR says reject.
  - Code review: **approve with changes**. Conformance holds, and no new single-tab race was found at the runner boundary.
    - M1: the "navigation" problem banner ("You are still signed in") survives a session end.
    - M2: ADR-0008 I1 and section 6.1 over-promise cross-tab safety (another tab's in-flight confirm); amend the ADR to this tab's requests until D3 and list it as a residual.
    - Lows: L1 epoch-less queued commands; L2 a stale "signed out" notice after a failed sign-in; L3 storage edge cases (removeItem throws; a memory-only bit ignores another tab's set); L4 no `complete` handler; L5 D3 readiness (hard timer inside `exclusive()`, swallowed lock rejection); L6 an exception escaping `step`; L7 hanging promises after destroy; L8 the restore deep link is lost.
    - Mismatches: gate before the SigningOut evaluation (`busy` vs `discarded`); a malformed confirm 200 leads to an integrity sign-out; `to-login` with the bit set; `urlNoticeAllowed` on "Try again".
    - Dead code to remove; the explorer at about 45 s could move to a separate CI project.
  - **Lead decision**: one fix round (D1-R5 fixes) for all of the above, then targeted re-gates.
- **Re-gate of the fix round** (2026-12-02):
  - QA: **pass**. 576/576 twice, about 48 s; checksums restored. QA's mutations were caught (L2 ×2, register notice, M1, `urlNoticeAllowed`, userId console leak, L6 navigate). M01 and M12 are still caught by the explorer, and the `lateCookie` exclusion is narrow.
    - Gap: the L6 fail-closed path from SignedIn is untested (3 surviving mutations).
  - Security: **approve with conditions**. Running hard-timeout residual: **option (a) accepted**; (b) rejected (it signs out other tabs, can revoke another tab's session, and only moves the case).
    - C1: brief 16 OPS-9 timeouts are enforced at the outermost proxy, with a 504/no-`Set-Cookie` check. C2: the decision is recorded in ADR-0008 section 10. **Both done by the lead.**
    - Lows: L-A, fail-closed from SignedIn claims "session ended" while the cookie lives; L-B, a request left behind by fail-closed; L-C, a storage edge case (accept).
  - Code review: **changes requested (one Medium)**. Everything else is closed. M-L6: fail-closed loses a detached possibly-cookie settlement and forgets the running request (I3, gate, rotation reuse).
    - Lows: a synchronous throw from `exclusive()`; the explorer `lateCookie` predicate can be narrower; nits (a comment, no feedback after a successful retry on the register page).
  - **Lead decision**: fix round 2, limited to fail-closed and the lows. From SignedIn, fail-closed is pessimistic and honest: write the bit (the "could not confirm sign-out" notice plus retry; the next start logs out) instead of claiming "session ended". Then re-gate those changes only, and rerun the browser smoke before D2.
- **Fix round 2** (2026-12-02, senior-software-developer; `dashboard/`, ADR-0008 and this log only; no backend or brief change):
  - Code review M-L6 / security L-A, L-B (`auth-session.ts` `failClosed(error, failingEvent)`): the runner runs none of the machine's rows (its state is untrusted). Bit written via `store.set()` before anything is closed if the tab was SignedIn, or if the failing or a dropped event was a settlement the machine would have counted possibly-cookie (new pure `settlementMayHaveSetCookie`: rule 5.2 classification for running session-creating and detached requests, rule 5.4 for unknown 2xx cookie-setting answers) or an expired writer wait (that request is closed). From SignedIn: token dropped, new SignedOut epoch, phase notice null, so the page shows the bit-derived `signout-unconfirmed` with "Try signing out again" (never "Your session has ended"); navigation to `/login?notice=signout-unconfirmed`; the navigation problem is dismissed. The running request (new pure `runningRequest`): session-creating (login, register, loginMfa, confirm in its confirm/retry stage) moves to `detached` (its hard timer bounds it; its settlement goes through the detached rows); refresh, restore, confirm's inline refresh and logout are closed. Every other open request and every timer except kept detached requests' writer timers are cleared.
  - "Open means open": `settle()` deletes the request from `requests` and records it in a new `settling` set until the machine sees the `settled` event (an `abort` effect removes it, so an aborted request still never reaches the machine). `dispatch` now syncs the bit while the event is still at the head of the queue, so a failure in that sync still sees the event among the dropped ones (before, it was lost).
  - The 4xx case: a detached settlement answered 4xx is no-cookie per rule 5.2 and writes no bit on the fail-closed path (the lead asked for "possibly-cookie: write the bit"; read here as "as the machine would have classified it"). Mutation F14 shows a test pins this; flip it if the reviewers prefer writing the bit for every detached settlement.
  - Low: a synchronous throw from `exclusive()` is caught and handled like a rejection (settles as a timeout).
  - Low (explorer predicate): **not changed**. The narrower `lateCookie.abortedAt < startedAt` failed the seeded random walks (walk 336): a sign-out queued behind a running register starts in the same world step as the register's hard-timeout abort, so `<` is false. `<=` would hide M12 (the integrity sign-out after a detached writer-wait abort also starts in that step). The original predicate is kept, with a comment explaining why.
  - Nits: the comment at `session-machine.ts` enqueue now says credentials are never queued behind a detached request (they may wait behind a running command). The registration page shows "You have signed out." (`signed-out` phase notice, `role="status"`) after a successful "Try signing out again" or background retry.
  - ADR-0008 section 10: fail-closed semantics (pessimistic bit, honest notice, bug-only path, request handling); security L-C (removeItem fails and keeps a stale "1"; another tab's later set fires no storage event) recorded as an accepted residual.
  - Tests (`auth-session.spec.ts`): `failStepOn` replaces the private `reducer` field (it exists for this) so a chosen real event throws; `makeStepThrow` now fails on `markEnrollmentRequired` in the real state. New: fail-closed from SignedIn (token, epoch, bit, notice, no claim once another tab clears the bit, navigation with notice, navigation problem dismissed, no logout, retry then confirmed); next start logs out; running refresh (aborted, caller `discarded`, no further refresh); running confirm from SignedIn (detached, gate closed; later 2xx → integrity sign-out and "signed out"; status 0 → cookie-only logout; hard timeout → unconfirmed with bit kept; 400 → gate opens, bit stays); running login from SignedOut (detached, no bit, later 2xx ended); detached settlement as the failing event (2xx and status 0 write the bit; 400 does not; writer wait aborts and writes the bit); a settlement dropped behind a failing bit sync still writes the bit; the session keeps working; L5 synchronous `exclusive` throw. Each fail-closed test also checks no leftover `requests`/`settling` entries. The old L6 test (contrived SigningOut state) was replaced. `register.spec`: the signed-out notice after a successful retry.
- **Fix-round-2 verification** (2026-12-02, this machine): `npx ng build` ok, 0 warnings; `npx ng lint` clean; `npm audit --omit=dev` 0 vulnerabilities; `npx ng test --watch=false` 590/590 twice (48.9 s and 51.1 s vitest duration; 57 s wall each), 15 files (576 before). All `.ts`/`.html` touched are LF. Mutations, each restored byte-identically (sha checked):
  | Mutation | Scope | Tests failed |
  |---|---|---|
  | M01 / M02 / M10 / M12 | explorer only | 2 / 1 / 1 / 1 |
  | F1 bit not written from SignedIn | runner spec | 7 |
  | F2 no navigation from SignedIn | runner spec | 1 |
  | F3 navigation problem not dismissed | runner spec | 1 |
  | F4 phase notice `session-ended` from SignedIn (old behaviour) | runner spec | 1 (survived until the "another tab clears the bit" assertion was added) |
  | F4b navigate with `session-ended` (old behaviour) | runner spec | 1 |
  | F5 running session-creating request closed instead of detached | runner spec | 5 |
  | F6 running rotation-only request left open | runner spec | 1 |
  | F7 lost settlements ignored | runner spec | 3 |
  | F8 expired writer wait ignored | runner spec | 1 |
  | F9 dropped events not scanned | runner spec | 1 |
  | F10 `settling` not cleared | runner spec | 1 |
  | F11 model bit not updated | runner spec | 7 |
  | F12 `store.set()` skipped | runner spec | 11 |
  | F13 event shifted before the bit sync (old) | runner spec | 1 |
  | F14 every detached settlement writes the bit | runner spec | 1 |
  | F15 `settle()` keeps the request in the open map (old) | runner spec | 10 |
  | L5b synchronous `exclusive` throw not caught | runner spec | 1 |
  | N1 register signed-out notice removed | register spec | 1 |
  - Browser smoke **rerun** (same script and setup as the first D1-R5 run): headless Chrome 158 over CDP; backend from the scratchpad copy (its `src` identical to the working tree's), isolated Postgres 17 container on 127.0.0.1:55436 with migrations applied, throwaway signing key in the environment, backend :5300, dev server :4312 with the proxy. **23/23 checks** (scenario 1: confirm held then sign-out; scenario 2: two tabs, other-account and signed-out-elsewhere), no CSP/Trusted Types violations, console errors or exceptions. Only my own backend, dev server, Chrome and container were stopped and removed.
- **Re-gate of fix round 2** (2026-12-02):
  - QA: **pass**. 590/590 twice. Its 3 earlier surviving SignedIn-branch mutations and 4 new ones are caught; SHA restored.
  - Security: **approve**. L-A, L-B and L-C are closed. Detached 4xx writing no bit: accepted. The register-page "You have signed out." is honest under rule 5.3.
    - Doc low: the fail-closed bound is up to 30 s. The lead corrected ADR-0008 line 529.
  - Code review: **changes requested**.
    - F1 (Medium): fail-closed drops a queued `signOut(integrity)` without writing the bit (reachable state).
    - F2 (Low-Med): a `signed-out` notice is kept while a moved request is detached (I1 display).
    - F3 (Low): `bit` should come from `store.resync()`.
    - Accepted: no throw or loop; `settling` does not leak; the bit-sync order; 4xx no bit; status 0 counts as possibly-cookie. Explorer predicate kept (optional tightening suggested).
  - **Lead decision**: fix round 3 for F1–F3 (plus the optional predicate tightening if it keeps M12 caught), then a code-review and QA check of those lines.
- **Fix round 3** (2026-12-02, senior-software-developer; `dashboard/`, ADR-0008 section 10 wording and this log only; no backend or brief change):
  - F1 (`auth-session.ts` `failClosed`): `mayHoldCookie` is also true when the queue holds `signOut(integrity)`. That sign-out exists because a possibly-cookie settlement already happened (rule 5.2/5.4), and fail-closed drops it with the queue; before this fix the bit was not written. Runner test: SignedOut, login running, a stale refresh 2xx (delivered as the runner delivers any settlement: `settling` plus `dispatch`) queues the integrity sign-out (the session-machine.spec state); the step throws; the detached login then settles 401 → bit still "1", notice `signout-unconfirmed`, no logout.
  - F2: the kept phase notice is `null` whenever a request stays detached (`detached.length > 0 || phase.kind !== 'signed-out' ? null : phase.notice`), so "You have signed out." is never shown next to an open request (I1). Runner test (confirmed retry sign-out, register running, step throws → notice null, gate closed; 409 later → still null) and `register.spec` test ("Finishing the previous request…" shown, "You have signed out." not). A control test keeps "You have signed out" when nothing is detached.
  - F3: the model's `bit` is `this.store.resync()` after the optional `set()`. Runner test: confirmed sign-out, then another tab sets the bit and the step on that `bitChanged` throws → model bit true, notice `signout-unconfirmed`.
  - `failClosed` doc comment and ADR-0008 section 10 (fail-closed bullet) list the queued-integrity case, the storage read-back and the dropped notice.
  - Optional explorer predicate: **tightened** to `(abort === 'running' && abortedAt <= startedAt) || abortedAt < startedAt` (a running abort after the sign-out started is no longer excused). Explorer file green (all scenario walks, 2,000 seeded random walks, both built-in mutation tests, so M01 and M02 still caught); M12 (`finishSignOut` ignoring `run.aborted`) still fails the exhaustive walk; checked twice, before and after the comment edit. Header and inline comments updated.
- **Fix-round-3 verification** (2026-12-02, this machine): `npx ng build` ok, 0 warnings; `npx ng lint` clean; `npm audit --omit=dev` 0 vulnerabilities; `npx ng test --watch=false` 595/595 three times (49.0 s and 51.4 s vitest duration for the two timed runs), 15 files (590 before: +4 runner, +1 register). Touched `.ts` files are LF. Mutations (each reverts one fix to the fix-round-2 code; the file was restored from a copy and its SHA-1 checked):
  | Mutation | Scope | Tests failed |
  |---|---|---|
  | F1 queued integrity sign-out not counted | runner + register spec | 1 (F1 test) |
  | F2 phase notice kept while detached (old) | runner + register spec | 2 (runner F2, register) |
  | F3 `bit: before.bit \|\| mayHoldCookie` (old) | runner + register spec | 1 (F3 test) |
  | M12 with the tightened predicate | explorer only | 1 (exhaustive walk) |

  Browser smoke not rerun: fail-closed is reachable only through a machine bug (the tests force it by replacing the reducer), so a browser cannot drive it.
- **Re-gate of fix round 3** (2026-12-02):
  - Code review: **approve**. F1–F3 closed; the F1 test injects the settlement exactly as the runner does; the explorer predicate is sound.
  - QA: **pass**. Build, lint and audit clean; 595/595 twice. Reverting F1, F2 or F3 each fails its tests. M12 is still caught with the real predicate.
    - Coverage note: the looser predicate `abortedAt <= startedAt` is not killed by any test, so the tightening is not pinned (low).
  - Security: not re-run for round 3. The three changes only make fail-closed more pessimistic (more bit writes, fewer "signed out" claims), within the round-2 approval.
  - **D1-R5 DONE** (2026-12-02): all gates passed. 595 tests; browser smoke 23/23 (fix round 2). D1 is complete; per the slice plan it ships only with D2 and the pre-production gates.
- **Follow-ups**:
  - Deviations from ADR-0008, added in the fix round:
    - A confirm 200 that cannot be used (malformed body, missing recovery codes, bad `userId`) leads to an integrity sign-out, not just a different-`userId` 200 as in the settlement table: the cookie was set for a session the tab cannot attribute.
    - `restore` in SignedOut with the bit set also emits `problem: to-login` (it dismisses a showing restore problem and goes to the sign-in page); the table says only "no request, `ended`".
    - `signOut('user')` in Restoring is a no-op (resolves `null`), where the table says "reject": `signOut` has no reject result, and the shell shows no "Sign out" while restoring.
    - `urlNoticeAllowed` on "Try again": no longer a deviation (restricted to the page-load restore).
  - Deviations from ADR-0008 (justified in the hand-back report):
    - The explorer's I1 covers sessions created by the tab's own requests or present before its sign-out. It does not cover a sign-in request another tab had in flight when the sign-out started: ADR-0008 section 6.1 lists that as not guaranteed until D3 (locks).
    - Sign-outs started from SignedOut (`retry`, `online`, `integrity`) navigate at the end only if the page is already on `/login` (start-up: always), so a background retry never moves the parent off another page.
    - `detachedOpen()` is also true while the integrity sign-out that follows a detached settlement is queued but not started.
    - `start` called a second time resolves `signed-out` (not a reject).
    - A `meLoaded` event stores `/api/me` only for the same epoch and the same `userId`.
  - `docs/decisions/auth-slice-plan.md` line 160 still says "session-generation check"; it should say `takeWhileEpoch` (outside this slice's write scope).
  - `npm ci` reports 7 moderate advisories in dev dependencies (`--omit=dev`: 0), unchanged by this slice.

### 2026-12-01 — S-UID: userId in authenticated responses (ADR-0008)
- **Area**: backend / security
- **By**: backend-developer
- **Change**: `AuthenticatedResponse` and `TotpEnrolledResponse` gain `userId` (Guid, JSON lower-case "D" string, taken from `issued.Session.UserId`) on register, login (no MFA), login/mfa, token/refresh and totp/confirm. Not in `MfaRequiredResponse`; no `sessionId`. Redacting `PrintMembers` print it `Plain`; no log template changed. ADR-0001 and ADR-0002 got a short "Revision" line. New `UserIdInResponsesTests` (8 tests: each endpoint returns the caller's id equal to the JWT `sub` and the user row, refresh/confirm keep the same id, MfaRequired has none, 409/401/423/429 and login/mfa failure bodies contain no userId); `SecretRedactionTests` extended.
- **Why**: ADR-0008 section 8 (closes F3: the dashboard needs a stable account id per session).
- **Verification**: see the S-UID report (build 0 warnings, full `dotnet test backend` twice, mutation dropping userId from refresh fails the refresh test).
- **Gates** (2026-12-01):
  - Security: **approve**. The id comes only from the issued or DB-loaded session, goes only to the authenticated parent, is in no error body, the MFA challenge or the logs, and adds no enumeration path.
  - Code review: **approve**. Lows: the lockout comment, a missing `/api/me` comparison, a redundant re-parse in the register test (kept: the DB-row check adds independence).
  - QA: **pass**. 841/841 twice. Mutations killed: confirm returning the session id (2 tests); a UserId on MfaRequiredResponse (2 tests).
  - Follow-up tests (lows plus a QA gap): `/api/me` equality; refresh 401 bodies (invalid and reused token) carry no id. 842/842, run once by the developer.
  - The lead verified that `AuthContracts.cs` differs from HEAD only by the intended lines (LF, no BOM) after QA's mutate-and-restore.
  - **S-UID DONE.**
- **Follow-ups**: dashboard consumes `userId` (D1-R5).
- **Follow-up (test-only)**: `UserIdInResponsesTests` now (1) calls `GET /api/me` with the login access token and asserts its `userId` equals the login body's (ADR-0008 section 8); (2) rewords the lockout comment in the error-bodies test (earlier 401 and bad-MFA-code failures also count toward `MaxFailedAccessAttempts`, so the lock is reached within the loop); (3) keeps the register test's DB-row comparison; (4) adds `Refresh_error_bodies_for_an_invalid_and_a_reused_token_contain_no_user_id` (401 bodies carry no user id and no "userId"). Suite: 842 tests, all passing.

### 2026-12-01 — ADR-0008: dashboard session state machine (design)
- **Area**: docs / dashboard / security
- **By**: solution-architect (design), family-safety-lead (decisions, log)
- **Change**: New `docs/decisions/ADR-0008-dashboard-session-state-machine.md` (Proposed). It replaces the D1 round-1–4 counter-based session core.
  - Phases: `SignedOut` / `Restoring` / `SignedIn{epoch, userId}` / `SigningOut`, with a command × phase table. One command queue per tab, with each command checked when its turn comes (closes F2).
  - Sign-out **cancels** the running command (refresh, confirm, superseded timer) before the logout, and the logout is the last cookie operation (closes F1, F4; removes the orphan-discard counters and L1). The stale-epoch cookie rule is kept as a safety net.
  - Pessimistic `fs.signout-pending` flag: written before any cancellation or logout, never on failure, and cleared only by a successful logout or an explicit sign-in. Removal by another tab is authoritative (closes F5, F6).
  - "Try again" joins the open restore (closes R1). Only the session service navigates. `takeWhileGeneration` becomes `takeWhileEpoch` (rule for D2 services).
  - F3: identity check on refresh and confirm via a new backend slice **S-UID** (`userId` in `AuthenticatedResponse` and `TotpEnrolledResponse`). A different user → token dropped, `other-account` notice, no logout.
  - Cross-tab (in D1): a sign-out in any tab signs out every open tab locally; D3 adds Web Locks and BroadcastChannel around the same queue.
  - Test plan: transition tables (~134 rows), an invariant explorer (all orders up to 5 steps plus 2,000 seeded random runs of 25 steps against I1–I4), ~30 interleaving tests; ~330–360 tests in total.
- **Why**: Four D1 review rounds each closed one sign-out race and missed a neighbour. The round-4 code review recommended a serialized state machine.
- **Lead decisions** (technical, within the lead's remit; the user may override):
  - (1) Approve S-UID rather than reading the JWT `sub`. Only the parent's own id goes to the parent, and it avoids coupling the client to the token format.
  - (2) Bring "a sign-out in one tab signs out all open tabs" forward into D1, with the notices `other-account` and `signed-out-elsewhere`. This strictly reduces exposure.
- **Verification**: Design only; nothing built.
- **Gates** (design; the security reviewer read only):
  - Review 1: **approve with changes**.
    - H1: cancelling a request does not stop the browser storing its `Set-Cookie`. So session-creating requests (confirm, login, register, login/mfa) are **detached, not aborted**; a cookie-only logout follows their settlement; "signed out" is shown only after a logout sent after the last possibly-cookie settlement returns 2xx. Rotation-only requests (refresh, restore) are still aborted.
    - M1: cross-tab detach. M2: honest notice derivation; `?notice=` from the URL is used only after a terminal 401. M3: deployment condition (refresh timeout below the client's 30 s hard timeout; brief 16).
    - L1: narrowed I1 wording. L2/L3: forged-bit wording. Strict `userId` format and exact comparison.
    - Test plan: the explorer separates cookie storage from response delivery and simulates two tabs.
  - Review 2 (confirmation): changes applied. Remaining issues fixed:
    - A, the gap found by the lead and widened by the reviewer: **detached gate** (lead decision: reject, not defer). While a detached request is open, `login`, `register`, `loginMfa` and `restore` are rejected `busy`; the UI disables them and shows "Finishing the previous request…", for at most 15 s.
    - B: any settlement by abort ends `signout-unconfirmed`.
    - C, D: references and wording.
  - ADR-0008 is **Accepted**. The lead spot-checked the status, the gate rows, the UI rows and the timeouts (15 s / 30 s consistent, no 60 s left). The architect re-read only the tables and rule 5.2.
- **Follow-ups**:
  - Backend slice S-UID (backend-developer) and the dashboard session rewrite (dashboard-developer) after the review.
  - Accepted residuals: a cancelled confirm that the server completed leaves an unheld server session until its idle timeout; a refresh cancelled at 60 s can sign the parent out.

---

### 2026-12-01 — D1 gate fixes, round 4
- **Area**: dashboard / security
- **By**: senior-software-developer (dashboard). `dashboard/` and docs only; no backend or brief change.
- **Change**: Fixes for the round-3 code review (M1, M2, L-a, L-b, R1, two nits) and security conditions C1–C3 and I1.
  - **M1 (blocker).** `AuthSession.logout()` bumps the session generation when it **starts** (new private `abandonSessionWork()`), keeps the in-memory session until the answer (so the logout request still carries its bearer) and clears on the answer as before. A refresh, enrollment confirm or 401 answered while the sign-out is in flight is now orphaned: a refresh is `discarded`; a successful confirm calls `discardOrphanedSession()`; a 401 is not refreshed and does not navigate. While a sign-out is in flight `refresh()` sends no request (`discarded`). The interceptor never refreshes or routes an error of the logout request itself.
  - Pending flag vs orphan discard: a confirmed sign-out no longer lifts a flag that a failed orphan discard set after it started; with a discard still running, the flag is lifted only when that discard succeeds. The sign-in page shows the "could not confirm" notice whenever the flag is set, also over `?notice=signed-out`.
  - **C1.** While the sign-out-pending flag is set, `refresh()` sends no request: it clears the session and returns `ended` (the interceptor then navigates to session-ended). A refresh already in flight when the flag is set is not adopted. An explicit sign-in or registration clears the flag first, as before.
  - **M2 / C2.** `SignOutPendingStore` listens to the window `storage` event for its key (and for `clear()`, key `null`) and syncs its signal. New `resync()` / `AuthSession.recheckSignOutPending()` re-reads storage; `retryPendingSignOut()` and the start-up path use it and skip if the key is gone. If the flag lives in memory only (storage blocked or the write failed), it is kept.
  - **L-a.** The start-up logout runs under the `SignOutFlow` running guard (new `finishPendingSignOutOnStart()`), and the `online` listener is registered only after the start-up path has settled.
  - **L-b.** Sign-in and registration submit are disabled, and guarded in code, while `signOutFlow.busy()`.
  - **R1.** After a start-up refresh times out, the abandoned request is kept. The next `restore()` ("Try again") waits for it, at most 5 s (`ABANDONED_REFRESH_WAIT_MS`), before it sends a new refresh. The residual (still open after 5 s) is documented in ADR-0006.
  - **Nit-1 / I1.** New shared operator `takeWhileGeneration(session)` (`core/auth/session-generation.ts`): values from an older generation complete the stream; errors from an older generation become EMPTY. Used by `loadMe()`. ADR-0006 rule: every D2+ data service applies it.
  - **Nit-2.** Test for the SecurityError thrown by the `localStorage` getter itself.
  - **C3.** ADR-0006 Consequences: with blocked storage, a reload restores the session (the notice already warns). The "every open tab" wording was corrected.
  - Test hygiene: in six spec files, `afterEach` now cleans up first and calls `TestBed.resetTestingModule()` in a `finally` after `http.verify()`. Before this, one failing test cascaded into dozens (seen in the first mutation run: 42 failures, 4 of them real).
- **Why**: D1 round-3 gate findings (code review M1, M2, L-a, L-b, R1, nits; security C1, C2, C3, I1). Briefs 07 and 08; ADR-0001; ADR-0006.
- **Verification**:
  - `npm ci` OK (npm printed its install-scripts notice for esbuild, lmdb and msgpackr-extract). `npx ng build`: 0 warnings. `npx ng lint`: all files pass. `npm audit --omit=dev`: 0 vulnerabilities.
  - `npx ng test --watch=false` run twice after `npm ci`: 13 files, **273/273** both times (was 12 files, 240). New file: `core/auth/sign-out-pending.spec.ts`.
  - **Mutation checks** (break, run the targeted specs, restore, then SHA-256 compare). All restores were byte-identical:
    - M1a, no generation bump at logout start: 4 failed (2 session, 2 enroll). The interceptor "401 in the sign-out window" test survives this one alone, because the `signOutsInFlight` guard also stops the refresh (two layers);
    - M1b, interceptor handles the logout request like any other: 1 failed;
    - M1c, refresh allowed while a sign-out is in flight: 2 failed;
    - C1a, `refresh()` ignores the pending flag: 2 failed;
    - C1b, an in-flight refresh is adopted despite the flag: 1 failed;
    - M2a, no `storage` listener: 2 failed;
    - M2b, the `online` retry uses the in-memory flag: 1 failed;
    - M2c, start-up uses the in-memory flag: 1 failed;
    - M2d, `resync()` never reads storage: 6 failed.
  - **Browser smoke**, headless Chrome over CDP, against the **committed backend**. Setup: `git archive HEAD` in the scratchpad, an isolated Postgres 17 container on 127.0.0.1:55434, migrations applied, a throwaway signing key, backend on :5299 and dev server on :4311. All of it was removed afterwards. Steps:
    - register → enroll to the scan step;
    - confirm held in the browser (CDP `Fetch`), then sign out, with the logout held too (it carried the bearer);
    - confirm released: 200. A second, cookie-only logout followed (no bearer). No recovery codes were shown, and the page was still `/enroll`;
    - both logouts released: 204, 204. Result: `/login?notice=signed-out`, "You have signed out.", no header sign-out, `localStorage` empty. The backend logged one session revoked by logout;
    - reload: refresh 401, stays signed out;
    - signing in again with the password: the account is enrolled (MFA required).
    - Zero CSP or Trusted Types violations, no console errors or exceptions. The only browser log entries were the two expected 401s.
- **Gates** (2026-12-01; the reviewers read only):
  - Security: **approve**. C1–C3 and I1 closed, no regression.
    - Lows: L1, an unconfirmed retry after a deferred clear can lift the flag (fix: reset `clearPendingWhenOrphansSettle` next to `set()`); L2 and L3, ADR-0006 wording on forged flags and open tabs.
    - Residuals acceptable for D1. Pre-production condition: every D2 data service uses `takeWhileGeneration`.
  - Code review: **changes requested**. The round-3 items are closed and the afterEach change does not mask failures. The race hunt against invariants I1–I4 found:
    - **F1 (I1)**: "You have signed out" is shown while an enrollment confirm is still in flight; its orphan survives if the tab closes before the discard. The flag must be pessimistic.
    - **F2 (I4)**: a sign-out retry during an in-flight sign-in or registration undoes the new session and leaves a broken screen.
    - **F3 (I2, pre-existing)**: an open tab silently refreshes into another parent's session (cookie switched by a sign-in in another tab). Needs an identity check on refresh before D2.
    - Lows: F4, the superseded-retry timer can refresh during a sign-out; F5, a failed logout in one tab re-raises the flag after another tab signed in; F6, a memory-only flag ignores external removal.
    - Nits: a lingering 5 s timer; "Try again" can take 20 s.
    - **Recommendation**: replace the counters with one serialized session state machine (states SignedOut / Restoring / SignedIn{epoch} / SigningOut{epoch}, a single command queue, an epoch rule for cookie-setting responses, one pessimistic persisted bit). This removes F1/F2/F5 by construction and is D3 Web Locks-ready.
  - QA: **pass**. Build 0 warnings, lint clean, 273/273 in 2 runs, `npm audit --omit=dev` 0. All round-4 items are mapped to tests. The afterEach/TestBed reset does not mask failures: a deliberate failure and a leaked request each produced exactly 1 failure (checked in login.spec and enroll.spec only). QA's mutations were caught: `confirmSignOut` ignoring in-flight discards (1 test, single layer); `takeWhileGeneration` passing errors (3 tests).
    - Coverage gaps: no test named for "errors on the logout request itself are never refreshed or routed"; browser smoke not repeated.
    - This verdict applies to the round-4 code, which the ADR-0008 state-machine rewrite will replace; the tests are input to that rewrite.
  - **Lead decision**: stop incremental patching (four rounds, each fixing one interleaving and missing a neighbour). The solution-architect designs the session state machine as an ADR, then the dashboard developer replaces the session core against it, including F1–F6, the F3 identity check and security L1–L3. D1 stays not done.
- **Follow-ups**:
  - Cross-tab sign-out (BroadcastChannel) is still D3. Tabs now learn of the flag but do not sign themselves out.
  - With the flag set, a signed-in parent (rare: a failed orphan discard while another parent is signed in) loses the session at the next 401 and sees the "could not confirm" notice, not "session ended". This fails safe, but the wording is generic.
  - R1 residual: if the abandoned refresh is still open after 5 s, the two refreshes can still race.
  - Prettier is not enforced; most dashboard files, old and new, are not Prettier-formatted.

---

### 2026-12-01 — Privacy review of the new briefs applied
- **Area**: docs / security
- **By**: security-privacy-reviewer (review), solution-architect (edits; first run cut off by a usage limit, resumed), family-safety-lead (checks, log)
- **Change**: Applied the security/privacy review of briefs 01, 03–05, 07–17 and ADR-0007. **Verdict: approve with changes.**
  - Blockers closed in text:
    - B1: child transparency surface in brief 01: persistent notification, launcher icon, "What your parent can see" per age band in mk/sq/en, rules, status, honest revocation path, disclosure version recorded at pairing. Includes a Play monitoring-tool policy check (`isMonitoringTool`).
    - B2: blocking screen and warnings say "Your parent can see…".
    - B3: trusted support resources are compiled in, never observed or blocked, and viewing them creates no event (briefs 03, 04, 05, 11, 17).
    - B4: support Tier 3 never includes `child.*` text.
    - B5: never hide the agent or obstruct uninstall or revocation; Device Admin removed.
  - Other changes:
    - On-device hostname minimisation.
    - Classification lookups carry no identifiers.
    - Help-request text deleted 90 days after acknowledgement; per-child urgent push fold.
    - Data-export scope and child-facing deletion flow.
    - Paused or over-limit devices stop the VPN.
    - Accessibility and SNI conditions; no automatic escalation on tamper.
    - Push payload without `group`.
    - Retention = min(parent setting, plan), with a buffer, "delete now", and a 13-month cap.
    - No raw webhook payloads; keyed-HMAC trial record (24 months default).
    - MoR as a separate controller.
    - Support: authenticated device revoke, MFA reset with a 72 h cooling-off, operator-bound grants, keyed-HMAC search, k≥10 at write time.
    - Device queue caps; idempotency stores a hash, not the body.
    - Dashboard offline state in memory only.
    - Brief 08 legal and Play review list; brief 09 privacy release gates.
- **Why**: Security/privacy review of the briefs before implementation (children's data, support access, billing, analytics).
- **Verification**: Docs only, nothing built. The lead diffed briefs 00–09 against HEAD: the original text is preserved verbatim, and all changes sit in revision sections. All 16 changed files carry the "2026-12: privacy review changes applied" line. Briefs 10–17 and ADR-0007 were edited in place; they are untracked, so there is no diff. The Play policy check comes from Help Center pages and must be re-verified before implementation and each release.
- **Gates**: Security confirmation: **approve**. B1–B5 are closed in normative text, and nothing contradicts the CLAUDE.md rules. Its 5 required wording fixes were applied by the lead:
  1. Brief 01 (e): "Your parent can see this (in the Family Safety app, as a gap in monitoring)" replaces "will be told".
  2. Brief 15 `SupportLead` requests Tier 3 access from the family instead of approving it.
  3. Brief 05 original retention line marked "superseded by the Privacy review 2026-12 retention bullet". This is a one-phrase annotation inside the original text, the only change to original brief text.
  4. Brief 17 IC-8: opening trusted resources creates no event of any type and no dashboard counter.
  5. Brief 13 retention table: webhook replay payload "encrypted, deleted after 7 days".
  - Recommendations left for the user: shorten the trial-HMAC retention to 12 months and state key rotation and legal basis; note that app-usage totals cannot exclude apps used to reach a resource, so no alerts are built on that.
- **Follow-ups**: Product-owner decisions on the pause rule, the trial HMAC retention (24 months), and SNI (the reviewer recommends not pursuing it). Brief 13 cross-brief item 17 is stale (kept as history).

---

### 2026-12-01 — D1 gate fixes, round 3
- **Area**: dashboard / security
- **By**: senior-software-developer (dashboard). `dashboard/` and docs only; no backend change.
- **Change**: Fixes for the round-2 code review (N1–N3, lows L1–L6) and security conditions 1 and 2.
  - **N1 (blocker).** `auth.interceptor.ts` records `sentGeneration` along with `sentToken`. If the generation has changed when an error arrives, the error is returned as it is: no refresh, no stale-token retry, no navigation. This also covers a late 403 `mfa_required`.
  - **N2 / security condition 2.** If an enrollment confirm succeeds after sign-out, `AuthSession.discardOrphanedSession()` is called. It posts logout identified by the cookie only (new `OMIT_BEARER` context token, `AuthApi.logout({ cookieOnly })`) and does not touch the in-memory session. If that fails, the sign-out-pending flag is set. Setup creates no session, so a late setup answer is only ignored. ADR-0006 says the recovery codes from that response are lost and must be regenerated.
  - **N3.** `loadMe()` drops an answer from an older generation (it completes empty, and the home guard then cancels via `defaultIfEmpty(false)`). `establish(response, email)` also resets `meState`.
  - **Security condition 1: persisted sign-out-pending flag.**
    - New `SignOutPendingStore` writes `localStorage` `fs.signout-pending` = `"1"` and nothing else. If storage is blocked, the flag still works in memory.
    - The flag is set by an unconfirmed sign-out (including an unsubscribe before the answer) and by a failed orphan discard. It is cleared by a confirmed sign-out, a sign-in or a registration.
    - New `core/auth/startup.ts` (`restoreSessionOnStart`, moved out of `connection-problem.ts`). When the flag is set, start-up calls logout instead of refresh and sets the first URL with `Location.replaceState`: `/login?notice=signed-out` if confirmed, `signout-unconfirmed` if not. It never shows the restore "try again" state.
    - `SignOutFlow.retryPendingSignOutWhenOnline()` retries the logout on the window `online` event.
    - The sign-in page shows the unconfirmed notice whenever the flag is set.
    - The in-memory `silentRestoreSuppressed` field is removed. The ADR-0006 amendment explains why a non-secret flag is acceptable under ADR-0001.
  - **Notice wording**: "We could not confirm sign-out with the server. Your session may still be active in this browser, and reloading or closing this page does not end it. On a shared computer, try again as soon as possible."
  - **L1.** Confirm is no longer cancelled when the enroll page is destroyed. Setup still is. The only way off `/enroll` is a sign-out, and cancelling would drop the answer that N2 needs. A `canDeactivate` guard was rejected because it cannot block a sign-out, so it would not close the race. If the page is gone but the session is not, the new session is adopted and the codes are not kept.
  - **L2.** `stillUnreachable` moved into `ConnectionProblemState`. `report()` and `dismiss()` reset it; new `markStillUnreachable()`.
  - **L3.** `includeSubDomains` removed from the README and ADR-0006 HSTS advice, with a pointer to ADR-0005 open question 2.
  - **L4.** Guard comment and ADR text corrected: for 403 `mfa_required`, the interceptor and the guard both navigate to `/enroll`, which is harmless.
  - **L5.** 15 s timeout (`STARTUP_REQUEST_TIMEOUT_MS`) on the start-up refresh (counts as `unavailable`) and on the start-up logout (counts as `unconfirmed`, request cancelled). A timed-out refresh while signed out is abandoned (generation bump), so a late answer cannot sign the parent in.
  - **L6.** New fixture rows: `401 unauthorized` (terminal table), plus bare 429 and bare 503 with no body (temporary table). `tsconfig.app.json` excludes `src/app/testing/**`.
  - The earlier "no Web Storage writes" tests now use `expectOnlySignOutPendingFlagInStorage`: exactly that key and value, nothing else, and sessionStorage empty. A grep of non-test sources finds Web Storage only in `sign-out-pending.ts`.
- **Why**: D1 round-2 gate findings (code review N1–N3 and lows, security conditions 1 and 2, QA gap on bare 429/5xx). Briefs 07 and 08; ADR-0001; ADR-0006.
- **Verification**:
  - `npm ci` OK (npm printed its install-scripts notice for `msgpackr-extract`). `npx ng build`: 0 warnings. `npx ng lint`: clean.
  - `npx ng test --watch=false` run twice: 12 files, **240/240** both times (was 181). The new file is `core/auth/startup.spec.ts`.
  - **Mutation checks** (break, run the targeted specs, restore, then SHA-256 compare). All restores were byte-identical:
    - item 1, interceptor ignores the generation: 4 failed;
    - item 3a, `loadMe` ignores the generation: 4 failed;
    - item 3b, `establish(email)` keeps `meState`: 1 failed;
    - item 4a, start-up refreshes despite the flag: 6 failed;
    - item 4b, unconfirmed sign-out does not persist: 39 failed;
    - item 4c, sign-in does not clear the flag: 4 failed;
    - item 4d, no `online` listener: 2 failed;
    - item 2, orphan not revoked: 4 failed;
    - L5, timeout constant raised: first survived, because the test reused the constant. The test was changed to a 15 s literal; re-run: 2 failed.
  - **Browser smoke**, headless Chrome 158 over CDP, against the **committed backend**. Setup: `git archive HEAD` in the scratchpad, an isolated Postgres 17 container on 127.0.0.1:55433, a throwaway signing key, backend on :5298 and dev server on :4310. All of it was removed afterwards. Steps:
    - register → enroll (the username hint equals the registered email) → real TOTP → codes → home;
    - sign-out with `/api/*` blocked: unconfirmed notice with the new wording, and `localStorage` = `{"fs.signout-pending":"1"}`;
    - reload while still blocked: lands on `/login?notice=signout-unconfirmed`, 0 refresh calls, 1 logout call, no "cannot reach" state, signed out;
    - network offline, unblock, then online: 1 automatic logout, 204, "You have signed out.", and `localStorage` is empty;
    - reload: refresh 401, signed out.
    - Zero CSP or Trusted Types violations, no console errors or exceptions. The only browser network log entries were the expected 401s from refresh.
- **Gates** (2026-12-01; the reviewers read only, QA alone ran tests; the first attempt of all three was cut off by a usage limit and re-run):
  - QA: **pass**. Build 0 warnings, lint clean, 240/240 in 3 runs, `npm audit --omit=dev` 0. N1, N2, N3, the persisted flag, the start-up timeout and fixtures are all mapped to tests. QA's mutations (an extra storage key; generation check skipped on the stale-token path) were caught. Not run: real browser or backend.
  - Security: **approve with conditions**. Both earlier conditions are met.
    - **C1**: while the sign-out-pending flag is set, `refresh()` must not run (it would adopt an orphaned cookie of another parent, causing a cross-account switch).
    - D2 exit criterion "Recovery codes" screen: recorded by the lead in `auth-slice-plan.md`.
    - Recommended: C2 (sync the flag across tabs via the `storage` event, and correct ADR-0006's "every open tab"), C3 (ADR wording when storage is blocked), I1 (generation rule for future data services).
  - Code review: **changes requested**. N1, N3 and L1–L6 are closed.
    - **M1 (blocker)**: a confirm answered while logout is in flight is adopted, and its new session survives a "confirmed" sign-out. The generation must bump when logout starts.
    - **M2**: a stale in-memory flag in one tab can revoke another tab's new session (same as C2).
    - Lows: L-a, the start-up logout races the `online` retry; L-b, sign-in is not blocked during a sign-out retry. Residual R1: concurrent refreshes after a start-up timeout.
    - Nits: `loadMe` errors from an older generation are not filtered; the blocked-storage getter is not tested.
  - Result: not done. Round 4 is in progress.
- **Follow-ups**:
  - Cross-tab sign-out (BroadcastChannel) is still D3. Another tab that is already open keeps its in-memory session.
  - Regenerating recovery codes in the dashboard is needed for the lost-codes case (later slice).
  - The flag is per browser profile, not per account. If an orphan discard fails while another parent is signed in, the next start signs that parent out once (rare and safe).
  - `npm audit` was not re-run in this round.

---

### 2026-12-01 — Cross-brief consistency pass and brief 17 (integration contracts)
- **Area**: docs
- **By**: solution-architect (edit), family-safety-lead (check and log)
- **Change**:
  - Reconciled briefs 01, 03, 07, 09, 10, 11, 12, 13, 14. All 22 resolutions are recorded in brief 13 "Cross-brief alignment 2026-12".
  - Main resolutions:
    - One canonical entitlement key table (brief 14 FR-1a).
    - One lifecycle→entitlement-state mapping (brief 14 FR-2a: active / grace / restricted).
    - Two entitlement error codes (`entitlement_required`, `plan_limit_reached`).
    - A single over-limit rule (brief 14 FR-9), with tie-breaks.
    - Late uploads across a pause accepted by event time.
    - Retention vs plan window merged into one user question (brief 14 Q9).
    - Free plan collects no domain data and asks for no VPN consent.
    - `billing.*` alerts.
    - All multi-member features moved to R2.
    - Severities `info` / `attention` / `urgent`.
    - Language tags `mk` / `sq` / `en`.
    - Audit and EventId naming ranges.
    - Idempotency-Key scope.
    - The route map in brief 17 supersedes the brief 06 examples.
  - Brief 10 gained "Change to built behaviour" for email verification: register 201→202; `email_step_required`; grandfathering; dashboard screens; ADR and test changes needed.
  - Brief 01 vs 11 (who may pause monitoring): **not changed**, recorded as an open question in both, with the transparency rationale.
  - New `docs/briefs/17_INTEGRATION_CONTRACTS_BRIEF.md` covers:
    - API conventions and versioning (device contract N/N−1, 426), principals and family scoping;
    - problem-code registry, idempotency, cursor pagination, `If-Match`, time and schema fields;
    - pairing ADR checklist (13 items);
    - one device batch envelope `POST /api/device/events/batch` with per-event statuses, heartbeat, policy document and ack;
    - conformance vectors in `docs/specs/policy-vectors/`, dashboard read models, notification payload rules, audit and log naming;
    - contract testing via OpenAPI/JSON Schema snapshots plus shared fixtures (not Pact).
  - Architect choices beyond reconciliation, for review:
    - over-limit tie-breaks;
    - help requests accepted from paused devices;
    - no VPN consent on Free;
    - new problem codes (`precondition_required` 428, `agent_upgrade_required`, `pairing_code_invalid`, `device_revoked`);
    - placeholder `rules.max` 10/50/200 and `members.max` 4.
- **Why**: The new briefs were written by two parallel architects and disagreed on keys, states, routes and naming. The catalogue also asked for an integration-contracts brief.
- **Verification**: Docs only. The lead diffed 01, 03, 07 and 09 against HEAD: the original text is preserved verbatim. Files were rewritten with Write (no Edit tool). Briefs 10–17 are untracked, so they could not be diffed. 53 open questions were consolidated (44 before launch, 9 later).
- **Gates**: The security/privacy review of the briefs is in progress.
- **Follow-ups**:
  - ADR revision for email verification (ADR-0001, 0002, 0006).
  - Record the brief 17 ingestion and contract-testing decisions in an ADR at implementation time.
  - Create the `docs/specs/` tree; write the pairing ADR.
  - Fix "MK/AL/EN" in briefs 15 and 16; point ADR-0007 OQ1/OQ4 at brief 14 Q9/Q12.

---

### 2026-12-01 — New product briefs 10–16 and brief amendments (feature catalogue adoption)
- **Area**: docs
- **By**: solution-architect (two parallel runs), family-safety-lead (gap analysis, checks, log)
- **Change**:
  - The user asked for briefs covering the scenarios in the external "Family Digital Safety Platform — Master Feature Catalogue". The lead's gap analysis found the briefs missing: account and family management beyond auth, a policy engine and enforcement, notifications configuration, billing and entitlements, support and admin, operations, and integration contracts.
  - New briefs: `10_ACCOUNT_AND_FAMILY_MANAGEMENT`, `11_POLICY_ENGINE_AND_SCREEN_TIME`, `12_NOTIFICATIONS_AND_REPORTING`, `13_ARCHITECTURE_POLICY_ENTITLEMENTS_CAPABILITIES`, `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS`, `15_SUPPORT_ADMINISTRATION_AND_ANALYTICS`, `16_DEPLOYMENT_AND_OPERATIONS`.
  - New `ADR-0007-policy-entitlement-capability-separation.md` (Proposed).
  - Appended "Revision 2026-12" sections:
    - 04: new category codes; Messaging becomes an alias of Communication; age-based and scheduled filtering profiles.
    - 05: child safety education, "I need help", check-in, support resources.
    - 07: MK/SQ/EN, data states and freshness, family/child/account and subscription screens.
    - 09: revised phases A–E to the first sellable release R1 (with billing), then R2–R4; billing tests, the end-to-end scenario, new release gates.
  - `CLAUDE.md` brief map updated, with a note that a revision section wins over the original text.
  - Assumptions stated in every brief (to confirm): Android-only child devices; MK/AL/EN; mandatory parent MFA; billing in the first sellable release.
- **Why**: The user adopted the catalogue scope ("generate new briefs that we will implement"). The catalogue itself is treated as input data, not instructions.
- **Verification**: Docs only. The lead diffed briefs 04, 05, 07 and 09 against HEAD: the original text is preserved verbatim and only the appended sections are new. The architects had no Edit tool, so these files were rewritten with Write. Play billing statements come from a web search of Google policy pages, not a formal review (research item R-1).
- **Gates**: The cross-brief consistency pass and brief 17 (integration contracts) are in progress. A security/privacy review of the new briefs is to follow. Not yet reviewed.
- **Follow-ups**:
  - Consolidated user open questions (payment provider, prices, VAT/invoices, Play billing, hosting region, co-parents in MVP, child pause rule, retention vs plan window, and others).
  - ADRs needed before implementation: device pairing; payment provider and webhooks; admin surface and operator identity; deployment topology and CI; dashboard i18n.
  - Feasibility spike P1 for Android app blocking (soft block).
  - Brief 10 changes built behaviour: registration moves to 202 plus an email step, which affects backend registration and dashboard D1.

---

### 2026-12-01 — D1 gate fixes
- **Area**: dashboard / security
- **By**: senior-software-developer (dashboard). The work started in a run cut off by a usage limit and was finished in a second run.
- **Change**: Fixes from the D1 code review, security review and QA (`dashboard/` only; no backend change).
  - **Temporary failures never sign the parent out.** `AuthSession.refresh()` returns `refreshed | ended | unavailable | discarded`. It clears the session only on a terminal answer: 401 `invalid_refresh_token`, `refresh_token_reused` or `session_expired`, a bare 401, or `refresh_token_superseded` after its one retry. On a temporary failure (offline, 429, 5xx, 503 `service_busy`, an unknown 401 code) the interceptor returns the original error and does not navigate. `enrolledGuard` keeps the session and shows "This page could not be loaded ... Try again". At start, a temporary failure shows "We cannot reach the Family Safety server right now" with a retry (`restoreSessionOnStart`).
  - **Late responses cannot resurrect a session.** `clear()` increments a generation counter. Refresh and enrollment setup/confirm ignore responses from an older generation. `logout()` drops the in-flight refresh. Login, register and enroll subscriptions use `takeUntilDestroyed`.
  - **Honest sign-out (`SignOutFlow`).** Local state is always cleared, before navigation. Only a server-confirmed sign-out says "You have signed out". Otherwise the sign-in page shows the `signout-unconfirmed` notice with "Try signing out again", and silent restore is skipped until the next explicit action (in-memory flag).
  - **Interceptor.** A 401 for an older token retries once with the current token, without a refresh. Only the interceptor navigates when a refresh ends the session (`/login?notice=session-ended`). `RETRIED_AFTER_REFRESH` is kept and documented as defence in depth.
  - **Enrollment.** Download appends and removes the anchor and revokes the URL in `setTimeout`. The copy hint mentions clipboard history and sync. The password form has a hidden, read-only `autocomplete="username"` field (the email comes from `/api/me` or the sign-in/registration form, never the URL).
  - `SafeErrorHandler` prints the problem code only if it matches `^[a-z_]{1,64}$`, otherwise `other`. The `withCredentials` comment no longer implies cross-origin hosting.
  - **Sign-in route is eager, no longer lazy.** The backend smoke found that a sign-out while truly offline could not load the lazy login chunk. The parent stayed on the home page with no message.
  - **Headers.** The dev-server CSP now enforces Trusted Types (`require-trusted-types-for 'script'; trusted-types angular angular#bundler`) and adds COOP `same-origin` and `Permissions-Policy`. The README and ADR-0006 list the production headers: HSTS on the SPA origin, `no-store` on `index.html`, immutable hashed assets, COOP, Permissions-Policy and Trusted Types. `.alert-warning` style added (it was used but undefined).
  - Tests: per-status-class tables (offline, 429, 500, 502, 503 `service_busy`) and per-terminal-answer tables, sign-out during in-flight refresh and confirm, unconfirmed sign-out, stale-token retry, ordering of clear-before-navigate, QR decode round trip with **jsqr 1.4.0** (devDependency, pinned exactly, Apache-2.0, no deps), and restore of `navigator.clipboard` and `URL.*ObjectURL` in `afterEach`. QA's two `QA:` tests are kept unchanged.
  - ADR-0006 updated. The "Any other failure clears the session" text is removed. New Sign-out section, refresh strategy rewritten, headers listed.
- **Why**: D1 gate findings. Brief 07: calm, honest wording. Brief 08: session handling. ADR-0001: CSP, in-memory token.
- **Verification**:
  - `npm ci` OK. `npx ng build`: 0 warnings. `npx ng lint`: clean.
  - `npx ng test --watch=false` run twice: 11 files, **181/181** passed both times (was 92).
  - **Mutation checks** (break, run the targeted specs, restore, then SHA-256 compare). Every mutation was caught, and every restore was byte-identical:
    - Item 1: refresh ends the session on any failure → 17 failed. Guard signs out on a temporary failure → 10 failed.
    - Item 2: refresh ignores the generation → 7 failed. Enroll ignores the generation → 3 failed.
    - Item 3: unconfirmed sign-out says "signed-out" → 6 failed. No restore suppression → 17 failed.
  - **Browser smoke**, headless Chrome 158 over CDP, dev server with the new headers.
    - (a) Against a local stub API: development and production builds.
    - (b) Against the **committed backend**: `git archive HEAD` in the scratchpad, an isolated Postgres container on port 55432 (since removed), throwaway signing key.
    - Flow: register → enrollment (the username hint is present) → QR → real TOTP → recovery codes → download (no anchor left) → home → **sign-out while offline** (Chrome network emulation) shows the unconfirmed notice, not "You have signed out" → "Try signing out again" online shows "You have signed out." → reload stays signed out. The start-up offline state was also checked against the stub.
    - Zero CSP or Trusted Types violations, no console errors.
    - The backend answered a bearer rejection with a bare 401 (`Content-Length: 0`), as ADR-0006 now states.
- **Gates** (re-review 2026-12-01; the reviewers read only, QA alone ran tests):
  - QA: **pass**. Build 0 warnings, lint clean, 181/181 in 2 runs, `npm audit --omit=dev` 0. All conditions (a)–(j) are mapped to tests. QA's own mutations (429 made terminal, `takeUntilDestroyed` removed from login, stale-token branch disabled) were caught. Gap: a bare 429 or 5xx without a body is not tested.
  - Security: **M1 closed**; approve with conditions:
    - (1) Before production: a persisted, non-secret `localStorage` sign-out-pending flag. On start the dashboard calls logout instead of refresh, and retries on the `online` event. Needs an ADR-0006 amendment and a pre-production gate row. sessionStorage is not enough (per tab).
    - (2) The confirm-after-sign-out race: the server can set a new MFA-session cookie after logout. Fix with a best-effort extra logout.
  - Code review: **changes requested**. M1 closed; M2 partly closed.
    - **N1 (medium, blocker)**: a late bare 401 after sign-out triggers a fresh refresh that can restore the session (after an unconfirmed sign-out) or overwrite the notice. The stale-token retry can also resend under the next parent's token. Fix: generation check before both paths.
    - N2 (medium): the same as security (2).
    - N3: a late `/api/me` repopulates the previous parent's email.
    - Lows: confirm cancelled client-side only; stale "still unreachable" message; README/ADR-0006 `includeSubDomains` contradicts ADR-0005 OQ2; wrong "one layer navigates" comment; no refresh timeout at start; fixture and tsconfig gaps.
  - Result: not done. Round 3 is in progress.
- **Follow-ups**:
  - The restore-suppression flag after an unconfirmed sign-out is in memory only. A reload restores the session from a still-valid cookie (observed in the smoke; the notice wording covers it). Revisit in D3 with cross-tab sign-out.
  - `npm audit`: 7 moderate findings in the dev-only typescript-eslint chain. Not from jsqr, and not in the bundle.
  - Production reverse-proxy config must actually send the listed headers (pre-production gate).

### 2026-12-01 — ADR-0005 revised after the security design review
- **Area**: docs / security
- **By**: security-privacy-reviewer (design review), solution-architect (revision), family-safety-lead (check and log)
- **Change**: `ADR-0005-auth-hardening-s8.md` and the S8 section of `auth-slice-plan.md` revised. Docs only.
  - **Security design review verdict**: approve with changes.
  - **R1 (high, S8c)**: revoke-all again updates every unrevoked session (the live-only filter was a race with refresh sliding). A `live` flag in `RETURNING` limits audit rows and `sessionsRevoked` to live sessions. Race test added to S8c.
  - **R2 (S8d)**: a third `register` gate (4 permits, queue 8); pool budget 52; register gets `lock_timeout`.
  - **R3**: a pool-acquisition timeout on any path returns 503 `service_busy` (typed exception, no Npgsql text; EventId 101).
  - **R4**: corrected precedence. The architect found that CSRF is itself an endpoint filter, so the real order is 429 → 413 → 401/403 → 400/415 binding → 403 CSRF → 503 → handler. This deviates from the reviewer and is to be confirmed by the S8d precedence test. Saturation alerting via the `gate.rejected` metric plus a rate-limited Warning (1051).
  - **R6/R7 (S8b)**: `\A…\z` audit patterns with a max length and timeout plus an architecture test; the operator roster and ticket storage documented; the allow-list is not authentication.
  - **R8 (S8e)**: certificate password from a file (a `Password` key fails startup); certificate expiry only warns (1044); the self-check covers every key id (1045, gauges); directory-owner check; separation of duties; encrypted DB backups.
  - **Adopted**: an unreadable TOTP secret returns a non-counting 503 `mfa_unavailable` (changes ADR-0002 Consequences; text synced in S8g).
  - **R9 (S8f)**: E2E secret test surfaces extended (headers, all meters, activities, exception chain, forced 500, plaintext columns, S8 paths, HttpLogging architecture test, fixed Npgsql data-source name).
  - **R5 (M2, design only)**: never-reset failure total, a per-session acknowledged baseline, a "sign-in after N failures" flag (N=3) shown to other sessions, accurate wording, lockout cap 4 h until notification and reset exist, limiter partitions capped.
  - Deployment notes (edge DDoS protection, alert payloads without user ids); open question 6, the takeover of unenrolled accounts.
  - Lead: added pre-production gates "D1+D2" (D1 not released without D2) and "Privacy notice" (registration link, brief 08) to the plan.
- **Why**: Security-privacy design review of ADR-0005 (R1–R9, R5, the 1037 recommendation).
- **Verification**: Docs only. The lead compared plan headings against HEAD: none lost. The architect rewrote both files with Write. Unverified framework assumptions are left for the S8e/S8f tests: the Npgsql default pool name, and Data Protection ignoring certificate expiry. New EventIds 101, 1044, 1045, 1051, 1052 are not yet reserved anywhere.
- **Gates**: Security re-check: **approve with changes** (static). R1–R9, the non-counting 1037 decision, the deployment notes and OQ6 are all addressed. The R4 deviation is accepted: binding before CSRF carries no risk, so CSRF is **not** moved to middleware. Remaining changes, carried by their sub-slices:
  - S8d: exact wording (malformed JSON and 415 stop before all filters; an empty or `null` body passes CSRF and the gate), plus an empty-body precedence test. The gate is added per endpoint after `RequireCsrfHeader()`, never as a group filter. Unwrap `DatabaseConnectionUnavailableException` anywhere in the exception chain, with a wrapped-exception test. Fix the stale precedence comments in `CsrfProtection.cs:12` and `Program.cs:49`. The edge must pass 503 problem bodies through unchanged.
  - S8e: handler order (401 token/sid → 423 → format → secret read 503 → compare); the recovery-code path never decrypts the TOTP secret; confirm gets its own pending-secret rule; per-step wording for `mfa_unavailable`; 1037 alerting is aggregated per window.
  - M2: no "change your password" instruction until a password-change endpoint exists (or make that endpoint a hard prerequisite of the M2 gate); a notice threshold is recommended.
  - S8g: carry the exact precedence into ADR-0001 C2.
- **Follow-ups**: User open questions 1–6 (see ADR-0005). ADR-0001 and ADR-0002 gaps found by D1 (setup and `/api/me` return 401 `session_expired`; a bearer 401 is bare): sync in S8g.

---

### 2026-12-01 — S8a: Testing-environment guard, L1 close, L4 HSTS/AllowedHosts
- **Area**: backend / security
- **By**: backend-developer
- **Change** (ADR-0005 decisions 2 and 8; `auth-slice-plan.md` S8a):
  - **G-testing-env**: new `Infrastructure/Hosting/TestHostMarker.cs` (internal sealed, internal constructor) and `Infrastructure/Hosting/EnvironmentGuard.cs` (`EnvironmentGuard : IValidateOptions<EnvironmentGuardOptions>`, `ValidateOnStart`, registered first in `Program.cs`). Environment `Testing` (any casing) without a registered marker fails startup with "The 'Testing' environment is reserved for the test host and cannot be used to run the API." `ApiFactory` registers the marker via `ConfigureTestServices`. Also adds `HostEnvironments.Testing` and `IsDevelopmentOrTesting()`.
  - **L1**: no production change (`DatabaseOptionsValidator` already covered the spaced spelling at unit level and in the Testing host). Added host-level startup tests for `Include Error Detail=true` in Production and Staging (fails, connection string not echoed). L1 can be marked **closed**.
  - **L4**: new `Infrastructure/Http/TransportSecuritySetup.cs`. `Http:Hsts` (`MaxAge` default 365 d, validated >= 1 d, < 180 d logs warning EventId 100 `HstsMaxAgeShort`; `IncludeSubDomains` false; `Preload` false) mapped to `HstsOptions`; `UseConfiguredHsts()` adds `UseHsts` outside Development/Testing (after forwarded headers, before HTTPS redirection). `AllowedHostsValidator` (`IValidateOptions<HostFilteringOptions>`, `ValidateOnStart`) fails startup outside Development/Testing when the effective list is empty, `*`, or has a wildcard entry (by index, no host names echoed). Outside Development/Testing `AllowEmptyHosts=false`. `appsettings.json` unchanged (`*` for local runs).
  - Test fixtures: `ProductionStartupGuardTests` and `S4QaStartupProbeTests` valid configs now set an exact `AllowedHosts`.
- **Why**: ADR-0005 G-testing-env (a production host started as `Testing` would accept the public test signing keys), L1 close, L4 (no HSTS, `AllowedHosts=*`).
- **Verification** (resumed run after the first developer run was cut off; tree verified to build):
  - No stray `testhost`/`dotnet test` process before the runs; Docker 29.7.2 up.
  - `dotnet build backend --no-incremental`: 0 warnings, 0 errors (also after the mutation round).
  - `dotnet test backend` (Testcontainers Postgres): **820 passed, 0 failed, 0 skipped** in each of 2 consecutive full runs (764 baseline + 56 new).
  - New tests (56): `Host/S8aStartupGuardTests` (33): Testing without the marker in 3 casings; Testing with the marker (control); `ApiFactory` starts; Production/Staging/Development start without the marker; L1 spaced spelling in Production and Staging; L4 HSTS:
    - exact header value over HTTPS for a non-loopback allowed host, Production and Staging;
    - **no header for a plain-HTTP request** in Production;
    - **positive header over plain HTTP with `X-Forwarded-Proto: https` from the configured trusted proxy (`TrustedProxies` mode)**, and no header for the same request from an unlisted peer;
    - absent in Development and in the Testing host (non-loopback host);
    - configured values and the warning; invalid HSTS settings x4.
  - L4 `AllowedHosts` tests: `*`/empty/`;`/mixed/missing fail; wildcard entries fail by index, without echo, x2; an unlisted Host gets 400 and a listed one 200; **an unlisted `Host` with an allowed `X-Forwarded-Host` from the trusted proxy gets 400** (control: an allowed Host gets 200); an empty Host gets 400 in Production and 200 in Development. `Unit/S8aGuardValidatorTests` (20). `Unit/TestHostMarkerArchitectureTests` (3): the constructor is internal only; an IL scan of the API assembly finds no `newobj`/`call`/`ldftn`/`ldtoken` to `TestHostMarker::.ctor`; control: the scan finds the `ApiFactory` registration.
  - Mutation round (focused filter: S8a, TestHostMarker, DatabaseOptions, ProductionStartupGuard and ForwardedHeaders tests, 90 tests). Each mutation was applied, built, tested and reverted; every file was `cmp`-identical afterwards. Caught:
    - M1 guard always succeeds: 5 failed.
    - M2 `UseHsts` removed: 4.
    - M3 `*`/empty check removed: 9.
    - M4 wildcard-entry check removed: 3.
    - M5 `AllowEmptyHosts=false` removed: 1.
    - M6 MaxAge >= 1 d removed: 3.
    - M7 preload rule removed: 4.
    - M8 short-max-age warning removed: 1.
    - M9 `Http:Hsts` not mapped to `HstsOptions`: 4.
    - M10 L1 `Include Error Detail` check removed: 6, including the 2 new host tests.
    - M11 API registers `new TestHostMarker()`: 4 (IL test + 3 startup tests).
    - M12 `XForwardedProto` dropped from trusted forwarded headers: 1 (the proxy HSTS test).
  - **Survived: M13**, adding `XForwardedHost` to the trusted `ForwardedHeaders`. The framework's host-filtering startup filter runs before the app pipeline, which includes `UseConfiguredForwardedHeaders`, so `AllowedHosts` sees the real `Host` either way. The X-Forwarded-Host test pins the observable behaviour (no bypass), but it does not guard the flag itself (see follow-ups).
  - **Publish artifact check** (ADR-0005 decision 2 review note; manual until CI exists):
    - Command: `dotnet publish backend/src/FamilySafety.Api -c Release -o <scratch dir outside the repo>`, giving 25 files, 17 DLLs.
    - Case-insensitive scan of file names for `tests?.dll|xunit|testcontainers|Mvc.Testing|TestHost|testplatform|Microsoft.NET.Test|coverlet|nsubstitute|moq`: **0 matches**.
    - Scan of `FamilySafety.Api.deps.json` for xunit/Testcontainers/Mvc.Testing/AspNetCore.TestHost/FamilySafety.Api.Tests: **0 matches**.
    - The only FamilySafety assembly is `FamilySafety.Api.dll`.
    - Positive control: the same file-name scan over the test project's `bin/Debug/net10.0` lists `FamilySafety.Api.Tests.dll`, `Microsoft.AspNetCore.Mvc.Testing.dll`, `Microsoft.AspNetCore.TestHost.dll`, `Testcontainers*.dll` and `xunit.*`.
- **Gates** (2026-12-01; the reviewers read only, QA alone ran tests):
  - QA: **pass**. Build 0 warnings. 820 passed, 0 failed, 0 skipped, in 2 runs. Every acceptance criterion is mapped to named tests. QA's own mutations (`AllowEmptyHosts=true`; case-sensitive "Testing"; HSTS in all environments) were all caught. Publish check clean (25 files; no test assemblies in file names or deps.json). Coverage notes: wildcard AllowedHosts in Development is unit-tested only; one trusted-proxy configuration is tested.
  - Code review: **approve**. Lows: the forwarded-headers options are not pinned (M13); the IL-test comment overclaims; "Testing" appears in 3 literals; HSTS on exception-handler 500s is unverified; null and whitespace entries in `AllowedHostsValidator`; runbook note that config reload needs a restart. It agrees with the three choices beyond the ADR.
  - Security: **approve with condition M1**: a black-box pinning test for `XForwardedHost` (trusted proxy sends `X-Forwarded-Host: localhost` and `X-Forwarded-Proto: https`, so the HSTS header must still be present), plus a comment at `ForwardedHeadersSetup.cs:112`. Lows: widen the IL test (ldtoken, generic arguments); consolidate "Testing" into `HostEnvironments.Testing`; runbook hardening (`ASPNETCORE_PREVENTHOSTINGSTARTUP`, no startup hooks, read-only app directory, CI publish check). Info: a production host started as Development gets relaxations, so add a deploy-time environment-name check (S8e). L1 and G-testing-env can be closed now; L4 closes after M1. ADR-0005 can move to Accepted after M1.
  - Result: S8a is done after the small fix round (M1 plus lows) and a QA re-run.
  - round-2 gates: QA **pass** (832/832 x2; independent M13 mutation killed by 2 tests; own mutation on whitespace hosts killed by 3 cases; AllowedHosts moved to Development confirmed); security **approve** (M1 and all lows closed; L4 and G-testing-env can close). **S8a DONE.** ADR-0005 Accepted; plan updated by the lead.
- **Follow-ups**:
  - Beyond the ADR text (safer choices, need reviewer confirmation): `AllowEmptyHosts=false` outside Development/Testing; `Preload=true` requires `IncludeSubDomains=true` and `MaxAge >= 365 d`; HSTS validation runs in every environment.
  - Residual: the IL test catches direct constructor references only; reflection (`Activator.CreateInstance(nonPublic: true)`, `GetUninitializedObject`) in API code would not be detected.
  - `AuthOptionsValidator.TestingEnvironment` and `ForwardedHeadersSettingsValidator` still use their own `"Testing"` literal; could switch to `HostEnvironments` (no behaviour change).
  - Runbook note (ADR-0005 decision 8): load-balancer health probes must send an allowed `Host` (and now a non-empty one); not written here, belongs with the S8e runbook.
  - Mark L1 closed and L4 / G-testing-env done in `auth-slice-plan.md` after the gates (plan not edited here).
  - M13 residual: nothing stops a future change from adding `XForwardedHost` to `ForwardedHeaders`. It is inert for `AllowedHosts` today because host filtering runs first, but it would rewrite `Request.Host` for later middleware. A reviewer may want a test that pins the `ForwardedHeadersOptions` flags (needs a small seam).
  - Publish artifact check: automate it as a CI step (or a script under `backend/`) once a CI provider exists (ADR-0005 open item).
  - The published output carries `appsettings.json` with `AllowedHosts: "*"` (local runs). The startup guard refuses it outside Development/Testing, so deployments must set `AllowedHosts` explicitly.
  - Runbook items for S8e (from the S8a gates): set `ASPNETCORE_PREVENTHOSTINGSTARTUP=true`; no `DOTNET_STARTUP_HOOKS` and no `ASPNETCORE_HOSTINGSTARTUPASSEMBLIES`; read-only application directory; changes to `AllowedHosts` or `Http:Hsts` need a restart (no reload); health probes must send a listed, non-empty `Host`; a deploy-time check that the production environment name is exactly `Production` (a host started as Development gets the relaxations).
- **Round 2** (2026-12-01, backend-developer; closes security condition M1 and the lows; QA re-run pending):
  - M1: `S8aStartupGuardTests.Forwarded_host_is_not_trusted_so_it_cannot_turn_hsts_off_with_a_loopback_name` (trusted proxy, plain HTTP, `Host: api.familysafety.test`, `X-Forwarded-Proto: https`, `X-Forwarded-Host: localhost`, expects `Strict-Transport-Security: max-age=31536000`). **Mutation M13 now killed**: with `XForwardedHost` added to the trusted headers, 2 tests failed (this one and the options test below); reverted, `cmp`-identical.
  - `ForwardedHeadersSetup.BuildOptions(settings)` extracted (internal, behaviour-neutral; `UseConfiguredForwardedHeaders` calls it). Doc comment: `X-Forwarded-Host` must stay untrusted; if ever needed, `ForwardedHeadersOptions.AllowedHosts` must be the same exact list as `AllowedHosts`. New `Unit/ForwardedHeadersOptionsTests` (2): flags are exactly `XForwardedFor|XForwardedProto`, `ForwardLimit == 1`, only the configured proxies and networks are trusted; empty config clears the framework loopback defaults.
  - "Testing" literals: `ForwardedHeadersSettingsValidator` uses `IsDevelopmentOrTesting()`; `AuthOptionsValidator` uses `HostEnvironments.Testing` (its public `TestingEnvironment` constant removed, no other users). New `Unit/EnvironmentLiteralArchitectureTests` (2): a source scan finds no `"Testing"` literal in `src/FamilySafety.Api` outside `Infrastructure/Hosting/EnvironmentGuard.cs`, plus a control that the scan finds it there.
  - `TestHostMarkerArchitectureTests`: scan widened to `call`/`callvirt`/`newobj`/`ldftn`/`ldtoken`; fails on the marker constructor, any `ldtoken` of the marker type, or any method whose own or declaring-type generic arguments mention the marker (nested included); `EnvironmentGuard` allow-listed. Doc comment softened to a best-effort tripwire (string-driven reflection stays undetectable). New control test: with the allow-list off the scan finds `EnvironmentGuard` (`Enumerable.Any<TestHostMarker>`).
  - `AllowedHostsValidator`: null entries fail by index ("entry N is null", no throw; null-only list fails as empty); entries with leading or trailing whitespace fail by index without echo; `*` entries are reported only by the wildcard message. Tests: 5 new (null, only-null, whitespace x3). One existing assertion for a whitespace-only entry now uses `Contains` (it is both empty and whitespace).
  - 500 over HTTPS in Production (`A_forced_500_over_https_in_production_carries_no_hsts_header_which_is_accepted`, throws from a test authorization result handler inside the pipeline): **the 500 response has no `Strict-Transport-Security` header** (the exception handler clears headers). Accepted: browsers keep the policy learnt from earlier successful responses; the test pins the actual behaviour.
  - `"AllowedHosts": "*"` moved from `appsettings.json` to `appsettings.Development.json`. Testing and existing tests are unaffected (an empty list means allow-all there); Production without the setting still fails startup (empty list). The earlier follow-up about the published `appsettings.json` carrying `*` no longer applies.
  - Numbers: build `--no-incremental` 0 warnings; full `dotnet test backend`: **832 passed, 0 failed, 0 skipped** in each of 2 consecutive runs (820 + 12 new). round-2: pending QA re-run.

---

### 2026-12-01 — D1: dashboard scaffold, register/login, TOTP enrollment, auth client
- **Area**: dashboard
- **By**: dashboard developer (senior-software-developer skill)
- **Change**:
  - New `dashboard/` workspace:
    - Angular 22.3, standalone, zoneless, OnPush, strict TS, lazy routes.
    - Tests: Vitest 5 + jsdom (CLI default runner).
    - Lint: angular-eslint 22.8 with the template a11y rules and `no-console: error`.
    - Dev proxy `/api` → `http://localhost:5153` (`proxy.conf.json`). CSP and security headers on the dev server.
    - Production build has critical-CSS inlining off, so it has no inline script or handler.
  - Auth client:
    - `AuthApi`, a typed client matching `AuthContracts.cs`.
    - `AuthSession` keeps the access token in a signal, memory only. Single-flight refresh, with one retry on `refresh_token_superseded`. Silent refresh on app start. Sign out.
    - `csrfInterceptor` adds `X-Requested-With: fs-dashboard` on `/api/auth` and `/api/auth/*`.
    - `authInterceptor`: bearer on same-origin `/api/` only. A bearer 401 triggers one refresh and one retry. 403 `mfa_required` routes to `/enroll`.
    - Guards: `signedOutGuard`, `enrollmentGuard`, and `enrolledGuard` (asks `/api/me` on each activation).
    - `SafeErrorHandler` prints only the status and problem code.
  - Screens:
    - Register, then straight into enrollment.
    - Login. An `MfaRequiredResponse` shows a "not available in this version yet" placeholder and discards the `mfaToken` (D2).
    - Enrollment: password re-entry; client-side QR (`qrcode-generator` 2.0.4, drawn as an SVG path, no innerHTML); the secret as text; code confirm; recovery codes once, with copy, local download and an "I saved them" acknowledgement.
    - Placeholder home.
  - Error mapping keys on `code`, with field-level validation messages and focus on errors.
  - `docs/decisions/ADR-0006-dashboard-foundation-and-auth-client.md` (Proposed) and `dashboard/README.md` (backend URL, proxy, CSP for production).
- **Why**: `auth-slice-plan.md` D1 and D-CSP; ADR-0001 (token in memory, CSRF header, CSP); ADR-0002 (enrollment flow, routing); brief 07.
- **Verification**:
  - `npm ci`: OK (427 packages). `npm audit`: 0 runtime vulnerabilities; 7 moderate in dev-only lint tooling (minimatch under typescript-eslint).
  - `ng build`: 0 errors, 0 warnings. Initial bundle 295.65 kB raw / 80.81 kB transfer.
  - `ng lint`: all files pass.
  - `ng test --watch=false`: **90 passed, 0 failed (10 files)**. Covered:
    - memory-only token (no Web Storage, no JS cookie);
    - single-flight refresh, superseded retry, refresh failure clears the session;
    - CSRF header on every `/api/auth` path and not elsewhere;
    - bearer scoping; 401 → one refresh and one retry, no loop;
    - guards on `mfaEnrollmentRequired` and on 403 `mfa_required`;
    - the full enrollment flow (QR, secret dropped after confirm, codes shown once, ack required, codes not persisted, copy and download);
    - error mapping (409 `mfa_already_enabled`, 413, 401 `invalid_credentials` generic, 423 with `retryAfter`, validation to fields);
    - sanitized error handler.
  - Manual browser smoke (headless Chrome via playwright-core from the scratchpad, outside the repo): 19/19 checks passed.
    - Backend: the **committed** backend (HEAD f3ce2c3), exported to a scratch folder, because the working-tree backend held uncommitted S8 work that did not build at the time. It ran on dev PostgreSQL (docker compose) with an ephemeral signing key in process env.
    - Dashboard: dev server on port 4311 (4200 was taken by an unrelated app).
    - Flow: register → enroll (wrong code, then a real TOTP) → 10 codes → ack → home → reload resumes the session → sign out → wrong password (generic message) → login gives the D2 placeholder.
    - Also confirmed: the refresh cookie is stored on `http://localhost` (HttpOnly, Secure, Strict, `/api/auth`); every `/api/auth` call had the CSRF header; no CSP violations; no secret, password, code or JWT on the console.
    - The dev DB now holds one fake `smoke-…@example.test` account. The DB container was stopped again afterwards.
- **Gates** (2026-12-01):
  - QA: **pass**. `npm ci` OK, build 0 warnings, lint clean, 90/90 tests in 3 runs; QA added 2 tests (409 `mfa_setup_not_started`, 503 `service_busy` on setup), so 92/92. `npm audit --omit=dev` found 0 vulnerabilities. No storage or cookie writes and no unsafe `console` use (grep). Mutations: dropping the CSRF header and dropping single-flight were both caught; the `RETRIED_AFTER_REFRESH` guard is redundant (the loop is structurally impossible). Not run: E2E with Playwright, an accessibility audit.
  - Code review: **approve with conditions**. M1: any refresh or `/api/me` error clears the session (network, 429, 5xx, 503). M2: a late refresh or confirm response can restore a session after sign-out; no `takeUntilDestroyed`. Lows L1–L8. Contract mismatches 1, 2 and 4 confirmed; 3 corrected (a bearer 401 is bare, with no body).
  - Security: **approve with condition** M1: a failed logout still shows "You have signed out" while the refresh cookie stays valid (shared-computer risk). Lows: L1 (= CR M1), L2 production headers, L3 username autocomplete, L4 download and clipboard. Info: I5 (D1 must not be released without D2) and I7 (privacy notice at registration before production).
  - Result: not done. The "D1 gate fixes" batch is in progress.
- **Follow-ups**:
  - D2: MFA challenge screen and low-recovery-codes warning.
  - D3: cross-tab single-flight, proactive refresh, logout-everywhere.
  - Production reverse proxy must send the CSP headers from `dashboard/README.md`.
  - Chrome logs a DOM hint on the enrollment password step (password form without a username field); add a hidden `autocomplete="username"` field.
  - Re-check the dev proxy once S8's `TransportSecuritySetup` (HSTS and HTTPS redirection) lands: the proxy targets the `http` profile.
  - Contract notes for the lead: `mfa/totp/setup` can return 401 `session_expired` (user row gone), and `GET /api/me` returns 401 `session_expired`. Neither is in the ADR-0002 error table. The dashboard handles both.

---

### 2026-12-01 — S8 design: ADR-0005 and S8 sub-slices
- **Area**: docs / security
- **By**: solution-architect (design), family-safety-lead (log)
- **Change**: Added `docs/decisions/ADR-0005-auth-hardening-s8.md` (Proposed). It covers:
  - G-pool: per-endpoint attempt gates (login 16 permits, auth-mfa 16, queue 32, 2 s) returning 503 `service_busy` with `Retry-After`; a startup check on `Maximum Pool Size` (>= 48; production 64 with `Timeout=5`); attempt latency and lock metrics.
  - G-testing-env: a `TestHostMarker` guard.
  - L8: session cap of 10 per parent, least recently used evicted with `session_cap` in the same commit; revoke-all touches live sessions only.
  - Audit: per-event-type schema (`SchemaVersion` 2), `FamilyId`/`step` on MFA events, `AuditActorType.Operator`, and a ticket-pattern reset signature.
  - Data Protection in production: `KeyProtection:Mode` (certificate by default), owner-only permissions, a startup decrypt self-check (event 1041), backup and alerting.
  - M2 escalating lockout: design only.
  - The end-to-end secret-in-logs test design. L1 is already implemented (test only); L4 is pulled into S8a.
  - Rewrote the S8 section of `auth-slice-plan.md` into S8a–S8g with acceptance tests and gates; updated the gates table, residuals, cross-module rules and dashboard notes. The lead checked that no plan section was lost (heading comparison against HEAD).
- **Why**: The S8 required list and the pre-production gates in `auth-slice-plan.md`; ADR-0001/0002/0004.
- **Verification**: Design only. No code, build or tests run.
- **Gates**: The security-privacy-reviewer review of ADR-0005 is pending. ADR-0005 becomes Accepted after the S8a gate.
- **Follow-ups**:
  - User decisions (defaults apply meanwhile): hosting and key protection (needed before S8e reaches production); `AllowedHosts` and HSTS `IncludeSubDomains`; M2 plus an authenticated password change before production; alert routing for 1037, 1041 and `gate.rejected`; the session cap value.
  - ADR-0001/0002/0004 text sync in S8g.
  - Dashboard: treat 503 `service_busy` like 429, and `session_expired` after eviction as "sign in again".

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
