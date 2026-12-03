# ADR-0004: Persistence conventions, Family entity and family scoping, Audit module contract

- Status: **Accepted** (2026-11-27), with conditions: IP address and user-agent storage stays off until the brief 08 legal review clears it, and the retention job plus the M7, M8, L1, L2, and L3 items are pre-production gates.
- Date: 2026-11-27 (proposed), 2026-11-27 (accepted; S1/S2 implemented), 2026-11-27 (security re-review text fixes), 2026-12-01 (S6/S7 reviews: `operator` actor type, per-key allow-list entries, `FamilyId`/`step` on MFA events)
- Deciders: solution-architect, user (client info default off; retention periods), security-privacy-reviewer
- Related: brief 06 (modular monolith, core entities Parent / AuditEvent, audit logs, retention), brief 07 (privacy and audit: access history), brief 08 (RBAC, audit trail, retention, export/deletion, legal review), CLAUDE.md rules 5–6, ADR-0001, ADR-0002; `docs/decisions/auth-slice-plan.md`

## Context

This is the first slice that creates tables, so conventions decided now will be copied by every module. Later modules (Devices, Activity, Policies, Alerts) must scope every query to a family. Brief 06 lists `AuditEvent` as a core entity, and the auth slice is the first producer of audit events.

## Decision

### DbContext and Identity
- One `AppDbContext`, which is `IdentityUserContext<ParentUser, Guid>`. No roles tables. It applies `IEntityTypeConfiguration<>` classes from each module folder (`ApplyConfigurationsFromAssembly`).
- First migration: `InitialIdentityAndAudit` (generated in S1). Migrations live in `Infrastructure/Persistence/Migrations`.
- Do **not** enable `EnableRetryOnFailure` yet. If it is enabled later, every explicit transaction must be wrapped in `CreateExecutionStrategy().ExecuteAsync`.

### Conventions (all modules)
- **Postgres schema per module**: `identity`, `audit`, later `devices`, `activity`, and so on. Identity tables are renamed into `identity` with snake_case names (`identity.users`, `identity.user_claims`, `identity.user_logins`, `identity.user_tokens`), configured in `Modules/Identity/Persistence/`. Column naming stays EF default (PascalCase, quoted).
- **IDs**: `Guid` generated in the app with `Guid.CreateVersion7()` (time-ordered, index-friendly, safe for client-generated idempotency keys later).
- **Time**: `DateTimeOffset` in UTC only, from the injected `TimeProvider` (`timestamptz`). Never `DateTime.Now`. Timezones are a display concern, except for child events, which store their own timezone per CLAUDE.md rule 5.
- **Module boundaries**: a module only reads and writes its own tables. Cross-module access goes through a public interface in the owning module (for example `ICurrentParent`, `IAuditLog`). No navigation properties across modules. Foreign keys inside a module are normal. Foreign keys from a later module to `identity.families(Id)` are allowed for integrity. Audit rows have **no** foreign keys, because they must outlive the subjects they describe until retention removes them.

### Identity module entities (`Modules/Identity/Domain`, configured in `Modules/Identity/Persistence`)

| Entity / table | Key columns | Indexes / constraints |
|---|---|---|
| `ParentUser` / `identity.users` | Identity columns + `CreatedAt`, TOTP columns (ADR-0002) | unique `NormalizedEmail`; unique `NormalizedUserName` (Identity default) |
| `Family` / `identity.families` | `Id`, `CreatedAt`, `Name` (nullable, max 100; not collected in Phase 1) | PK |
| `FamilyMembership` / `identity.family_memberships` | `FamilyId`, `UserId`, `Role` (`Owner` now; `CoParent` reserved), `CreatedAt` | PK (`FamilyId`,`UserId`); **unique `UserId`** in Phase 1 (one family per parent; drop it when multi-family is needed) |
| `AuthSession` / `identity.auth_sessions` | see ADR-0001 | index (`UserId`, `RevokedAt`); index `AbsoluteExpiresAt` (cleanup) |
| `RefreshToken` / `identity.refresh_tokens` | see ADR-0001 | unique `TokenHash`; index `SessionId`; FK → session, cascade delete |
| `MfaChallenge` / `identity.mfa_challenges` | see ADR-0002 | unique `TokenHash`; index `ExpiresAt` |
| `RecoveryCode` / `identity.recovery_codes` | see ADR-0002 | unique (`UserId`,`CodeHash`) |

The review and the user decisions need **no schema change**: new revocation reasons are string values, and the pre-enrollment lifetime only changes `AbsoluteExpiresAt`.

Registration creates `ParentUser` + `Family` + `FamilyMembership(Owner)` + pre-enrollment `AuthSession` + `RefreshToken` + audit event in **one transaction** (`BeginTransactionAsync` on the scoped `AppDbContext`, which the Identity user store shares).

Emails are personal data: they are stored once, in `identity.users`, and not copied into other tables or audit data.

### Family scoping (contract for later modules)
- The family scope comes **only** from `ICurrentParent.FamilyId` (the `fid` claim). It is never taken from a route, query, or body. Route IDs of child resources are looked up **within** the family, and a resource that exists in another family returns 404 (not 403), so no existence leak.
- Role-based checks use `ICurrentParent.FamilyRole` (the `family_role` claim). Phase 1 has only `Owner`.
- **Role mapping (normative)**: the `family_role` claim values map explicitly to `FamilyMembership.Role`: `owner` ↔ `Owner`, `co_parent` ↔ `CoParent` (ADR-0001). The stored role and the claim are never converted by name or case-insensitive parsing. `ICurrentParent` fails closed on an unknown or missing value (it throws, never defaults to a role), and token validation already rejects such tokens with 401. Adding a role means adding it to both sides of the mapping and its tests.
- Every future child-data entity carries `FamilyId` (non-null, indexed first in composite indexes).
- A global EF query filter for `IFamilyOwned` is **deferred** to the Devices ADR. Decide it there, with the device principal in view (a device token is family-scoped too).
- **Membership changes (reconciled with ADR-0001 H2)**: the access token is a 10-minute snapshot of `fid` and `family_role`. Every refresh re-reads the membership from the database. If the membership is gone or points to a different family, the refresh is rejected and the session revoked (`membership_changed`). If the role changed, the next access token carries the new role. So a removed or demoted parent keeps the old scope for at most one access-token lifetime (10 min) and never past the next refresh. If a later feature needs immediate effect (for example removing a co-parent), it must revoke that parent's sessions in the same transaction and accept the 10-minute access-token tail, or add the revoked-session check from ADR-0001.

### Audit module (`Modules/Audit`)
- Public contract: `IAuditLog.Record(AuditEntry entry)`. It adds the event to the current `AppDbContext` unit of work, so the event commits atomically with the state change. For outcomes that have no state change (failed login, superseded refresh), `RecordAndSaveAsync` saves immediately.
- `AuditEvent` / `audit.audit_events`: `Id` (Guid v7), `OccurredAt`, `EventType` (dotted string, max 100), `Severity` (`info`|`warning`), `Outcome` (`success`|`failure`), `ActorType` (`parent`|`anonymous`|`system`|`operator`), `ActorUserId?`, `FamilyId?`, `SessionId?`, `IpAddress?`, `UserAgent?` (max 256), `Data` (`jsonb`, small allow-listed fields such as `reason`, `attemptsRemaining`; never secrets, emails, or codes), `SchemaVersion` (int, starts at 1).
- Indexes: (`FamilyId`, `OccurredAt` desc), (`ActorUserId`, `OccurredAt` desc), (`EventType`, `OccurredAt` desc).
- Append-only: there is no update or delete API. Deletion happens only through the retention job.
- **`ActorType = operator` (S6/S7 review, approved)**: a named support operator running an out-of-band administrative action (first user: manual MFA reset, ADR-0002), as opposed to `system` (the application acting on its own, for example a retention job). The operator is identified by the **allow-listed `Data` key `operatorId`**: an opaque identifier taken from the configured operator list (not a person's name, not an email, not a free-text field). `ActorUserId` is the **subject** account (consistent with the anonymous-event rule in ADR-0001), never the operator. Brief 07 access history renders `operator` events as "support action on your account", with no operator identifier shown to the parent. The `ActorType` column is a string, but its check constraint `ck_audit_events_actor_type` lists the values, so S8b replaced it in the migration `AuditActorTypeOperator`.
- **`FamilyId` and `step` on MFA events**: every `auth.mfa.*` event, and `auth.lockout.started` raised by an MFA step, carries `FamilyId` (resolved from the subject's membership) and `Data.step` (`login_mfa` | `setup` | `confirm` | `regenerate` | `reset`). Brief 07's access history reads by (`FamilyId`, `OccurredAt`); without `FamilyId` the MFA failures of a family would not appear. **Implemented in S8b** (ADR-0005 decision 4): every event type has a registered schema (`IdentityAuditSchemas`), `SchemaVersion` is 2 for new rows (v1 rows have no `step`: "step unknown"), and the setup password failure (`auth.login.failed`, step `setup`) also carries `FamilyId`.
- **Note N-3 (security review, S8b):** password-login `auth.login.failed` (step `login`) is **account-scoped**: it carries `ActorUserId` but no `FamilyId` (`unknown_account` has no user at all). Brief 07 resolves the family at query time through the membership. Reason: no extra query under the row lock for the most frequent failure. `auth.lockout.started` started by a password login does carry `FamilyId`. Revisit if brief 07 needs per-family password-failure history without the join (ADR-0005 "What would change these decisions").

### Client information (user decision, final until legal review)
- `Audit:RecordClientInfo` controls IP address and user-agent storage in **both** `audit.audit_events` and `identity.auth_sessions`. **Default: `false`.** With it off, both columns are written as null. The switch stays so the brief 07 "access history" can be enabled once the brief 08 legal review clears it. The code already defaults to `false` (`AuditOptions.RecordClientInfo` and `appsettings.json`; fixed in the S0–S3 review fixes). The session-side write (S4) must honour the same switch.
- When enabled, the IP comes from the single client-address resolver (ADR-0001 M1), never from a raw header. M7 (below) adds IP truncation before it may be enabled in production.

### Retention schedule (user decision)

| Data | Retention |
|---|---|
| `audit.audit_events` | 12 months from `OccurredAt` |
| `identity.auth_sessions` (and their refresh tokens, by cascade) | deleted 30 days after expiry (idle or absolute) or revocation, whichever is first |
| `identity.mfa_challenges` | deleted 7 days after expiry or consumption |
| consumed `identity.refresh_tokens` of live sessions | deleted 7 days after `ConsumedAt` |

The **retention job** (a hosted background service, batched deletes by indexed timestamp, idempotent, safe to rerun, logs counts only) is a **pre-production gate**. It runs under its own DB role (see L3).

### Pre-production gates
- **Retention job** implementing the schedule above, with tests on boundary timestamps (FakeTimeProvider).
- **M7**: PIA and data-flow entries for every identity and audit field (brief 08 acceptance criteria). If client info is enabled, store IPs truncated (IPv4 /24, IPv6 /48) unless the legal review justifies the full address.
- **M8**: a separate ADR for account and family deletion and data export (brief 08 "configurable retention, export, and deletion"), including what happens to audit rows of a deleted account. Also a consent/terms-version record: the accepted terms/privacy-notice version and timestamp stored at registration. This needs a new column or table, so plan it as an additive migration.
- **L1**: a startup guard that refuses to start outside Development when the connection string sets Npgsql `Include Error Detail=true` (it would put emails from unique violations into exceptions and logs).
- **L2**: per-key value allow-lists for audit `Data` (for example `reason` only from the enumerated reason codes, `attemptsRemaining` only a small integer), on top of today's key allow-list and code-like value rule. **Per event type where the key means something different:**
  - `auth.mfa.reset`: `reason` = a **ticket id only**, fixed pattern (for example `[A-Z]{2,6}-[0-9]{1,8}`); `operatorId` = an opaque id from the configured operator list; no other keys. No names, no emails, no free text.
  - `auth.mfa.*` and `auth.lockout.started` from MFA steps: `step` from the fixed set above.
  - Other events keep the shared enumerated-reason rule.
  An allow-list that is global per key would either reject the ticket id or let free text through `reason` for every event, so the check is keyed by (`EventType`, key).
- **L3**: the application DB role has `INSERT` and `SELECT` only on `audit.audit_events` (no `UPDATE`/`DELETE`). The retention job uses a separate role that has `DELETE` on that table. Migrations run under a third, owner role.
- **MFA audit shape**: `FamilyId` and `Data.step` on every MFA audit event (above), with a test per event type.

## Consequences
- The schema-per-module layout makes ownership visible and keeps the option of later extraction, at the cost of more verbose EF configuration.
- One family per parent is a Phase 1 simplification, enforced by a unique index that can be dropped later without data migration.
- Audit writes share the request transaction, so a failed state change never leaves a "success" audit record.
- With client info off, the brief 07 access history can show event types and times but not device or location hints until the legal review clears it.
- Three DB roles (app, retention, migration) add deployment configuration.
- Operator-run actions are attributable (`operator` + `operatorId`) without exposing the operator to the parent, and the ticket-only `reason` keeps personal data out of audit rows.

## Alternatives
- A separate DbContext per module: cleaner isolation, but cross-module transactions (state + audit) get harder. Rejected for now.
- A `FamilyId` column directly on `ParentUser`: simpler, but it blocks co-parents. A membership table costs one join.
- Audit through domain events plus an outbox: unnecessary until audit is consumed asynchronously.
- Storing client info by default (the original proposal): rejected by the user until the legal review.
- Recording the operator as `ActorType = system` with the operator in a free-text `reason`: rejected (unaccountable, and free text invites personal data).
- Recording the operator in `ActorUserId`: rejected (it would break "ActorUserId is the subject account" and brief 07 rendering).

## What would change this decision
Co-parent / multi-family support (drop the unique `UserId`, add family selection to tokens), audit volume that needs its own store, a legal review outcome that changes retention or client-info storage, or operator actions moving to an authenticated admin UI (then operators become real principals and `operatorId` maps to them).

**Blocking precondition for dropping the unique `UserId` index on `FamilyMembership` (S8b final round, LOW-B).** Several code paths read the account's membership with `SingleOrDefaultAsync`, which throws on a second row. Before the index is dropped, replace each with a multi-row-safe read, or drop the family from the event that needs it: `Mfa/MfaAudit.cs` `FamilyIdOfAsync`, `Sessions/SessionRevocation.cs` (revoke-all), `Login/ParentLogin.cs`, `Login/ParentMfaLogin.cs`, `Mfa/MfaReset.cs`. Add a test that inserts two membership rows for one user by SQL and drives login, `login/mfa`, logout-all and the lockout paths. Without this, the first co-parent or multi-family account turns every login and security write into a 500 (a fail-closed outcome, but a total outage for that account).

## Review log
- 2026-11-27: Proposed by solution-architect. S1 (identity model, first migration) and S2 (Audit module) implemented.
- 2026-11-27: User decisions: `Audit:RecordClientInfo` defaults to false for both audit rows and sessions until the brief 08 legal review clears it; retention 12 months audit, sessions 30 days, challenges and consumed refresh tokens 7 days; retention job as a pre-production gate.
- 2026-11-27: security-privacy-reviewer findings incorporated: H2 reconciled (membership re-read on refresh replaces "next access token"); `family_role` added to the scoping contract; pre-production gates M7, M8, L1, L2, L3 recorded. Status set to Accepted.
- 2026-11-27: Security re-review text fixes. X3: removed the stale note that the code defaults `Audit:RecordClientInfo` to true (it defaults to false). (b): explicit `family_role` ↔ `FamilyMembership.Role` mapping that fails closed on unknown values.
- 2026-12-01: S6/S7 reviews. `ActorType = operator` and allow-listed `Data.operatorId` approved for operator-run actions (manual MFA reset); L2 allow-lists keyed by (`EventType`, key) with a ticket-id-only `reason` for `auth.mfa.reset`; `FamilyId` and `Data.step` required on MFA audit events (brief 07 access history).
- 2026-12-03: S8b. N-3 note (password-login `auth.login.failed` is account-scoped); `FamilyId`/`step` on MFA events implemented with schema v2; the `operator` actor needed the `AuditActorTypeOperator` migration (check constraint), correcting the earlier "no migration" note.
