# Policy, Entitlements, and Device Capabilities -- Architecture Brief

## Assumptions (confirm)

-   Child devices are Android only, without Device Owner.
-   Languages: Macedonian (mk), Albanian (sq), English (en) for every
    status text shown to parents and children.
-   Parent TOTP MFA stays mandatory.
-   Billing is part of the first sellable release. Plans, prices,
    subscription states, grace periods, and the plan → entitlement
    matrix are defined in
    `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`. This brief
    defines only the **entitlement interface** other modules use and how
    it interacts with policy and device capability.
-   One modular-monolith backend (brief 06, ADR-0004): modules talk
    through public interfaces, one `AppDbContext`, no message broker.

## Purpose and scope

Catalogue section 19 makes this decision mandatory before feature work:
three systems must stay separate and cooperate.

| System | Question it answers | Owner module | Source of truth |
|---|---|---|---|
| **Policy engine** | What does the parent want this child's devices to do? | `Policies` | parent rules (brief 11) |
| **Entitlement engine** | What has this family bought (features, limits)? | `Entitlements` (billing brief 14 sets values) | subscription state (brief 14) |
| **Capability / health layer** | What can this particular device measure and enforce right now? | `Devices` | device reports (brief 01) |

The dashboard always shows the **actual** enforcement status that
results from all three, never only what the parent configured.

Decision record: ADR-0007.

## Functional requirements

### 1. Separation rules (normative)

1.  No module other than `Entitlements` reads plan codes, prices, or
    subscription states. Feature code asks **feature keys** and
    **limit keys** only. An architecture test forbids references to plan
    identifiers outside `Entitlements` and `Billing`.
2.  The policy engine never stores entitlement results in rules. A rule
    is what the parent wants; entitlement only decides whether it is
    *active* (`suspended_by_plan` otherwise).
3.  The capability layer never changes rules or entitlements. It
    reports facts; the server derives states.
4.  The Android agent receives **no plan information**. It receives a
    compiled document containing only entitled rules and an entitled
    `collection` section. The device never enforces entitlements.
5.  Entitlements are enforced on the backend on every write and read
    that depends on them (catalogue 11.7), never only in Angular.

### 2. Entitlement interface (contract owned here, values in brief 14)

`IEntitlements` (public interface of the `Entitlements` module):

-   `GetAsync(familyId) → EntitlementSet { Version, Features:
    {key → bool}, Limits: {key → int}, State: active | grace | restricted,
    EffectiveAt, NextChangeAt? }`. `State` is a coarse, plan-agnostic
    view (brief 14 FR-2a is the single mapping of its lifecycle states
    onto it). The set carries no plan code.
-   `CheckFeatureAsync(familyId, featureKey) → Allowed | Denied(reason)`.
-   `CheckLimitAsync(familyId, limitKey, requestedTotal) → Allowed |
    Denied(limit, current, max)`.
-   Change propagation: when a family's entitlements change, the
    `Entitlements` module calls every registered
    `IEntitlementChangeHandler.OnChangedAsync(familyId, version)` **in
    the same transaction**. Handlers only mark work (e.g. Policies sets
    `NeedsCompile` for the family's devices; Reporting records the new
    history window). No handler does slow work inline.
-   Recalculation is triggered by `Billing` (brief 14 FR-6) in the same
    transaction as the subscription change; only `Entitlements` writes
    the snapshot and the plan → key values (`PlanFeature`).

Keys: the **canonical key table is brief 14 FR-1a** (kinds, values per
plan, consuming modules, never-gated features). Summary of the keys in
use:

| Key | Kind | Used by |
|---|---|---|
| `children.max` | limit | Children (add child) |
| `devices.max` | limit | Devices (pairing, reassignment) |
| `members.max` | limit | Identity (invitations) |
| `rules.max` | limit | Policies (create rule) |
| `rules.screen_time.basic` / `.advanced` | feature | Policies (rule types and options) |
| `rules.web_filtering.basic` / `.advanced` | feature | Policies |
| `collection.web_activity` | feature | Policies (`collection` section), Reporting |
| `history.days` | limit | Reporting, Alerts (read window) |
| `alerts.advanced` | feature | Alerts |
| `reports.advanced`, `reports.export` | feature | Reporting |
| `support.priority` | feature | Support |

Mapping of rule types and options to feature keys is a table in the
`Policies` module (one place), reviewed with brief 14; the proposal is
in brief 11 ("Rule types and entitlement keys"). Alert and report types
are mapped in brief 12 ("Entitlement mapping").

### 3. Capability report (device → backend)

Sent with every heartbeat (at most every 15 min) and immediately on
change. Fields (minimum needed, brief 08): `agentVersion`, `sdkInt`,
`manufacturer`, `model`, permissions `{usageAccess, vpnConsent,
notifications, overlay, batteryOptimizationIgnored}`, `vpn {active,
alwaysOn?, lockdown?, otherVpnActive?}`, `privateDnsMode?`
(`off|opportunistic|strict|unknown`), `monitoringPaused`,
`mechanisms {appBlock, webFilter, budgets}` each `enforce |
notify_only | unavailable` (brief 11 spike P1 result per device class),
`clockVerified`, `policyVersion`, plus `clientEventId`, `eventTime`,
`timeZone`, `schemaVersion`. The server stores received time. Envelope
and transport: brief 17.

Derived **device health** (catalogue 2.4), computed server-side:
`active`, `partially_active`, `paused`, `inactive_by_plan`,
`permissions_missing`, `vpn_disconnected`, `sync_delayed`, `offline`,
`unsupported`, `not_functioning`. Each state lists its causes and the
measurement gaps it creates (rule 3: a gap is never zero usage).
`paused` is a pause on the device (who may pause is open: brief 01 open
question 2026-12, brief 11 open question 1); `inactive_by_plan` is the
over-limit pause decided by brief 14 FR-9.

### 4. Effective enforcement status (per rule × device)

Computed in a read model owned by `Policies` from (a) the rule, (b) the
entitlement set, (c) policy delivery and ack (brief 11), (d) the latest
capability report. First matching state wins:

| # | State | Condition | Parent text (gist) |
|---|---|---|---|
| 1 | `disabled` | parent disabled the rule | "Off" |
| 2 | `suspended_by_plan` | rule needs a feature the family no longer has, or the device is `inactive_by_plan` | "Not active on your current plan" |
| 3 | `scheduled` / `expired` | outside start/end dates | "Starts …" / "Ended …" |
| 4 | `not_delivered` | device has not acked the version containing this rule revision (`pending`, `stale`, `device_offline` from brief 11) | "Waiting for <device> (last seen …)" |
| 5 | `failed` | ack `failed` with reason | "Couldn't apply: <reason>" |
| 6 | `not_supported` | ack `not_supported` (mechanism `unavailable`, old agent) | "Not supported on this device" |
| 7 | `needs_permission` | ack or **current** capability shows a missing permission the rule needs | "Needs <permission> on <device>" |
| 8 | `interrupted` | was applied, but the current capability report shows the mechanism off (VPN disconnected, monitoring paused) | "Interrupted since … (<cause>)" |
| 9 | `notify_only` | applied in `notify_only` mode | "Warnings only on this device; can't block" |
| 10 | `applied` | applied in `enforce` mode, capability consistent | "Active" |

Rows 7 and 8 use the **latest** capability report, so a rule acked
`applied` yesterday shows `interrupted` today if the VPN was turned off.

### 5. Collection gating

The compiled document's `collection` section (brief 11) states what the
device may collect: `usage: on`, `domains: on|off`,
`notificationCounts: off` (brief 05 optional), derived from
entitlements **and** parent settings **and** the permissions granted.
A family without `collection.web_activity` gets `domains: off`: the
device does not collect domain metadata at all (data minimisation),
while DNS filtering, if entitled, still runs without retaining
observations. The Free plan has no `collection.web_activity` (brief 14
FR-1a), so Free families never collect domain metadata (brief 03
revision). A device that is `inactive_by_plan` gets every collection
type `off`. The same applies to a paused device and to every device of a
family whose deletion is scheduled (brief 10 privacy review); with every
collection type off the agent stops the VPN and collection services,
while heartbeat and help requests keep working (brief 11).

## User scenarios

-   A Premium parent adds a website block; the dashboard shows "Waiting
    for Ana's phone", then "Active" a minute later.
-   The child turns the VPN off; within one heartbeat the rule shows
    "Interrupted since 16:05 (VPN off)" and a health alert fires
    (brief 12).
-   A Samsung model where blocking failed in spike P1 shows the app
    block as "Warnings only on this device".
-   The subscription ends after the grace period; advanced rules show
    "Not active on your current plan"; nothing is deleted; on upgrade
    they become active again without edits.
-   A Free family never collects domain activity; the Websites screen
    explains that the feature is not part of the plan, and no data
    exists to show.

## Normal flows

### End-to-end (catalogue 19, normative)

1.  Parent creates a website-blocking rule (`POST
    /api/children/{id}/rules`).
2.  `Policies` asks `IEntitlements.CheckFeatureAsync(family,
    "rules.web_filtering.basic")` (and `rules.max`). Denied → 403
    `entitlement_required` with `feature` (or 403 `plan_limit_reached`
    with `limit`, `current`, `max` for `rules.max`); nothing saved.
3.  `Policies` saves the rule, its revision, the audit event, and
    `NeedsCompile` for the child's devices in one transaction.
4.  The compiler re-reads the entitlement set (authoritative check),
    builds and versions each device's document, and enqueues the FCM
    wake-up.
5.  The device fetches the document and checks its own capabilities
    (VPN consent and state, Private DNS, mechanisms).
6.  The device applies what it can and decides the mode per rule.
7.  The device acks per rule (`applied` + mode, `needs_permission`,
    `not_supported`, `failed`) and sends a capability report.
8.  The dashboard shows the effective status per rule and device
    (section 4), live through SignalR.

### Entitlement change

Brief 14 commits a subscription change → `Entitlements` recalculates →
change handlers mark devices for recompilation (same transaction) →
compiler suspends or restores rules → devices receive new documents →
statuses update. Restrictive rules are suspended only when the
entitlement actually ends (after any grace period defined in brief 14;
for a scheduled downgrade, at renewal), and parents are notified
beforehand (brief 12 billing alerts, brief 14 FR-11).

## Failure and recovery flows

-   **Race between a rule save and a downgrade**: the write-time check is
    for user feedback; the compile-time check is authoritative, so a rule
    saved a moment before the downgrade commits becomes
    `suspended_by_plan` at the next compile.
-   **Entitlements stale because a billing webhook is delayed**: brief
    14 owns reconciliation; this layer acts on the entitlement version it
    sees and recompiles on change. No device ever "downgrades itself".
-   **Subscription expires while devices are offline**: devices keep the
    last document (fail safe: restrictions stay, brief 11) until they
    reconnect. Events recorded **before** the entitlement ended are
    accepted when uploaded late (client event IDs make this idempotent,
    brief 06); events of a no-longer-entitled collection type with an
    event time at or after the entitlement end are rejected with a
    per-event status `not_entitled`, so the device stops retrying them.
    Event time is judged after the device's server-time offset
    correction, with a 5-minute tolerance (brief 14 FR-9 item 4, brief
    17).
-   **Over-limit after downgrade** (more children or devices than the new
    limit): brief 14 FR-9 is the single rule for which stay active
    (default: earliest-created child and that child's most recently
    synced device, with the FR-9 clarifications). A non-selected device
    becomes `inactive_by_plan`: it gets a document with no rules and
    `collection` off, shows "Monitoring is paused for this device. Your
    parent can turn it back on." on the agent (no plan or billing
    words), and the dashboard shows it as `inactive_by_plan` with a
    monitoring gap. Heartbeats, capability reports, policy fetch,
    unpairing, and child help requests keep working. Events recorded
    before the pause instant are accepted when uploaded late; later ones
    get `not_entitled`. No data is deleted.
-   **Capability report missing or implausible**: reports are untrusted
    device input; they are validated (enums, ranges) and only affect
    displayed state; they never grant anything server-side. No report for
    longer than the heartbeat window → `offline`, rules show
    `not_delivered`/`interrupted` accordingly.
-   **Old agent version** that does not know a rule type: acks
    `not_supported`; parent is told to update the app.

## Platform constraints

The capability vocabulary reflects brief 11's feasibility table:
mechanisms can be `notify_only` or `unavailable` per device class;
Always-on VPN and lockdown can only be read (Android 10+), not set;
Private DNS mode is not always detectable (`unknown` is a valid value
and is shown as "can't check", not as "fine").

## Data / entities and API sketch

| Module (schema) | Entity | Notes |
|---|---|---|
| `Entitlements` (`entitlements`) | `FamilyEntitlementSet` (FamilyId, Version, Features, Limits, State, EffectiveAt, NextChangeAt); `PlanFeature` (plan → key values, brief 14 FR-1a); `EntitlementSelection` (over-limit choice, `PausedAt`) | written only by `Entitlements`, triggered by brief 14 subscription changes; table `entitlements.family_entitlement_sets` is the snapshot brief 14 FR-8 refers to |
| `Devices` (`devices`) | `DeviceCapabilitySnapshot` (DeviceId, FamilyId, report fields, EventTime, TimeZone, ReceivedAt, SchemaVersion); `DeviceHealth` (DeviceId, State, Causes, Since) | latest snapshot + 30-day history for health timelines |
| `Policies` (`policies`) | `PolicyAckResult`, `DevicePolicyState` (brief 11); `RuleEnforcementStatus` read model (RuleId, DeviceId, State, Cause, Since) | recomputed on rule, entitlement, ack, or capability change |

API:

-   `GET /api/family/entitlements` (`ParentMfa`) → features and limits
    with current usage and `overLimit` per limit (for UI hints only; the
    backend still enforces). Shape: brief 17.
-   `PUT /api/family/entitlements/selection` (Owner) → over-limit
    selection (brief 14 FR-9).
-   `GET /api/children/{childId}/enforcement-status` → per rule × device
    states with causes and `since`.
-   `GET /api/devices/{deviceId}/health` → health state, causes, gaps,
    last heartbeat, last sync, policy version state.
-   Device: `POST /api/device/heartbeat` (capability report; idempotent
    by `clientEventId`; returns `serverTime` and the latest
    `policyVersion` so the device can fetch); `POST
    /api/device/policy/ack` (brief 11).
-   Errors (ProblemDetails `code`, registry in brief 17), used by every
    module: 403 `entitlement_required` `{feature, requiredPlan?}` for
    features; 403 `plan_limit_reached` `{limit, current, max}` for
    limits. `requiredPlan` is filled only by the `Entitlements` module.

Audit: `entitlements.changed` (family id; `version`, `previousVersion`,
`cause` from a fixed set such as `subscription_state`, `plan_change`,
`plan_migration`, `reconciliation_repair`, `operator_correction`),
`entitlements.selection.changed` (subject type and id, `active`),
`policy.rule.suspended|restored` (brief 11). Capability reports are not
audited (operational data, retained 30 days).

## Privacy and security notes

-   The device learns nothing about plans or payments.
-   Capability reports contain device state only: no app lists, no
    domains, no identifiers beyond the device id; manufacturer/model are
    kept for compatibility support (brief 08 permission rationale).
-   Collection gating makes "not entitled" mean "not collected", not
    "collected but hidden".
-   Entitlement checks use `ICurrentParent.FamilyId` only; a family can
    never query another family's entitlements.
-   Status texts follow brief 07 wording rules: they describe what is
    known, include "since" times, and never imply complete coverage.

## Acceptance criteria

-   Architecture test: no reference to plan codes or subscription states
    outside `Entitlements`/`Billing`; no module writes another module's
    tables.
-   For each rule type, an API test proves the entitlement is enforced
    server-side (403 `entitlement_required`) and that a compile after a
    downgrade marks the rule `suspended_by_plan`, and after an upgrade
    restores it.
-   The catalogue section-19 flow runs end to end on a test device with
    the dashboard showing `not_delivered` → `applied`; turning the VPN
    off shows `interrupted` within one heartbeat.
-   A device whose `webFilter` mechanism is `notify_only` never shows
    "Active/blocked" for web rules.
-   A family without `collection.web_activity` produces no stored domain
    observations, verified by a database assertion after a device sync.
-   The compiled document contains no plan or billing field (schema
    test).
-   A device that went offline before becoming `inactive_by_plan`
    uploads its pre-pause events successfully (stored once) and gets
    `not_entitled` for post-pause events.

## Dependencies

Briefs 01, 03 (capabilities), 07 (status UI), 08 (minimisation), 10
(families, devices), 11 (rules, compile, ack), 12 (health and policy
alerts), 14 (plans, lifecycle, grace periods, over-limit selection,
canonical keys), 17 (contracts); ADR-0004 (module boundaries); ADR-0007;
device pairing ADR (heartbeat, device credential).

## Explicit non-goals

-   No client-side (Angular or Android) entitlement enforcement as the
    only check.
-   No plan logic inside rules or device code.
-   No automatic deletion of rules or data on downgrade.
-   No attempt to "fix" device capability remotely (the product guides;
    it does not override the user's settings).

## Classification

| Item | Class |
|---|---|
| Three-module separation, `IEntitlements`, change handlers, compile-time authority | MVP |
| Capability report, derived device health | MVP |
| Effective enforcement status per rule × device, dashboard display | MVP |
| Collection gating by entitlement | MVP |
| `inactive_by_plan` devices after over-limit downgrade | MVP (selection rules in brief 14) |
| Private DNS detection | MVP where detectable, platform-limited |
| Health timelines (30 days) | Later |
| Entitlement-driven feature flags for operators (feature configuration) | Later |

## Open questions for the product owner

1.  **Data retention vs history entitlement.** One rule for briefs 13,
    14 and ADR-0007: brief 14 open question Q9. Default (updated by the
    privacy review 2026-12): effective activity retention = **min(parent
    retention setting, plan `history.days`)**; after a reduction, older
    data is hidden at once, **not used for any purpose** while hidden,
    and deleted after a 30-day restoration buffer with a notice to the
    Owner and a "delete now" option (so an upgrade within a month
    restores visibility); a **13-month hard cap** applies to every
    stored activity record regardless of plan; subject to legal review.
2.  **When are restrictive rules suspended after expiry?** Default: only
    when brief 14's grace period ends (at renewal for a scheduled
    downgrade), with an advance notice to parents.
3.  **What does the child see when rules are suspended by plan?**
    Default: the rule disappears from the child's active list; no plan or
    payment details are shown to the child.
4.  **Free plan and domain activity.** Resolved by default in brief 14
    FR-1a: Free does not collect domain metadata at all (collection
    gating). Any Free web feature must be collected *and* fully shown
    (brief 14 open question Q12).

## Cross-brief alignment 2026-12

Added 2026-12-01 by solution-architect (consistency pass over briefs
00–16, ADR-0001..0007, auth-slice-plan). Each item names the conflict,
the resolution, and where the agreeing text now lives. Where an older
text elsewhere still disagrees, the resolution below applies.

1.  **Entitlement keys.** Brief 13 and brief 14 used different key names
    (`screentime.rules`, `web.activity`, `web.filtering`,
    `alerts.level`, `policies.max`, and brief 12 `reports.history_days`).
    Resolution: one canonical table in brief 14 FR-1a, using the brief 13
    names plus `support.priority`; catalogue names retired; brief 13
    section 2 now summarises and references it; brief 12 errors use
    `history.days`; brief 11 and brief 12 gained the rule-type and
    alert/report mappings that define "basic" and "advanced".
2.  **Entitlement interface names and snapshot location.** Brief 14
    FR-8 used `Check`/`CheckLimit`/`GetSnapshot` with a `PlanCode` and a
    `billing.family_entitlements` table. Resolution (brief 13 wins on
    placement): `IEntitlements.GetAsync`/`CheckFeatureAsync`/
    `CheckLimitAsync`, no plan code in the set, snapshot
    `entitlements.family_entitlement_sets`, `PlanFeature` and
    `EntitlementSelection` owned by `Entitlements`; Billing triggers
    recalculation in its transaction (brief 14 FR-6, FR-8, data sketch).
3.  **Entitlement errors.** Brief 13 used one 403
    `entitlement_required` for features and limits; brief 14 and brief 09
    used `entitlement_required` + `plan_limit_reached`. Resolution: two
    codes, `entitlement_required {feature, requiredPlan?}` and
    `plan_limit_reached {limit, current, max}` (section "Data / entities
    and API sketch" above; brief 14 FR-8; registry in brief 17).
4.  **Lifecycle → entitlement state.** Brief 13 `active|grace|restricted`
    had no mapping; brief 07 showed "active, trial, grace, restricted".
    Resolution: one table in brief 14 FR-2a (Free, Trialing, Active,
    Expired, Refunded → `active`; PastDue, GracePeriod → `grace`;
    Suspended → `restricted`; PaymentPending inherits; the brief 07
    display status, including "trial", comes from
    `GET /api/billing/subscription`).
5.  **Rule and device status names.** Brief 14 used
    `inactive_entitlement` and "paused (plan limit)"; brief 13/11 used
    `suspended_by_plan` and `inactive_by_plan`. Resolution: rules
    `suspended_by_plan`, children/devices `inactive_by_plan` (parent text
    "Paused (plan limit)"), agent text "Monitoring is paused for this
    device. Your parent can turn it back on." (brief 14 FR-9, section 3
    and failure flows above, brief 11 conflict table).
6.  **Over-limit selection.** Brief 13 deferred to 14 with a different
    agent text; brief 11 had no row. Resolution: brief 14 FR-9 is the
    single rule (earliest child + its most recently synced device, with
    tie-break clarifications); brief 13 failure flows and brief 11
    conflict table repeat it by reference.
7.  **Offline events across a pause or entitlement end** (gap noted in
    brief 14). Resolution: events with event time before the pause or
    entitlement end are accepted when uploaded late, deduplicated by
    client event ID; later ones get per-event `not_entitled`; event time
    is offset-corrected with a 5-minute tolerance; outside retention →
    `outside_retention` (brief 14 FR-9 item 4, failure flows above,
    brief 03 revision, brief 17 ingestion contract).
8.  **Retention vs plan window.** Brief 13 OQ1, ADR-0007 OQ1 and brief 14
    Q9 differed slightly (delete vs hide, notice). Resolution: one open
    question, brief 14 Q9, default (b) "follows `history.days`, hidden at
    once, deleted after a 30-day buffer with notice", subject to legal
    review; trims run only in the M7 retention job and are covered by
    the M8 deletion ADR; brief 14 FR-9 "History" and acceptance criteria
    clarified ("no deletion at the transition"); brief 09 entitlement
    tests aligned.
9.  **Free plan and domain activity.** Brief 14 said Free "limited (top
    domains, today)"; brief 13 said none. Resolution: Free collects no
    domain metadata ("not entitled = not collected"); the agent does not
    request VPN consent when neither web filtering nor domain collection
    applies (brief 14 FR-1a, brief 03 revision, section 5 above). Open:
    brief 14 Q12.
10. **Billing alerts.** Brief 12 named three billing alerts generically;
    brief 14 FR-11 had names but no type codes or severities. Resolution:
    `billing.*` type codes with brief 12 severities, Owner-only
    recipients, push optional and subject to quiet hours, emails not
    switchable (brief 14 FR-11; brief 12 references it).
11. **Co-parents.** Brief 10 puts invitations/CoParent/Guardian in
    Phase 2; brief 14 FR-10 defined co-parent billing visibility; brief
    09 R2 said "beyond whatever brief 10 puts in the MVP"; brief 15 let
    "the Owner or a co-parent" grant support access, which brief 10's
    role table did not list. Resolution: all multi-member features are
    R2 (brief 09 revision lists them); brief 10 role table gained rows
    "view plan and status" (Owner, CoParent) and "approve or revoke
    support access grants" (Owner, CoParent); brief 14 FR-10 and Q11 say
    co-parent visibility applies from R2.
12. **Email verification vs built registration.** Brief 10 changes
    `register` from 201 + session (ADR-0001, ADR-0002, built in S3/S4,
    dashboard D1) to 202 + email step. Resolution: brief 10 now has
    "Change to built behaviour" listing backend, dashboard and ADR
    changes, with the interim rule (24 h, then delete) kept until an
    email provider exists.
13. **Who may pause monitoring.** Brief 01 says the device user can
    pause; brief 11 proposes parent approval. Not resolved silently:
    stated as an open question in both brief 01 ("Open question
    2026-12") and brief 11 (open question 1) with the transparency
    rationale and recommended default (in-app pause with parent
    approval; review and OS-level revocation always possible and
    reported as a gap).
14. **Phases.** Brief 09's revised phases A–E missed several MVP items
    from briefs 04, 05, 07, 10–16 (child-safety help requests and
    resources, i18n, classification catalogue, notification preferences
    and summaries, reassignment in the wrong phase, diagnostics, Tier 3
    grants, contract tests) and R2–R4 missed several "later" items.
    Resolution: brief 09 revision updated (phases and later releases).
    Terminology: "Phase 1–4 (weeks)" in the original brief 09 text are
    superseded by Phases A–E; "Phase 2/3/4" in briefs 05, 07, 10, 12,
    14, 15 and 16 means catalogue phases = releases R2/R3/R4; brief 11
    "before Phase 3" now reads "before Phase C"; "Phase 1" in brief 10
    and ADR-0004 (one family per parent) means R1 and until
    multi-family membership is designed.
15. **Category codes.** Brief 11's `9_12` preset scenario listed fewer
    blocked categories than the brief 04 preset table. Resolution: brief
    11 scenario now cites the brief 04 preset with its codes
    (`malware_phishing`, `adult`, `gambling`, `dating`, `drugs`,
    `violence`, `social_media`, `communication`). Brief 04's codes are
    the only category vocabulary; `messaging` is only an alias.
16. **Severities.** Parent- and child-facing alert severities are only
    `info`, `attention`, `urgent` (brief 12), including billing alerts.
    Operator alerting (brief 16 OPS-6: page, high, ticket), incident
    levels (SEV1–4) and log levels (for example EventId 1041 Critical)
    are internal vocabularies and never shown to parents or children.
17. **Language tags.** Briefs 14–16 and the brief 09 revision wrote
    "MK/AL/EN". "AL" is a country code; the language is Albanian,
    BCP 47 tag `sq`. Canonical tags are `mk`, `sq`, `en` (briefs 07, 10,
    12). Briefs 09 and 14 were corrected; in briefs 15 and 16 read
    "MK/AL/EN" as `mk`/`sq`/`en` (no other change needed there).
18. **Audit and EventId naming.** Brief 14 and brief 13 both defined an
    entitlement-change audit event. Resolution: one event,
    `entitlements.changed`, written by `Entitlements`; selections
    `entitlements.selection.changed`; `billing.entitlements.changed` and
    `billing.selection.changed` retired. Audit prefixes, the `Data`
    allow-list conventions and log EventId ranges per module are now
    defined in brief 17 ("Audit and log naming"). Brief 10 gained the
    missing `privacy.export.*` events for data export.
19. **Child help-request retention vs alert retention.** Brief 12 said
    alerts follow the plan window; brief 05 keeps child requests 12
    months. Resolution: alerts of type `child.*` and their messages
    follow brief 05 (12 months, deletable by the parent), never the plan
    window (safety is never paywalled); brief 12 retention bullet
    updated.
20. **Support access request notification.** Brief 15 sends the parent a
    request when an operator asks for Tier 3 access; brief 12 had no
    alert type for it. Resolution: `account.support_access_requested`
    added to brief 12 (account security group, not suppressible).
21. **Idempotency-Key scope.** Brief 10 said "per user", brief 14 "per
    (family, key)". Resolution: per (family, user, operation, key),
    24 h, replay with a different body → 422 `idempotency_key_reused`
    (brief 17; brief 14 data sketch).
22. **Route names.** Brief 14 used `GET /api/entitlements` and
    `PUT /api/billing/entitlement-selection`; briefs 07 and 13 use
    `/api/family/entitlements`. Resolution:
    `GET /api/family/entitlements` and
    `PUT /api/family/entitlements/selection`. Brief 06's "API examples"
    are superseded by the canonical route map in brief 17.

**Retention numbers in the briefs** (input to the M7 retention schedule;
all subject to the brief 08 legal review; rows updated by the privacy
review 2026-12 are marked):

| Data | Retention | Source |
|---|---|---|
| Audit events (parent and operator) | 12 months | ADR-0004, brief 15 |
| Sessions / MFA challenges / consumed refresh tokens | 30 days after end / 7 days / 7 days | ADR-0004 |
| Activity data (usage, domains, enforcement facts, non-child alerts and alert facts containing domains, aggregates) | min(parent setting, plan `history.days`); after a reduction, hidden and unused, 30-day buffer with notice and "delete now", then trim; 13-month hard cap (privacy review) | brief 14 Q9 (open) |
| Child requests (`child.*` alerts and messages) | child-written text: 90 days after acknowledgement, or 6 months if never acknowledged; reason code and timestamps: 12 months; deletable earlier by the parent (privacy review) | brief 05 revision |
| Policy snapshots | 90 days or last 50 versions per device, whichever is more | brief 11 |
| Capability snapshots | latest + 30 days | this brief |
| Notification delivery rows | 30 days | brief 12 |
| Export files (data export, report export) | 24 h | briefs 10, 12 |
| Email tokens | 7 days after expiry or consumption | brief 10 |
| Invitation email address | 30 days after resolution or expiry | brief 10 |
| Soft-deleted child; account/family deletion grace | 7 days | brief 10 |
| Unenrolled accounts | 24 h (interim) / 7 days (with email verification) | brief 10, ADR-0005 Q6 |
| Webhook payload / webhook idempotency row | not stored (only event id, type, timestamps); if replay ever needs it, encrypted, deleted after 7 days (privacy review) | brief 14 |
| Trial-abuse email HMAC | stated retention (default 24 months) or criterion dropped (privacy review) | brief 14 FR-12 |
| Idempotency records | 24 h (response hash and resource id, or encrypted response; privacy review) | briefs 10, 14, 17 |
| Device local queue | capped by the retention window and a size limit; purged on unpair or reassignment (privacy review) | brief 17 IC-8 |
| Billing records and invoices | legal period (open, brief 14 Q5) | brief 14 |
| Logs / backups | 30 days / 35 days (deleted data persists in encrypted backups up to 35 days; deletions re-applied after a restore) | brief 16 |

## Privacy review 2026-12

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. Changes made in this brief: open question 1
(retention rule), section 5 (paused and being-removed devices), and the
retention table rows marked "privacy review". Cross-brief alignment items
8 and 19 above are kept as the record of the consistency pass; where
they differ, open question 1 above, brief 14 Q9 and brief 05 revision
("Privacy review 2026-12") apply.

### Review log

-   2026-12: privacy review changes applied.
