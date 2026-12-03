# Policy Engine and Screen Time -- Project Brief

## Assumptions (confirm)

-   Child devices are Android only, consumer devices **without** Device
    Owner / Android Enterprise provisioning.
-   Languages: Macedonian (mk), Albanian (sq), English (en); every
    child-facing restriction text exists in all three.
-   Parent TOTP MFA stays mandatory; every rule change is made by an
    MFA-authenticated parent and audited.
-   Billing is part of the first sellable release. Which rule types a
    family may use is decided by the entitlement engine (brief 13) using
    the plan matrix in `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`.
    The policy engine never checks plan names.
-   Child profiles, devices, and assignments exist as defined in brief 10.

## Purpose and scope

Define what parents can configure (rules), how rules combine
(deterministic precedence, identical on the backend and on Android), how
rules reach devices (versioning, delivery, acknowledgement, offline
enforcement), what the child sees, and what Android can actually
enforce without Device Owner. Digital wellbeing is specified as a later
phase at the end.

This brief owns the **policy engine** of the three-system split in
brief 13 (policy = what the parent wants). Entitlements (what the family
bought) and device capability (what the device can enforce) are inputs
and outputs, not part of rule semantics.

## Functional requirements

### Rule types

| Type | Subject | Effect / parameters |
|---|---|---|
| `app_access` | package name | allow or block |
| `web_domain_access` | domain (suffix match) | allow or block |
| `web_category_access` | category code (brief 04) | allow or block |
| `daily_screen_time` | whole device (non-exempt apps) | minutes per weekday / weekend (or per weekday) |
| `app_time_limit` | package name | minutes per day, weekday/weekend |
| `downtime` | kind `bedtime`, `school`, (later `custom`) | weekly windows + allowed apps during the window |
| `temporary_access` | package, domain, or `all_apps` | allow until `endsAt`; optional `overridesDowntime` |
| `time_extension` | `daily_screen_time` or one `app_time_limit` | +minutes for today (policy time zone) |
| `emergency_access` | whole device | lifts app blocks, downtime, and limits until `endsAt` (max 4 h); web filtering stays |
| `weekly_screen_time` | whole device | later |
| `app_category_access` | app category | later (category data unreliable on Android) |

Every rule targets one child and either **all of that child's devices**
or **one device** (device-specific restriction). Child-specific rules are
the default.

### Rule types and entitlement keys (proposal; values per plan in brief 14 FR-1a)

This is the proposal for the single mapping table in the `Policies`
module (brief 13 section 2). It defines what "basic" and "advanced"
mean for rules; the plan values are in brief 14 FR-1a. Final split is a
product decision reviewed with the price validation (brief 14 Q13).

| Rule type or option | Feature key |
|---|---|
| `daily_screen_time` (weekday/weekend), `downtime` kind `bedtime`, `app_access`, `time_extension` | `rules.screen_time.basic` |
| `app_time_limit`, `downtime` kind `school`, per-weekday limits, `temporary_access`, device-specific targeting (`deviceId` set) | `rules.screen_time.advanced` |
| `emergency_access` | never gated (safety) |
| `web_domain_access`, `web_category_access` (always-on) | `rules.web_filtering.basic` |
| Web rules with schedule windows (brief 04 scheduled filtering); later SafeSearch and allowlist-only mode | `rules.web_filtering.advanced` |
| Number of rules (enabled + disabled; grants not counted) | `rules.max` (limit) |

Age presets (`presets/apply`) create only the rules the family is
entitled to; the dry run lists the other preset items as "not on your
plan" instead of creating them.

### Rule configuration fields

`id`, `familyId`, `childId`, `deviceId?` (null = all devices), `type`,
`name` (1–80, parent-facing), `description?` (≤ 280), `subject`,
`effect?`, `limits?` (per weekday), `windows?` (start/end local time,
repeat ISO weekdays), `allowedDuringWindow?` (packages), `startDate?`,
`endDate?` (local dates in the policy time zone), `endsAt?` (absolute
instant, grants only), `overridesDowntime` (grants only),
`exemptFromScreenTime` (`app_access` allow only), `enabled`, `createdBy`,
`updatedBy`, `createdAt`, `updatedAt`, `revision` (int, +1 per edit).

-   **No free numeric priority.** Precedence is fixed by the algorithm
    below, so outcomes are explainable and identical on all platforms.
    Catalogue "priority" is answered by the fixed order (open question 2).
-   "Exceptions" are expressed as more specific allow rules or as the
    `allowedDuringWindow` list of a downtime window.
-   **Policy time zone** = the child profile's IANA time zone (brief 10),
    not the device time zone. Days, windows, and daily budgets are
    computed in it.

### Always-available (essential) apps

Never blocked by any rule: phone/dialer and emergency information, the
Family Safety agent, the launcher and system UI, Android Settings (the
child must always be able to see and change permissions; transparency
rule), and a short platform-detected list (default SMS app is
configurable, open question 4). Essential apps do not count toward
screen time. The agent's "I need help" screen and the trusted support
resources (brief 05 revision) are part of the agent and are therefore
always available, in every device state.

### Deterministic precedence (normative; backend and Android identical)

Evaluate for a request `(target, instant t)`; the first step that
decides wins. "Active" means enabled, entitled (brief 13), inside
`startDate..endDate`, and for grants `t < endsAt`.

**App decision**

1.  **Essential** app → ALLOW (`essential`).
2.  **Emergency access** active for this device → ALLOW
    (`emergency_access`).
3.  **Access rules** (`app_access`, `temporary_access`, later
    `app_category_access`): take the active rules matching the target
    and order them by
    (a) subject specificity: exact package > app category (later) >
    `all_apps`;
    (b) temporal class: `temporary_access` > permanent;
    (c) scope: device-specific > child-wide;
    (d) effect: block > allow.
    The first rule decides. BLOCK → BLOCK (`app_blocked`). ALLOW or no
    rule → continue.
4.  **Downtime**: the active windows at `t` (all kinds, union). If any
    is active, the app passes only if it is in the
    `allowedDuringWindow` list of **every** active window
    (intersection), or a matching `temporary_access` with
    `overridesDowntime = true` is active. Otherwise BLOCK (`bedtime`,
    `school_time`; the cited window is the one that ends last).
5.  **Limits**: if an active `app_time_limit` for the app is exhausted
    (smallest applicable limit + today's extensions for it) → BLOCK
    (`app_limit_reached`). If the device daily budget is exhausted
    (`daily_screen_time` + today's extensions) and the app is not
    `exemptFromScreenTime` → BLOCK (`daily_limit_reached`).
6.  ALLOW.

**Domain decision** (VPN filtering, brief 03)

0.  **Trusted support resource** domain (the list compiled into the
    agent, brief 05 revision) → ALLOW (`support_resource`), decided
    before any rule. It is **never observed or counted** (no
    `domain.observation`, no `enforcement.web_block_summary`, no
    classification lookup, brief 03 revision) and no rule, preset,
    downtime window or future allowlist-only mode can block it. The
    backend evaluator applies the same step; conformance vectors cover
    it.
1.  Explicit `web_domain_access` and domain `temporary_access`: longest
    matching suffix wins (`a.example.com` beats `example.com`); then
    temporary > permanent; then device > child; then block > allow.
    A match decides (`domain_blocked` / allowed).
2.  `web_category_access`: if the domain's current classification
    (brief 04) has **any** blocked category → BLOCK
    (`category_blocked`), even if another of its categories is allowed
    (fail safe). Category allow rules only matter as documentation of
    intent and for a future allowlist-only mode.
3.  Default ALLOW. **Unclassified domains are allowed** and never
    labelled dangerous (rule 4).

Emergency access and downtime do not change domain decisions (browsers
are apps and are already covered by the app decision). Web categories
apply to domains, never to the browser app.

**Tie-breaks**: when two rules are identical in every ordering key, the
outcome is the same; the rule cited as the reason is the one with the
smallest `id` (Guid v7, i.e. the oldest).

**Budgets**: if several `daily_screen_time` rules are active (child-wide
and device-specific), the smallest limit applies. Extensions add to the
budget they target and never lift downtime.

### Conflict scenarios (catalogue 9.3), defined outcomes

| Scenario | Outcome |
|---|---|
| App explicitly allowed, its category blocked | Allowed (exact subject beats category; app-category rules are later, the order is fixed now). Downtime and limits still apply unless the allow is `exemptFromScreenTime`. |
| App explicitly blocked, general policy allows | Blocked. |
| Two parents create conflicting rules | Both rules exist; precedence decides (block beats allow at equal keys). The dashboard shows a conflict preview with both authors before saving. Concurrent edits of the **same** rule → 412 `version_conflict` (`If-Match: revision`). |
| Parent changes rules while the child is offline | Device enforces its last policy version; the change applies when the device fetches; dashboard shows "Pending on device" with the last contact time. |
| Rule expires while the device is offline | Device ends it locally at its end (end dates and `endsAt` are in the document). No server contact needed. |
| Multiple schedules overlap | Union of windows; allowed apps = intersection of the windows' lists. |
| Temporary allowance conflicts with bedtime | A `time_extension` never lifts downtime. A `temporary_access` lifts downtime only with `overridesDowntime = true`; the dashboard asks explicitly when a grant overlaps a downtime window. |
| Parent deletes a rule while an older version is on the device | The older version stays enforced until the device receives the new version (documents are full snapshots; no tombstones). Dashboard shows "Removal pending on device". |
| Plan downgrade removes a rule type | Rule is kept and marked `suspended_by_plan` when the entitlement actually ends (at renewal for a scheduled downgrade; when `Suspended`, `Expired` or `Refunded` begins after a lapse, i.e. after the billing grace period) (brief 13, brief 14 FR-9); not deleted; restored on upgrade. |
| Family over its child or device limit after a lapse or downgrade | Brief 14 FR-9 decides which children and devices stay active (default: earliest-created child and that child's most recently synced device). Non-selected devices are `inactive_by_plan`: their document has no rules and `collection` off, the agent stops the VPN and every collection service (heartbeat and help requests keep working), shows "Monitoring is paused for this device. Your parent can turn it back on.", and their rules show `suspended_by_plan` (brief 13). Events recorded before the pause instant are still accepted when uploaded late. |
| Device time zone differs from the policy time zone | Policy time zone applies. If they differ for more than 24 h, the parent gets an info suggestion to update the child's time zone (travel). |

### Enforcement feedback

-   Warnings for each budget (device daily, each app limit) at **75%**,
    **90%**, and **exhausted**: on-device notification and agent status
    screen; parent alert on exhausted (brief 12, configurable). Each
    threshold fires once per budget per day; an extension recomputes
    thresholds against the new total and does not re-fire passed
    thresholds.
-   The blocking screen shows: what is restricted, the reason in child
    language ("Bedtime until 07:00", "Daily time used up", "Your parent
    blocked this app"), remaining time or when it becomes available, the
    always-available apps, and an emergency-call action. Never a
    shaming or threatening text.
-   **Whether the parent is told** (privacy review 2026-12): every
    75/90/100 % warning and every blocking screen states plainly what the
    parent learns, for example "Your parent can see that you reached
    today's limit" or "Your parent can see that this app was blocked".
    The text is derived from what the device actually reports for that
    event (threshold events and shown blocks are always reported, brief
    17 IC-8), never from a guess about the parent's alert settings, so
    it is never wrong: it says "can see" (in reports and alerts), not
    "has been notified". With `collection.domains = off`, a web block
    says the parent sees a count per rule, not the website. The
    blocking screen also links to the transparency surface (brief 01
    revision) and the "I need help" screen with the trusted support
    resources (brief 05 revision).
-   The agent home screen shows today's remaining time, upcoming
    windows, and "Rules last updated <time>".
-   **Parent extensions**: from the dashboard, +15/30/60 min or custom,
    for today, for the device budget or one app. Takes effect when the
    device receives it.
-   Child "ask for more time": later (brief 12 notification type
    reserved).

### Policy synchronisation

-   **Compile**: on every rule change, entitlement change, or device
    assignment change, the backend compiles one `PolicyDocument` per
    device: only active-or-future, entitled rules for that device's
    child, essential-app hints, the policy time zone, `serverTime`, and
    a `collection` section (what the device may collect, brief 13).
    `policyVersion` is a per-device monotonic `bigint`; the document
    hash is stored for integrity checks. Document format: brief 17.
-   **Notify**: FCM data message to the device with `{policyVersion}`
    only (no rule content in push). Devices also poll on each sync
    (WorkManager) and at least every 6 h.
-   **Download**: `GET /api/device/policy` with `If-None-Match` → 304
    or 200 with the full document and `ETag`.
-   **Acknowledge**: device validates, stores in Room, applies, then
    `POST /api/device/policy/ack` with per-rule status (brief 13
    states).
-   **Stale detection** (server): `current` (latest acked), `pending`
    (published < 15 min ago), `stale` (not acked although the device
    sent a heartbeat after publication), `device_offline` (no heartbeat
    since publication). Device side: no successful policy check for
    24 h → "Rules may be out of date" on the agent, and a device-health
    fact for the parent.
-   **Offline enforcement**: the device enforces the last acknowledged
    document indefinitely. The document as a whole never expires
    (restrictions do not silently lift); grants and emergency access end
    at `endsAt` on the device.
-   **Clock safety**: grants end at the earlier of `endsAt` (wall clock)
    and receipt time + duration measured on the monotonic clock
    (`elapsedRealtime`), so setting the clock back does not extend a
    grant. The device keeps a server-time offset from each sync; a
    manual clock or time-zone change is recorded as a fact event
    (`device.clock_changed`) without judgement.
-   **DST**: windows are in local wall time. A window start that does
    not exist (spring forward) starts at the next valid instant; an
    ambiguous time (fall back) uses the first occurrence. A window that
    crosses midnight belongs to the day it starts. Daily budgets are
    per local date regardless of day length.
-   **Audit and history**: each rule change writes an audit event and a
    `PolicyRuleRevision`; each compiled document is kept as a
    `PolicySnapshot` (retention: 90 days or last 50 versions per device,
    whichever is more).
-   **Paused, `inactive_by_plan` and being-removed devices** (privacy
    review 2026-12): when the document has every `collection` type off
    (over-limit pause, a monitoring pause, or deletion scheduled, brief
    10), the agent **stops the VPN and every collection service**; the
    heartbeat, policy fetch, unpairing and child help requests keep
    working. The VPN restarts only when a later document needs filtering
    or domain collection again.

### Shared evaluation specification

The precedence above is implemented twice (C# for preview, conflict
warnings, explanations and reports; Kotlin for enforcement). Both run the
same **conformance vectors**: JSON files of
`(document, target, instant, usage counters) → (decision, reason, ruleId)`
kept in `docs/specs/policy-vectors/` and executed in both CI pipelines.
A change to precedence is a change to the vectors first. Vector file
format and CI wiring: brief 17.

## Android enforcement feasibility (no Device Owner)

| Mechanism | What it gives | Constraints and risks | Status |
|---|---|---|---|
| UsageStatsManager / UsageEvents (Usage Access) | Measurement of foreground time; detection of the foreground app with ~1 s polling | User-granted; revocable at any time (= monitoring gap). Polling needs a running foreground service: battery and Android 14+ foreground-service-type rules | MVP (measurement). Detection: spike P1 |
| Blocking screen (own activity and/or "Display over other apps" overlay) shown when a blocked app is in the foreground | App blocking, downtime, and exhausted budgets ("soft block") | Background activity launch restrictions (Android 10+, tightened in 14/15); `SYSTEM_ALERT_WINDOW` is a special, user-granted access; ~1 s latency; the child can revoke access, force-stop, or uninstall (all reported as gaps) | MVP, platform-limited, gated on spike P1 |
| VpnService local DNS filtering | Domain and category blocking (NXDOMAIN or local block page address), observation of DNS names | Explicit VPN consent; one VPN at a time; Always-on VPN and "block connections without VPN" can only be switched on by the user in Settings; Private DNS (DoT), in-app DNS-over-HTTPS, cached DNS and hard-coded IPs bypass DNS filtering; Play VpnService policy lists parental control as a permitted use (verify current text) | MVP, platform-limited |
| Blocking known DoH resolver hostnames via the same DNS path | Reduces DoH bypass | Incomplete by nature; apps can pin IPs | MVP (best effort) |
| SafeSearch / YouTube restricted mode via DNS CNAME | Search and video restriction | Provider-dependent; HTTPS-only enforcement by the provider | Later, platform-limited |
| SNI-based domain detection (full-tunnel VPN, TLS ClientHello server name only) | Catches DoH-resolved connections | Needs the full-tunnel VPN path (all traffic through the agent) and reads packet headers beyond DNS; ECH hides SNI; battery and compatibility cost. Conditions before any work: a product-owner decision, its own ADR and a privacy review; the ClientHello is parsed **in memory only** and never decrypted or retained; no QUIC parsing; not before R3. The privacy reviewer recommends **not pursuing** it | Research only, not before R3 |
| AccessibilityService | Faster, more reliable foreground-app detection | **Content scraping is prohibited (project rule 1).** Only conceivable use: window-state events with package name only, `canRetrieveWindowContent = false`, no node reading. Conditions if ever used: switched on **by the child on the device** (never remotely triggered or enabled by a parent alone), named in the disclosure and the transparency surface (brief 01 revision), and Play AccessibilityService declaration **approved before** any implementation ships; Play may reject non-accessibility use | Not in MVP. Research + security/privacy review + product decision before any use |
| Device Owner / Android Enterprise (`setPackagesSuspended`, lock task) | Real, tamper-resistant enforcement | Requires factory-reset provisioning; separate validation (brief 08) | Out of scope for MVP; later research |
| Digital Wellbeing app timers, Family Link controls | n/a | Not available to third-party apps | Out of scope |

Device Admin (`force-lock`) was removed from research and classification
by the privacy review 2026-12: it obstructs uninstall (an active device
admin must be deactivated before uninstalling), which conflicts with the
rule below.

**Rules derived from the table**

-   Every enforced rule has a **mode**: `enforce` (the device can block)
    or `notify_only` (the device warns the child and reports to the
    parent but cannot block). The device reports the mode it achieved
    per rule (brief 13). The dashboard never says "blocked" for a
    `notify_only` rule.
-   **Spike P1 (before Phase C implementation, brief 09 revision)**:
    foreground detection + blocking screen on Android 10, 12, 13, 14,
    15, 16 across Pixel, Samsung, Xiaomi, Motorola: latency, battery,
    background launch behaviour, Play policy fit of the permissions
    used. If the spike fails on a device class, app blocking and budget
    enforcement ship as `notify_only` there.
-   **Tamper is reported, not prevented**: revoked Usage Access, VPN
    off, another VPN active, overlay permission removed, Private DNS in
    strict mode, force-stop (detected as missing heartbeat), clock
    change. Each is a monitoring/enforcement gap shown to the parent
    (rule 3), never "zero usage". Tamper **never triggers automatic
    escalation**: no automatic lock, block, stricter rule, lost grant or
    shortened budget; only the parent can decide to change rules.
-   **Never hide the agent, its icon or its notification, and never
    prevent or obstruct uninstall or permission revocation.**

## User scenarios

-   A parent of a 10-year-old applies the `9_12` preset (brief 04
    revision: `malware_phishing`, `adult`, `gambling`, `dating`,
    `drugs`, `violence`, `social_media`, `communication` blocked; 2 h
    weekdays, 3 h weekends; bedtime 21:00–07:00) and edits it.
-   The child reaches 90% of the daily budget and sees "12 minutes
    left"; at 100% a calm blocking screen lists the always-available
    apps.
-   During bedtime the child needs a navigation app to get home; the
    parent grants emergency access for 60 minutes from the dashboard.
-   The father blocks YouTube while the mother had allowed it a week
    earlier; the dashboard shows the conflict preview; block wins.
-   A tablet that was offline for three days comes online and gets the
    latest version; the parent sees "Current" again.

## Normal flows

1.  Parent creates or edits a rule (`ParentMfa`, role Owner/CoParent).
    Backend validates fields, asks the entitlement engine, saves the
    rule and its revision, writes audit, marks the child's devices for
    recompilation, all in one transaction.
2.  Compiler (in-process background worker) builds documents for marked
    devices, increments `policyVersion`, stores the snapshot, enqueues
    the FCM notification (outbox).
3.  Device fetches, validates schema version and integrity, persists,
    switches atomically to the new document, evaluates current state,
    acknowledges with per-rule status.
4.  Dashboard shows per rule and per device: desired, delivered,
    applied mode (brief 13).

## Failure and recovery flows

-   **FCM unavailable / device asleep**: polling picks the version up
    (≤ 6 h, or the next sync).
-   **Document fails validation on the device** (unknown schema version,
    bad integrity): device keeps the previous document, acks
    `failed` with reason `unsupported_schema` or `invalid_document`;
    parent sees "Update the Family Safety app on <device>".
-   **Ack lost**: ack is idempotent by `(deviceId, policyVersion)`; the
    device re-sends on next sync until 2xx.
-   **Out-of-order delivery**: the device ignores any document with
    `policyVersion` ≤ its current one.
-   **Compile fails** (bug, bad data): the previous version stays
    current; the rule save already committed; the family's devices show
    `stale`; an operator alert fires; the worker retries with backoff.
-   **Concurrent edits**: optimistic concurrency per rule; the compiler
    takes a per-device advisory lock so two compilations cannot assign
    the same version.
-   **Usage Access revoked**: budgets cannot be measured → limits go to
    `needs_permission`; the device does not pretend the budget is
    unused; parent sees a monitoring gap.
-   **Reboot during an active session or a grant**: the device restores
    state from Room; grants use the stricter of wall-clock end and
    remaining monotonic duration persisted at shutdown (reboot resets
    the monotonic clock, so the remaining duration is re-armed from
    persisted state, never extended).

## Platform constraints

See the feasibility table. In addition: notification permission
(Android 13+) is needed for warnings; without it, warnings appear only
inside the agent and on the blocking screen. Foreground-service type
declarations (Android 14+) and their Play declarations must be confirmed
in spike P1. Battery and data budgets from brief 09 apply.

## Data / entities and API sketch

Module `Policies` (schema `policies`). Every row carries `FamilyId`
(first in composite indexes); scope only from `ICurrentParent`; other
families' resources → 404.

| Entity | Key fields |
|---|---|
| `PolicyRule` | fields listed above, `Status` (`active`, `disabled`, `suspended_by_plan`, `expired`), `DeletedAt?` |
| `PolicyRuleRevision` | RuleId, Revision, ChangedBy, ChangedAt, Snapshot (`jsonb`) |
| `DevicePolicyState` | DeviceId, FamilyId, LatestVersion, LatestPublishedAt, AckedVersion?, AckedAt?, NeedsCompile |
| `PolicySnapshot` | DeviceId, Version, SchemaVersion, Hash, Document (`jsonb`), CreatedAt |
| `PolicyAckResult` | DeviceId, Version, RuleId, RuleRevision, Status, Mode, ReasonCode, ReportedAt, ReceivedAt |
| `BudgetThresholdEvent` (activity ingest) | ClientEventId, DeviceId, BudgetRef, Threshold (75/90/100), LocalDate, EventTime, TimeZone, SchemaVersion, ReceivedAt |

Parent API (`ParentMfa`):

-   `GET /api/children/{childId}/rules`; `POST` (entitlement checked;
    `Idempotency-Key`); `GET/PUT/DELETE /api/rules/{ruleId}`
    (`If-Match: "<revision>"` → 412 `version_conflict`);
    `POST /api/rules/{ruleId}/enable|disable`.
-   `POST /api/rules/preview` → evaluated outcomes and conflicts for a
    draft rule over the next 7 days (uses the C# evaluator).
-   `GET /api/rules/{ruleId}/history`.
-   `POST /api/children/{childId}/extensions` `{minutes, budget:
    "device"|"app", package?, deviceId?}` (`Idempotency-Key` required).
-   `POST /api/children/{childId}/emergency-access` `{minutes ≤ 240,
    deviceId?}`; `DELETE` ends it early.
-   `POST /api/children/{childId}/presets/apply` `{ageBand, dryRun}`.
-   `GET /api/children/{childId}/enforcement-status` (brief 13).

Device API (device credential, separate audience, L-e):

-   `GET /api/device/policy` (ETag = `policyVersion`).
-   `POST /api/device/policy/ack` `{policyVersion, results[], clientEventId,
    eventTime, timeZone, schemaVersion}`.
-   Threshold and enforcement fact events go through the activity batch
    endpoint (brief 06; envelope and route in brief 17) with client
    event IDs, event time, time zone, schema version; the server stores
    received time.

Errors: `validation_failed`, `version_conflict`, `entitlement_required`
(brief 13, with `feature`), `plan_limit_reached` (for `rules.max`, with
`limit`, `current`, `max`), `rule_not_supported` (type unknown to the
target devices' agent version; the rule is still saved, status shown),
`not_found`.

Audit (schemas registered, IDs and codes only):
`policy.rule.created|updated|deleted|enabled|disabled|suspended|restored`,
`policy.extension.granted`, `policy.emergency_access.started|ended`,
`policy.preset.applied`.

## Privacy and security notes

-   Policy documents contain package names, domains, and category codes
    chosen by the parent; no activity data. They are not sent through
    push.
-   Rule `name`/`description` are parent free text: never logged, never
    in audit `Data`.
-   Enforcement facts (blocked attempt, threshold reached) carry target,
    reason code, and time only; no screen content, no keystrokes, no
    notification text.
-   The child can always see every active rule that affects them, in
    their language (transparency). Hidden rules are not possible.
-   Every rule change is attributable to a parent (audit, rule history).
-   Never hide the agent, its icon or its notification, and never
    prevent or obstruct uninstall or permission revocation (brief 01
    revision (a), (e)).

## Acceptance criteria

-   The conformance vectors cover every precedence step, every catalogue
    conflict scenario, DST transitions in `Europe/Skopje`, midnight
    crossings, grant expiry, and clock rollback; backend and Android
    both pass 100%.
-   A rule change reaches an online test device and is acknowledged
    within 60 s (p95) with FCM, within 6 h without.
-   Offline for 72 h: grants expire on time, restrictions stay, the
    device catches up to the latest version on reconnect, no duplicate
    ack or threshold events reach storage.
-   Setting the device clock back does not extend a grant or reset a
    daily budget (fact event recorded).
-   `notify_only` rules are never displayed as "blocked" anywhere.
-   Downgrade keeps rules (`suspended_by_plan`) and restores them on
    upgrade without edits.
-   Spike P1 results are recorded (device matrix, latency, battery)
    before app blocking is called done.
-   Trusted support resource domains are allowed and unrecorded under
    every rule, preset and downtime combination (conformance vectors and
    an Android test).
-   Every blocking screen and threshold warning shows the "your parent
    can see this" text in mk, sq and en.
-   A device whose document has all collection off runs no VPN and no
    collection service, and still sends heartbeats and help requests.

## Dependencies

Briefs 02 (usage measurement), 03 (VPN), 04 (categories, presets),
10 (children, devices, roles), 12 (alerts for thresholds and gaps),
13 (entitlement and capability interfaces, enforcement status), 14
(plan matrix, over-limit rule), 17 (document format, vectors, envelope);
device pairing ADR (device credentials, FCM token registration);
ADR-0007.

## Explicit non-goals

-   No accessibility-based content reading, keylogging, screen capture,
    notification-text harvesting, or TLS interception for enforcement.
-   No URL-path, in-app content, or per-video filtering.
-   No claim that blocking is tamper-proof. Never hide the agent, its
    icon or its notification, and never prevent or obstruct uninstall or
    permission revocation, in any phase (privacy review 2026-12; earlier
    text said "in Phase 1").
-   No hidden rules and no rules the child cannot see.
-   No parent-defined numeric priorities.
-   No automatic escalation after tamper, revocation or pause.

## Classification

| Item | Class |
|---|---|
| Rule model, precedence, conformance vectors, versioning, ack, stale detection, offline enforcement | MVP |
| `web_domain_access`, `web_category_access` (DNS via VPN) | MVP, platform-limited |
| `app_access` block/allow | MVP, platform-limited (spike P1; `notify_only` fallback) |
| `daily_screen_time` weekday/weekend, `app_time_limit` | MVP (measurement); enforcement platform-limited |
| `downtime` bedtime and school (fixed weekly windows) | MVP, platform-limited |
| Parent `time_extension`, `temporary_access`, `emergency_access` | MVP |
| 75/90/100% warnings, blocking screen with reason and remaining time | MVP |
| Device- and child-specific targeting | MVP |
| Age presets | MVP |
| Child "ask for more time" | Later |
| Weekly limits, custom schedules (study/free time), holiday calendar | Later |
| Child-wide budget across several devices | Later |
| Offline unlock code (parent-generated) | Later |
| SafeSearch / restricted mode via DNS, allowlist-only web mode | Later, platform-limited |
| App-category rules | Later (category data unreliable) |
| SNI detection (not before R3; reviewer recommends not pursuing), Accessibility package detection | Research only, platform-limited |
| Device Owner enforcement | Out of scope (MVP); later research |
| URL path / in-app content filtering | Out of scope |
| Digital wellbeing (section below) | Later |

## Digital wellbeing (later phase)

Purpose: help families reflect, not to judge or rank.

-   **Goals**: daily and weekly usage goals, set by the parent together
    with the child, non-enforcing (separate from limits). Progress shown
    to both.
-   **Indicators as facts, not judgements**: night-time use ("42 min
    between 22:00 and 06:00 on 3 nights this week"), use above the goal
    or above the child's own 4-week average with the numbers shown.
    No scores, no labels such as "addicted" or "unhealthy", no
    comparison between siblings.
-   **Break reminders**: gentle child-facing reminder after continuous
    use (configurable, default off).
-   **Positive achievements**: "Goal met 5 of 7 days"; shown to the child
    first; no leaderboards.
-   **Recommendations**: curated, age-band-based, sourced content
    (brief 05 revision); no AI-generated judgements about the child.
-   **Family wellbeing report**: weekly section in brief 12 reports.
-   Data: derived from existing usage aggregates only; no new collection.

## Open questions for the product owner

1.  **What may the child pause?** Brief 01 says monitoring "can be
    paused by the device user". Default: the child can always revoke OS
    permissions (cannot be prevented); an in-app pause requires parent
    approval, and every pause or revocation is shown to the parent as a
    gap.
    *Consistency pass 2026-12-01:* this is an open **conflict** with the
    brief 01 acceptance criterion, which has not been changed; the same
    question, options and rationale are recorded in brief 01 ("Open
    question 2026-12"). Rationale: monitoring must stay transparent and
    visible to the child (briefs 00, 08); the child can always review
    what is collected and which rules apply, and can always revoke
    permissions in Android Settings (an essential app), which is
    reported as a gap. Recommended default: in-app pause on request
    with parent approval and a duration, visible to both; a pause stops
    collection, enforcement continues unless the parent grants
    emergency or temporary access. If the product owner prefers a
    child self-pause (brief 01 literally), this question is closed the
    other way and the capability `monitoringPaused` covers it unchanged.
    *Privacy review 2026-12-01 (still open):* recommended default = the
    child's review screen and revocation through Android Settings are
    always available and explained on the agent's own screen; an in-app
    pause by child request with parent approval; a revocation or pause
    never causes automatic escalation; a pause stops the VPN and
    collection (heartbeat and help requests keep working). The legal
    review (brief 08 revision) confirms whether the `16_17` band (maybe
    also `13_15`) needs a child self-pause of up to 1 h with the parent
    informed at once. Same text in brief 01.
2.  **Numeric rule priority.** Default: none; fixed precedence only.
3.  **Emergency access lifts web filtering?** Default: no.
4.  **Default SMS / messaging app always available during downtime?**
    Default: phone and SMS always available; other messaging apps per
    parent choice.
5.  **If spike P1 fails on some devices**, sell app blocking as
    "where supported" with `notify_only` elsewhere? Default: yes, with
    the device compatibility guide stating it.
6.  **Accessibility package detection** (no content) as a future
    option? Default: not pursued unless spike P1 fails broadly; then a
    separate ADR plus security/privacy review and Play declaration,
    under the conditions in the feasibility table (child-granted on the
    device, in the disclosure, never remotely triggered, Play approval
    first).

## Review log

-   2026-12: privacy review changes applied (enforcement feedback states
    what the parent sees; domain decision step 0 for trusted support
    resources; paused and `inactive_by_plan` devices stop the VPN and
    collection; AccessibilityService conditions; SNI row conditions;
    Device Admin removed; no automatic escalation; never hide or obstruct
    uninstall; open questions 1 and 6 updated).
