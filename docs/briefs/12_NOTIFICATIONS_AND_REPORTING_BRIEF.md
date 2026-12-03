# Notifications, Alerts, and Reporting -- Project Brief

## Assumptions (confirm)

-   Child devices are Android only. Parents use the web dashboard; push
    to parents is **web push through FCM** to the browsers they enable
    (no parent mobile app).
-   Languages: Macedonian (mk), Albanian (sq), English (en) for alerts,
    emails, push texts, and reports; the recipient's language is used.
-   Parent TOTP MFA stays mandatory; every alert link lands behind
    sign-in.
-   Billing is part of the first sellable release. Billing alert types
    (`billing.payment_failed`, `billing.subscription_expiring`,
    `billing.subscription_expired` and the others in the FR-11 table)
    are defined in `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`
    and delivered through the infrastructure in this brief. History
    depth, advanced alerts, and report features are limited by
    entitlements (brief 13; keys in brief 14 FR-1a; mapping below).
-   A transactional email provider exists (shared with brief 10).

## Purpose and scope

Turn device events, health facts, rule outcomes, and child-initiated
requests into understandable, explainable alerts; deliver them through
configurable channels without spamming or alarming parents; and provide
daily, weekly, monthly, and custom reports with honest data-quality
indicators.

Owns: alert types and their rules, the alert inbox, notification
preferences, delivery (in-app, web push, email; SMS later), summaries,
reports, report export, parent analytics. Does not own: classification
(brief 04), rule semantics (brief 11), device health capture (briefs 01,
13), billing events (brief 14), business analytics (operations, not in
this brief).

## Functional requirements

### Alert model

Every alert carries: `type`, `severity`, `childId?`, `deviceId?`,
`reasonCode`, `source` (where the conclusion came from), `facts` (typed,
small: e.g. domain, category, confidence, rule id and revision, minutes,
counts), `occurredAt` (event time) and `timeZone`, `createdAt` (server),
`dedupKey`, `occurrences` (count folded into this alert),
`firstOccurredAt`, `lastOccurredAt`, `status` (`new`, `read`,
`acknowledged`, `dismissed`), `delayed` (true when the underlying event
arrived more than 2 h after it happened).

**Source** values: `rule:<ruleId>@<revision>`,
`classification:<provider>@<catalogueVersion>`, `device_health`,
`policy_sync`, `usage_aggregate`, `child_request`, `account_security`,
`billing` (brief 14).

**Severity**: `info`, `attention`, `urgent`. No "critical", "danger",
or "threat" wording anywhere in parent- or child-facing text.

### Alert types

| Type | Severity (default) | Source | Notes |
|---|---|---|---|
| `screen_time.daily_limit_reached` | info | rule | from the device's 100% threshold event |
| `screen_time.app_limit_reached` | info | rule | |
| `app.blocked_attempt` | info | rule | only when the blocking screen was shown; folded per app per day |
| `web.blocked_domain` | info | rule | With `collection.domains = on`: "A blocked site was requested"; folded per domain per day. With `collection.domains = off`: produced **per rule** from `enforcement.web_block_summary` ("Sites blocked by <rule> were requested N times"), folded per rule per day, no domain in facts (brief 03 revision) |
| `web.repeated_blocked_attempts` | attention | rule | ≥ N (default 10) blocked requests to one domain within 1 h; **unavailable** when `collection.domains = off` |
| `web.risky_domain_observed` | attention | classification | only for **known** malware/phishing or parent-blocked categories with provider and confidence; never for unknown domains |
| `web.unclassified_domains` | info | classification | digest only, off by default: "N domains not yet classified"; never "dangerous" |
| `app.new_app_observed` | info | usage_aggregate | "first seen", not "installed" unless the platform reports it |
| `app.removed` | info | usage_aggregate | where observable |
| `health.permission_revoked` | attention | device_health | names the permission and what is no longer measured (monitoring gap) |
| `health.vpn_disconnected` | attention | device_health | includes "another VPN is active" when detected |
| `health.device_offline` | attention | device_health | no heartbeat for N h (default 24 h); "We haven't heard from <device> since <time>. It may be switched off or offline." |
| `health.sync_delayed` | info | device_health | events older than 6 h waiting on the device |
| `health.protection_disabled` | attention | device_health | agent stopped, force-stopped, or not running after reboot (as observable) |
| `health.device_unpaired` | attention | device_health | |
| `policy.not_applied` | attention | policy_sync | rule `needs_permission`, `failed`, or `stale` beyond 1 h while online (brief 13) |
| `child.help_request` | urgent | child_request | brief 05 revision; child-initiated |
| `child.interaction_report` | attention | child_request | brief 05 revision |
| `child.check_in_response` | info | child_request | brief 05 revision |
| `child.more_time_request` | info | child_request | later (brief 11) |
| `usage.unusual_pattern` | info | usage_aggregate | later; facts only ("5 h today, 2.4× the 4-week average") |
| `wellbeing.night_use` | info | usage_aggregate | later (brief 11 wellbeing) |
| `account.*` (new sign-in after second-factor failures, password/email changed, member joined/removed, ownership transfer, support access requested `account.support_access_requested` (brief 15 Tier 3 grant request)) | attention | account_security | email always; not suppressible (brief 10, ADR-0005 M2, brief 15) |
| `billing.*` | per brief 14 FR-11 (all `info` or `attention`) | billing | type codes, triggers and channels in brief 14 FR-11; Owner only |

Rules for wording (normative): every alert text states the observed
fact, the reason, and the source in plain words; domain alerts add "A
domain request does not show which page was viewed or whether it was
read"; gaps say "not measured" instead of "0"; no inference of intent
from a single event (brief 04).

### Entitlement mapping (alerts and reports)

Defines "basic" and "advanced" for alerts and reports (brief 14 FR-1a
holds the plan values; brief 14 Q13 reviews the split).

| Alert or report feature | Entitlement |
|---|---|
| `health.*`, `policy.not_applied`, `child.*`, `account.*`, `billing.*` | never gated |
| `screen_time.*`, `app.blocked_attempt`, `app.new_app_observed`, `app.removed` | all plans (follows the rules the family can have) |
| `web.blocked_domain` | exists only with web rules (`rules.web_filtering.basic`) |
| `web.risky_domain_observed`, `web.unclassified_domains` | `collection.web_activity` (no observations are collected without it) |
| `web.repeated_blocked_attempts`; later `usage.unusual_pattern`, `wellbeing.night_use` | `alerts.advanced` |
| Day, week, month and custom-range reports with coverage and freshness; daily and weekly summaries | all plans, clamped to `history.days` |
| Website sections of reports | `collection.web_activity` (blocked counts need web rules) |
| Parent analytics trend views (multi-week trends, time by category) if built in R1; later rule-effectiveness and child comparison | `reports.advanced` |
| CSV and PDF report export (R2) | `reports.export` |

### Channels

-   **In-app** (dashboard inbox, live via SignalR): always on; the
    source of truth for every alert.
-   **Web push** (FCM, per browser, opt-in, service worker).
-   **Email** (transactional provider).
-   **SMS**: later (cost, provider, and number collection need their own
    decision).

### Notification configuration (per parent, per family; child overrides)

-   Per alert type group (screen time, apps, web, device health, child
    requests, policy, account security, billing): on/off per channel,
    minimum severity, frequency `immediate` / `hourly_digest` /
    `daily_summary_only`.
-   Per-child overrides of the above.
-   **Recipients**: every parent with view rights (open question 3),
    except billing alerts, which go to the Owner only (brief 14 FR-11).
-   **Quiet hours**: start, end, days, time zone (parent's). Held
    notifications are sent as one digest when quiet hours end. `urgent`
    bypasses quiet hours by default (child help requests always bypass
    unless the parent turns that off explicitly, with a warning).
    Quiet hours apply to push, never to billing or account-security
    email. If **every** recipient of a child's help requests has turned
    the bypass off and quiet hours are active, the child's confirmation
    screen says "Your parent may see this later" (privacy review
    2026-12; brief 05 revision).
-   **Daily summary** (time of day) and **weekly summary** (day + time),
    each on/off per channel.
-   **Duplicate suppression**: alerts with the same `dedupKey` inside the
    type's fold window update `occurrences` and `lastOccurredAt` of the
    open alert instead of creating a new one; at most one push per
    `dedupKey` per fold window.
-   **Rate cap**: at most 10 immediate pushes per parent per hour; the
    excess goes into the next digest (urgent excluded). Urgent `child.*`
    pushes: at most **3 per child per hour per recipient**; further
    requests in that hour are folded into one follow-up push at the end
    of the hour, while each request appears in the inbox at once
    (privacy review 2026-12; brief 05 revision).
-   Account security and billing-critical emails cannot be switched off
    (billing-critical = every `billing.*` email in brief 14 FR-11).
-   Defaults: urgent → push + email + in-app, immediate; attention →
    push + in-app, immediate; info → in-app + daily summary.

### Inbox

Alert history with filters (child, type, severity, status, date),
read/unread per parent (each parent has their own read state),
acknowledge and dismiss (shared family state, audited), parent action
links (allow, block, extend, open device health), "report a wrong
classification" (brief 04 false-positive flow).

### Delivery

-   Transactional outbox: alert creation and its `NotificationDelivery`
    rows commit together; a dispatcher sends.
-   Delivery status per (alert or summary, channel, recipient,
    endpoint): `pending`, `sent`, `failed`, `suppressed` (preference,
    quiet hours, dedup, rate cap; with reason), `expired`.
-   Retry with exponential backoff and jitter (1 min → 6 h, max 8
    attempts, then `failed`); idempotency key per delivery; permanent
    errors (FCM `UNREGISTERED`, email hard bounce) stop retries and
    disable the endpoint.
-   Delivery status is visible to the parent per alert ("Sent to 2
    browsers, email delivered to provider") and to operators in
    aggregate.

### Reports

-   Periods: day, week (Monday start, configurable later), month, custom
    range (max 92 days or the entitlement window, whichever is smaller).
-   Computed in the **child's policy time zone**; DST days have 23/25
    hours and are labelled.
-   Content: total screen time, per-app duration and sessions, usage by
    hour of day, by app category where known, website domains and
    categories (observed vs blocked), blocked activity by rule, limit
    reached days, alerts summary, rule changes in the period.
-   **Coverage** (normative): every chart shows monitoring gaps
    (permission missing, device offline, VPN off, sync pending, paused
    by plan) as a distinct "not measured" state with the reason; never
    as zero. Each report states its data freshness ("Data up to 14:32;
    Ana's tablet last synced 3 h ago").
-   Estimates and classifications are labelled as such (brief 02, 07).
-   **Child comparison**: side by side per child, same period, no
    ranking, no "best/worst" wording (later).
-   **Export**: CSV (aggregates per day and app/domain) and PDF (report
    layout). Exports respect entitlements and include the coverage and
    disclaimer text.
-   **Parent analytics**: trends (daily/weekly screen time, app and
    category trends), most-used apps, time by category, rule
    effectiveness as facts ("Daily limit reached 4 of 7 days"; "312
    blocked requests, 80% to 2 domains"), blocked activity, wellbeing
    progress (later).

## User scenarios

-   A parent gets one push at 20:01 "Ana reached today's screen-time
    limit (2 h)"; the next blocked attempts that evening appear only in
    the inbox and the daily summary.
-   Quiet hours 22:00–07:00; a VPN-disconnect alert at 23:10 is held
    and arrives in the 07:00 digest; a child help request at 23:30 is
    pushed immediately.
-   A phone was offline for two days; when it syncs, the backlog
    produces alerts marked "delayed, happened on <date>", folded into
    one digest instead of a burst of pushes.
-   A parent opens the weekly report: Tuesday shows a hatched "not
    measured: Usage Access was off 15:00–18:00".
-   A parent exports last month as CSV for a conversation with a school
    counsellor.

## Normal flows

1.  Ingestion commits events (brief 06). The alert engine consumes them
    by an ingest cursor (no synchronous coupling): evaluates alert rules
    with explicit reasons, upserts alerts by `dedupKey`, writes delivery
    rows per recipient and channel according to preferences, quiet
    hours, and rate caps, all in one transaction.
2.  Server-side timers produce health alerts (device offline, sync
    delayed, policy stale) from heartbeat and policy state.
3.  Dispatcher sends pending deliveries; SignalR pushes inbox updates to
    connected dashboards.
4.  Summary jobs build daily/weekly summaries per parent in the parent's
    time zone at the configured time.
5.  Reports query daily aggregates (per device, per app, per domain, per
    category) maintained by the Reporting module.

## Failure and recovery flows

-   **Late or out-of-order events**: alerts use event time; events older
    than 2 h get `delayed = true` and go to the digest rather than an
    immediate push; aggregates for past days are recomputed and the
    report shows "updated after late data".
-   **Duplicate events**: ingestion is idempotent by client event ID;
    alert upserts are idempotent by `dedupKey`; dispatcher sends are
    idempotent by delivery id.
-   **FCM or email provider down**: deliveries stay `pending`, retried
    with backoff; in-app still works; an operator metric fires after 15
    min of failures.
-   **Stale push endpoint**: `UNREGISTERED` deletes the endpoint; the
    dashboard offers to re-enable push on next visit.
-   **Alert engine crash**: the cursor is committed with its outputs, so
    a restart resumes without loss or duplicates.
-   **Device offline alert flapping**: hysteresis (alert after N h, clear
    only after a heartbeat plus 10 min); one alert per offline period.
-   **Preferences changed mid-flight**: deliveries not yet sent are
    re-evaluated against current preferences before sending.
-   **Recipient removed from family**: pending deliveries to that parent
    are cancelled in the membership-change transaction (brief 10).

## Platform constraints

-   Web push needs the browser's notification permission per browser and
    a service worker; iOS/iPadOS Safari supports web push only for
    installed home-screen web apps. The service worker must fit the
    dashboard CSP (ADR-0006) and be served from the same origin.
-   FCM and email providers are third parties: payloads are minimal
    (below), covered by DPAs, and reviewed under brief 08.
-   Email: SPF/DKIM/DMARC; no tracking pixels or link rewriting;
    `List-Unsubscribe` on summaries only.
-   PDF rendering: server-side library choice (licensing) or browser
    print-to-PDF; decided in the implementation ADR.

## Data / entities and API sketch

Modules `Alerts` (schema `alerts`), `Notifications` (schema
`notifications`), `Reporting` (schema `reporting`). Every row carries
`FamilyId`; scope from `ICurrentParent`; 404 across families.

| Entity | Key fields |
|---|---|
| `Alert` | Id, FamilyId, ChildId?, DeviceId?, Type, Severity, ReasonCode, Source, Facts (`jsonb`, schema per type), OccurredAt, TimeZone, CreatedAt, DedupKey (unique open per family), Occurrences, FirstOccurredAt, LastOccurredAt, Status, Delayed, SchemaVersion |
| `AlertReadState` | AlertId, UserId, ReadAt |
| `NotificationPreference` | FamilyId, UserId, ChildId?, Group, Channels, MinSeverity, Frequency, RowVersion |
| `QuietHours` | UserId, Start, End, Days, TimeZone, UrgentBypass |
| `PushEndpoint` | Id, UserId, FcmToken (encrypted at rest), CreatedAt, LastSuccessAt?, DisabledAt? |
| `NotificationDelivery` | Id, FamilyId, AlertId? / SummaryId?, UserId, Channel, EndpointId?, Status, SuppressedReason?, Attempts, NextAttemptAt, LastError (code only), CreatedAt |
| `DailyAppUsage`, `DailyDomainActivity`, `DailyCategoryUsage`, `DailyCoverage` (reporting) | FamilyId, ChildId, DeviceId, LocalDate, TimeZone, measures, coverage segments, ComputedAt, SourceWatermark |
| `ReportExportJob` | Id, FamilyId, RequestedBy, Format, Range, Status, ExpiresAt |

Parent API (`ParentMfa`):

-   `GET /api/alerts?childId&type&severity&status&from&to&cursor`;
    `GET /api/alerts/{id}` (facts, source, deliveries);
    `POST /api/alerts/{id}/read`, `/acknowledge`, `/dismiss`;
    `POST /api/alerts/read-all`.
-   `GET/PUT /api/me/notification-preferences` (`If-Match`);
    `GET/PUT /api/me/quiet-hours`.
-   `POST /api/me/push-endpoints` `{fcmToken}` → 201; `DELETE
    /api/me/push-endpoints/{id}` (the dashboard deletes its own endpoint
    on sign-out).
-   `GET /api/children/{childId}/reports?period=day|week|month|custom&from&to`
    → aggregates + `coverage[]` + `freshness` + `availableFrom` (history
    window).
-   `GET /api/family/reports/comparison?period&from&to` (later).
-   `POST /api/children/{childId}/reports/exports` `{format: csv|pdf,
    from, to}` → 202; `GET .../exports/{id}`, `.../download`.
-   SignalR hub `/hubs/family` (bearer via `access_token` query,
    redacted in logs, L9): events `alertCreated`, `alertUpdated`
    (payload conventions in brief 17).

Errors: `entitlement_required` (with `feature`, e.g. `reports.export`,
`reports.advanced`), `range_too_large`, `version_conflict`,
`not_found`. The history window is a limit (`history.days`), not a
feature: a report request partly or fully outside it returns 200 with
`truncatedBefore` (never a 403), so the earlier draft feature name
`reports.history_days` is retired (brief 14 FR-1a).

Audit: `alert.acknowledged|dismissed`, `notifications.preferences.updated`,
`report.exported` (IDs, period, format only).

## Privacy and security notes

-   **Minimal external payloads**: push payload = alert id and a generic
    localized title ("New Family Safety alert"); **no alert group, type,
    severity or child-request marker** (privacy review 2026-12; brief 17
    IC-13), so the push service and anyone seeing the lock screen cannot
    tell a help request from a screen-time alert. Details are fetched
    after sign-in. Child nickname in push and email only if the parent
    opts in. Emails never contain domains, app names, or child messages
    (no `child.*` reason or text); summaries contain totals and a link.
-   Alerts store facts already collected; no new collection for
    alerting. `facts` schemas are per type and allow-listed (like audit
    `Data`, ADR-0005 decision 4).
-   FCM tokens are credentials: encrypted at rest, never logged, deleted
    on sign-out and on `UNREGISTERED`.
-   No child data, domains, or emails in logs, metrics, or traces;
    delivery errors log provider codes only.
-   Retention: alerts follow the family's activity retention (brief 08,
    entitlement window; single rule in brief 14 Q9), except `child.*`
    alerts, which follow the brief 05 revision as updated by the privacy
    review 2026-12 (child-written text deleted 90 days after
    acknowledgement or 6 months after sending if never acknowledged;
    reason code and timestamps 12 months; deletable earlier by the
    parent) and are never trimmed by plan. Alert **facts that contain a
    domain** follow activity retention even when the alert row itself is
    kept longer. Delivery rows 30 days; export files 24 h.
-   Child-initiated content (help requests) is shown only to family
    parents with view rights and is never used for analytics. Guardians
    (R2) see only that a request exists (brief 05 revision).
-   Report exports are generated per request, single-use download,
    audited.

## Acceptance criteria

-   Every alert in the inbox shows reason and source; a test asserts
    every alert type has a localized template in mk, sq, en that
    includes both.
-   No alert or report text contains "dangerous" (or the mk/sq
    equivalents) for unknown or unclassified domains; a lint test runs
    over the template catalogue.
-   A permission gap renders as "not measured" in every chart and
    export, never zero.
-   Replaying the same event batch three times yields one alert and at
    most one push per recipient and endpoint.
-   Quiet hours hold non-urgent pushes and release one digest at the end;
    urgent bypasses.
-   72 h of backlogged events produce `delayed` alerts and no burst of
    immediate pushes.
-   Provider outage for 1 h: no loss; all deliveries complete or reach
    `failed` with a reason after retries.
-   Reports for a DST week in `Europe/Skopje` sum correctly and label the
    23/25-hour days.
-   History and export limits are enforced on the backend (direct API
    calls beyond the window return `entitlement_required` or truncate).
-   Push and email payload tests: no domain, app name, or (without
    opt-in) nickname in the payload; the push payload has no group, type
    or child-request marker; no email contains `child.*` reason or text.
-   With `collection.domains = off`, blocked-web alerts are per rule and
    contain no domain; `web.repeated_blocked_attempts` is never created.
-   Four help requests from one child within an hour produce at most 3
    pushes per recipient plus one folded follow-up, and four inbox
    entries.

## Dependencies

Briefs 02, 03, 04 (sources of facts), 05 revision (child requests), 07
(inbox, preferences, reports UI), 08 (DPAs, retention), 10 (members,
email channel, account security events), 11 (thresholds, policy states),
13 (entitlements, capability states), 14 (billing alerts, key table),
15 (support access requests), 17 (payload and API conventions);
ADR-0001 L9 (SignalR token redaction); device pairing ADR (heartbeat).

## Explicit non-goals

-   No alert content from message bodies, notification text, or screen
    content.
-   No "risk scores" for children, no behavioural profiling, no
    AI-generated judgements in alerts or reports.
-   No claim that reports contain complete browsing history.
-   No marketing messages through alert channels.
-   No business analytics (MRR, churn) here; those belong to operations.

## Classification

| Item | Class |
|---|---|
| Alert model with reason/source, inbox, read/acknowledge/dismiss | MVP |
| Screen-time, blocked app/domain, risky known domain, health, policy-not-applied alerts | MVP |
| Child help request / interaction report alerts | MVP (with brief 05 revision) |
| In-app + web push + email | MVP |
| Preferences per group, quiet hours, dedup, rate cap, retry, delivery status | MVP |
| Daily and weekly summaries | MVP |
| Day/week reports with coverage and freshness | MVP |
| Monthly and custom range | MVP (history limited by entitlement) |
| CSV export | Later (Phase 2) |
| PDF export | Later (Phase 2) |
| Child comparison, rule-effectiveness analytics | Later |
| Unusual pattern, night use, wellbeing reports | Later |
| `unclassified_domains` digest | Later (off by default) |
| SMS channel | Later |
| iOS web push for parents | Platform-limited (installed web app only) |
| AI-generated summaries | Out of scope for these phases (needs its own privacy review) |

## Open questions for the product owner

1.  **Child nickname in push/email.** Default: off (generic text),
    parent can opt in.
2.  **Device-offline threshold.** Default: 24 h (avoids night-time false
    alarms).
3.  **Who receives alerts in a multi-parent family?** Default: every
    parent with view rights, each with own preferences; acknowledgement
    is shared. Billing alerts: Owner only (brief 14 FR-11).
4.  **Exports in MVP?** Default: Phase 2 (catalogue phasing); data
    export for privacy rights stays MVP in brief 10.
5.  **Child help requests bypass quiet hours?** Default: yes, can be
    changed by the parent with a warning. If every recipient turned it
    off, the child is told "Your parent may see this later" (privacy
    review 2026-12).

## Review log

-   2026-12: privacy review changes applied (blocked-web alerts per rule
    when domain collection is off; no group in the push payload; emails
    without `child.*` text; domain facts follow activity retention;
    `child.*` retention per brief 05 revision; help-request quiet-hours
    bypass and child notice; 3 urgent pushes per child per hour).
