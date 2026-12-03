# Roadmap, Testing, and Release -- Project Brief

## Indicative roadmap

### Phase 1 -- Foundation (Weeks 1--3)

Android onboarding, pairing, permission education, UsageStatsManager,
Room, backend identity/device APIs, basic Angular dashboard.

### Phase 2 -- Domain monitoring (Weeks 4--7)

VPN prototype, observable domain metadata, classification catalogue,
offline batching, domain history, compatibility tests.

### Phase 3 -- Safety controls (Weeks 8--11)

Explainable alerts, parent policies, supported website filtering, FCM
notifications, audit trail.

### Phase 4 -- Hardening (Weeks 12--16)

Performance, battery, security, privacy review, accessibility, device
compatibility, Play policy review, staged release.

These are planning estimates for a focused MVP, not guaranteed delivery
dates. VPN compatibility, platform policy, and device-specific behavior
may extend the schedule.

## Test strategy

-   Unit tests: classification, policy rules, aggregation, sync
    deduplication.
-   Android integration tests: usage access, VPN consent, reboot,
    battery optimization, network transitions.
-   API tests: authentication, authorization, validation, idempotency,
    rate limiting.
-   End-to-end tests: pairing, event sync, dashboard reports, alert
    delivery.
-   Security tests: token handling, storage, access control, dependency
    scanning.
-   Device matrix: multiple Android versions and manufacturers.

## Release gates

-   Permissions and monitoring behavior are transparent.
-   No unsupported claims about complete URL or message visibility.
-   Battery and data usage are acceptable.
-   Offline sync and recovery are verified.
-   Legal, privacy, and Google Play policy reviews are complete.
-   Support and incident-response processes are documented.

------------------------------------------------------------------------

## Revision 2026-12: revised phases

Added 2026-12-01 by solution-architect. The text above is kept unchanged for history. **Where this revision and
the text above differ, this revision applies.** Reason: the adopted feature catalogue (section 18) makes the
first sellable release include account/family management, policy and screen-time enforcement, notifications,
and billing with entitlements. The original phases stop at a monitoring MVP without a commercial system.

New briefs referenced: 10_ACCOUNT_AND_FAMILY_MANAGEMENT, 11_POLICY_ENGINE_AND_SCREEN_TIME,
12_NOTIFICATIONS_AND_REPORTING, 13_ARCHITECTURE_POLICY_ENTITLEMENTS_CAPABILITIES (ADR-0007),
14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS, 15_SUPPORT_ADMINISTRATION_AND_ANALYTICS, 16_DEPLOYMENT_AND_OPERATIONS,
17_INTEGRATION_CONTRACTS (added in the 2026-12-01 consistency pass).

**Terminology (consistency pass 2026-12-01).** "Phase 1–4 (weeks)" above are superseded by Phases A–E below.
"Phase 2 / 3 / 4" in briefs 05, 07, 10, 12, 14, 15 and 16 means the catalogue phases, i.e. releases **R2 / R3 /
R4** below; "MVP" in those briefs means R1 (Phases A–E). Brief 11 "before Phase C" refers to Phase C below.

### Where we are (2026-12-01)

| Area | Status |
|---|---|
| Parent auth S0–S7 (registration, login, sessions, refresh rotation, mandatory TOTP MFA, recovery codes, lockout, audit) | Done (commits up to f3ce2c3) |
| S8 hardening (ADR-0005: startup guards, audit schema, session cap, attempt gates, Data Protection in production, secret-in-logs test) | In progress (S8a in the working tree) |
| Dashboard D1 (register, login, TOTP enrollment, CSP; ADR-0006) | In progress (Proposed, pending QA/security gates) |
| Android agent, devices, activity, policies, alerts, billing | Not started |

### Revised phases (a sequence, not dates; each phase ends with its gates passed)

**Phase A -- Foundation completion.** S8a–S8g; dashboard D2, D3 and D-CSP (D1 never released without D2);
M2 escalating lockout + authenticated password change; unenrolled-account expiry (ADR-0005 Q6; the 24 h interim
rule first, brief 10 "Change to built behaviour"); email provider, then email verification (a **change to the
built register → enroll flow**, backend and dashboard, brief 10), forgot/reset password and change email;
account and family management MVP per brief 10 (session list and revoke, login history, family settings and
activity log, child profiles with age band, sole-member account and family deletion with grace, data export,
consent/terms-version record); M7 retention job; M8 deletion/export ADR (including the brief 14 Q9 retention trim
path); privacy-notice link at registration. **Dashboard i18n foundation** (mk, sq, en from the first feature
screen; the i18n ADR before the second feature screen, brief 07 revision) and the four data states.
**Entitlement service skeleton** (brief 13/14): `Entitlements` module with `IEntitlements`, the FR-1a keys,
snapshot table and checks with the Free plan and an internal "beta: all features" plan, so every later feature is
built against entitlements from its first commit; `GET /api/family/entitlements` and 403 handling in the
dashboard. **Integration contracts** (brief 17): problem-code registry, OpenAPI snapshot test, `docs/specs/`
layout.
Start in parallel: payment provider research (brief 14 Q1), legal/accounting review kickoff (brief 08, brief 14
Q5/Q6), hosting decision (brief 16 Q1).

**Phase B -- Devices and data.** Device-credential and pairing ADR (L-e; brief 17 lists what it must decide),
Android onboarding with disclosure, permissions and device health (capability report and derived health, brief
13), application inventory and usage, screen-time calculation (midnight, timezone, DST, gaps), offline queue and
idempotent sync through the shared event envelope (brief 17), late-upload rules across pauses and entitlement
changes (brief 14 FR-9), dashboard devices and day/week/month/custom reports with coverage and freshness (brief
12). Device reassignment (brief 10; needs the device credential). Basic domain activity (VPN prototype and
compatibility tests from the original Phase 2) with collection gating (no domain collection without
`collection.web_activity`, brief 03 revision) and the brief 04 category catalogue (extended category list,
`messaging` alias). Device and child limits enforced through the entitlement service. Activity retention per
brief 14 Q9 in the retention job. Device-side contract tests (schema fixtures, brief 17).

**Phase C -- Control and notifications.** Spike P1 first. Policy engine and screen-time enforcement (brief 11)
with the capability layer and reported enforcement status (brief 13); bedtime and daily limits, app time limits,
grants and emergency access, 75/90/100 % warnings, blocking screen; age presets (brief 04 revision, brief 10);
basic website filtering and weekly scheduled web rules where reliably supported; conformance vectors in both CI
pipelines. Notifications (brief 12): alert model and inbox, FCM web push, email, in-app, preferences per group,
quiet hours, deduplication, rate cap, delivery status, daily and weekly summaries, alert history, billing alert
types (brief 14 FR-11), `account.support_access_requested`. **Child safety (brief 05 revision MVP)**: "I need
help" with trusted support resources, help request and interaction report (`child.*` alerts), age-based safety
tips, resource list verified for the first markets (brief 05 Q2).

**Phase D -- Commercial.** Billing (brief 14): provider integration, plans, checkout, webhooks, reconciliation,
lifecycle with the FR-2a entitlement mapping, card-less trial (Q4), minimal promotion codes, over-limit flow and
selection screen, billing screens and alerts, MKD if the provider supports it (Q2). Support MVP (brief 15): help
centre, contact form to the external helpdesk, privacy-issue route, vulnerability-reporting link, opt-in
diagnostics bundle, minimal admin console with operator identity, family-granted Tier 3 access (brief 15 Q4
default yes), refunds through the provider, minimal feature flags and system-health views, closing the MfaReset
gate. Business metrics MVP. Operations readiness (brief 16): CI, environments, backups, alerting, edge
protection, runbooks, synthetic external monitoring.

**Phase E -- Hardening and first sellable release (R1).** Performance, battery and data use, accessibility,
device matrix, security/privacy review of all modules, legal review sign-off, PCI self-assessment, tax/invoice
sign-off, Play policy review, restore drill, full end-to-end scenario (below), staged Play rollout.

**Later releases** (classification from the catalogue, adjusted by briefs 04, 05, 10–17):
-   **R2 Commercial expansion**: multiple parents (brief 10 Phase 2 items: invitations, CoParent and Guardian
    roles, member removal and leave, ownership transfer, family deletion with members; co-parent billing
    visibility, brief 14 Q11); advanced scheduling (brief 11: weekly limits, custom schedules, holiday calendars,
    child-wide budget across devices, offline unlock code, child "ask for more time"; brief 04 holiday calendars);
    PDF/CSV report exports (`reports.export`); child comparison and rule-effectiveness analytics; the
    `web.unclassified_domains` digest; safety check-in (brief 05); annual plans (unless pulled into R1, brief 14
    Q3); promotions campaigns, referral programmes, introductory pricing; pause subscription if the provider
    supports it; improved support tools, promotion management UI and ticket integration (brief 15);
    family-granted support access if deferred (brief 15 Q4); health timelines (brief 13); operator feature
    configuration; status page, SBOM signing and provenance verification (brief 16); more detailed reports and
    alerts; SMS channel if decided (brief 12).
-   **R3 Differentiation**: digital wellbeing goals and coaching (brief 11), unusual-usage detection and night-use
    alerts (brief 12), communication-safety education beyond the R1 basics (brief 05: scenarios and quizzes,
    scheduled check-ins, parent safety checklists, safety incident history), age-based recommendations, advanced
    family reports, cohort/LTV/CAC analytics (brief 15). Platform-limited items after their research and ADRs:
    SafeSearch / restricted mode via DNS and allowlist-only web mode (briefs 04, 11). Any AI-assisted summary
    needs its own privacy review and must not send child data to a third party without disclosure and legal
    basis.
-   **R4 International scale**: regional pricing, more payment providers, more languages and markets,
    international privacy compliance, second-region standby.
-   **On measured need (not release-bound)**: multiple API instances with a distributed limiter (ADR-0005
    follow-up, brief 16); outbox for entitlement change handlers (ADR-0007).

### Test strategy additions

-   **Billing tests** (catalogue 16.3), each run against the provider's test mode or a fake adapter behind
    `IPaymentProvider`, with a fake clock for time-based transitions:

| Scenario | Expected outcome |
|---|---|
| Successful payment | `Active`, entitlement snapshot updated in the same transaction, receipt queued, audit row |
| Failed payment (first) | Previous state kept, no entitlement change, decline shown |
| Duplicate payment / duplicate webhook | One state change; second delivery acknowledged and ignored; no double charge |
| Refund (full / partial) | Full → `Refunded`, Free entitlements, no data deleted; partial → state unchanged |
| Cancellation | `CancelAtPeriodEnd`; paid features until period end; then `Expired` + over-limit flow |
| Upgrade | Immediate, prorated, new features usable at once |
| Downgrade | Scheduled for renewal; selection asked at scheduling; applied at renewal |
| Trial expiry | `Expired` (card-less trial) with Free entitlements and notice |
| Renewal | New period, receipt, no entitlement gap |
| Grace period | `PastDue` → `GracePeriod` → `Suspended` → `Expired` on the configured days; entitlements kept until `Suspended` |
| Webhook delay | Return-flow sync activates; late webhook is a no-op |
| Entitlement mismatch | Reconciliation detects, repairs from the subscription, counts and alerts |
| Subscription restoration | "Sync my subscription" and reconciliation restore the provider state after a DB restore |
| Invalid webhook signature / out-of-order events | Rejected / converge to provider state |
| Parallel "add child" at the limit | Exactly one succeeds; the other gets 403 `plan_limit_reached` |
| Offline device paused by over-limit | Pre-pause events accepted once on upload; post-pause events answered `not_entitled` (brief 14 FR-9 item 4) |

-   **Entitlement enforcement tests**: architecture test that every gated endpoint consults the entitlement
    service; API tests that bypass the dashboard and still get `entitlement_required`/`plan_limit_reached`;
    row-count tests that expiry, refund and downgrade delete no child, device, rule or history row at the
    transition (any later trim only by the retention job under brief 14 Q9, after its buffer and notice); paused
    (over-limit) devices show a monitoring gap, never zero usage; FR-2a mapping test for every lifecycle state.
-   **Contract tests** (brief 17): OpenAPI snapshot and breaking-change check for parent and device APIs; JSON
    Schema fixtures for the event envelope, policy document, capability report and push payloads validated in the
    backend, Android and dashboard pipelines; policy conformance vectors (`docs/specs/policy-vectors/`) in both
    the backend and Android CI; problem-code registry test (every emitted code registered and localised in mk, sq,
    en).
-   **Support access tests** (brief 15): operator tokens rejected on parent/device endpoints and vice versa;
    Tier 3 denied without a grant; grant expiry and revocation; every Tier 3 view audited and visible in the
    family's access history; analytics schema contains no identifiers.
-   **Operations tests** (brief 16): migrations applied to the previous schema in CI; publish-artifact check;
    restore drill; alert rules fired in staging with personal-data-free payloads.
-   **End-to-end scenario** (catalogue 16.4), run in staging with provider test mode before R1:
    1.  Parent creates an account (email verification, then MFA enrollment; brief 10).
    2.  Parent creates or confirms the family.
    3.  Parent adds a child.
    4.  Parent purchases Premium on the web dashboard (hosted checkout, test card).
    5.  Parent pairs an Android device.
    6.  The child device shows the disclosure; the required permissions are granted.
    7.  Android collects application usage.
    8.  The device synchronises events (including after an offline period, without duplicates).
    9.  Backend calculates daily usage.
    10. The dashboard displays usage with data-freshness and gap indicators.
    11. Parent creates a bedtime policy.
    12. Android receives the policy.
    13. Supported restrictions are applied and the device reports the actual enforcement status.
    14. Parent receives an alert (push and in-app).
    15. The subscription expires (provider test clock or fake time).
    16. Backend changes entitlements; paid-only rules become inactive; nothing is deleted.
    17. Parent sees the updated plan, the restrictions, and the over-limit selection if needed; the device
        applies the new effective policy at its next sync.

### Additional release gates (R1)

-   **Payments**: provider live-mode checklist done; webhook signature verification, idempotency and
    reconciliation tested and running; refund process documented; PCI self-assessment (hosted checkout, no card
    data on our systems) completed; tax/VAT and invoice handling signed off by accounting/legal; prices shown
    in EUR (and MKD if supported) with VAT presentation confirmed; Play policy check that the child app sells
    nothing (brief 14 R-1).
-   **Entitlements**: backend enforcement verified by tests; lapse deletes no child data; over-limit flow and
    monitoring-gap display verified; billing alerts delivered in mk, sq and en.
-   **Support access controls**: operator authentication with MFA in place; Tier 3 closed without a family grant;
    operator actions audited and visible to families; the MfaReset operator gate closed (ADR-0002/0005).
-   **Operations**: restore drill passed (DB + key ring + certificate); alert rules live with an on-call contact;
    edge protection in front of the API; RPO/RTO agreed; incident-response and vulnerability-disclosure documents
    published.
-   **Child safety (brief 05 revision)**: trusted support resources verified with source and review date for the
    launch markets; wording reviewed with a child-safety specialist.
-   **Contracts (brief 17)**: contract tests green in all three pipelines; the device API supports the previous
    minor contract of the device endpoints.
-   **All pre-production gates** in `docs/decisions/auth-slice-plan.md` are closed.

### Additional release gates (R1): privacy review 2026-12

Added 2026-12-01 by solution-architect, applying the security/privacy review of the briefs. Additions to the R1
gates above; nothing above is removed.

-   **Transparency surface** (brief 01 revision): reviewed against the current Play monitoring-tool / stalkerware
    policy (persistent notification, identifying icon, `isMonitoringTool` flag, store disclosure) and by a
    child-safety specialist for every age band in mk, sq and en.
-   **Trusted support resources** (brief 05 revision): an automated test proves resource domains are never
    observed, counted or blocked under any rule, preset, downtime or allowlist-only mode, and that viewing a
    resource creates no event, alert, log line or analytics record.
-   **Blocking screen and warnings** (brief 11 enforcement feedback): every blocking screen and 75/90/100 % warning
    shows the "your parent can see this" text in mk, sq and en.
-   **Support Tier 3** (brief 15 B-3): an API test proves no Tier 3 endpoint ever returns `child.*` message text,
    even with a grant (only reason code and timestamps).
-   **Collection off** (brief 03 revision): with `collection.domains = off`, a database and log assertion after a
    sync shows no domain in any event, alert, report, export or log.
-   **Payloads**: the web-push payload carries no alert group, type or child-request marker; emails carry no
    `child.*` text (schema tests, brief 12, brief 17 IC-13).
-   **Hostname minimisation** (brief 03 revision): an Android test proves only eTLD+1 plus at most one label is
    stored or uploaded and identifier-like labels are dropped.
-   **Retention**: the M7 retention job is proven by tests (activity per brief 14 Q9 with the 13-month cap,
    child requests per brief 05 revision), including re-applying recorded deletions after a backup restore (brief
    16 OPS-7).
-   **Dashboard storage** (brief 07 revision): an automated test shows no child, activity or alert data in Web
    Storage, IndexedDB or Cache Storage.
-   **MFA reset**: the runbook implements the brief 15 manual reset with mailbox proof, the 72 h cooling-off and
    its notices.
-   **Device revoke**: support can revoke a device only from an authenticated request (signed-in ticket or Owner
    confirmation in the dashboard, brief 15 B-2).
-   **Legal and documentation** (brief 08 revision): DPIA approved; data-flow diagram including the
    classification provider and FCM; processor list with regions and DPAs; permission rationale approved.
-   **Disclosure version** (brief 01 revision (f), brief 17 IC-7): recorded per device at pairing and on every
    re-disclosure, visible to the parent.

### Review log

-   2026-12: privacy review changes applied.
