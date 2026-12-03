# Customer Support, Internal Administration, and Business Analytics -- Project Brief

Status: draft for product-owner review (2026-12-01). Source: feature catalogue sections 10.4, 11.9, 13, 14.
Related: 07 (privacy and audit screens, access history), 08 (RBAC, audit trail, incident response, legal),
10_ACCOUNT_AND_FAMILY_MANAGEMENT, 12_NOTIFICATIONS_AND_REPORTING (parent-facing analytics and reports),
14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS (refunds, webhook replay, revenue data), 16_DEPLOYMENT_AND_OPERATIONS
(admin network exposure, logs, monitoring), ADR-0002 (manual MFA reset and its operator gate), ADR-0004
(`ActorType = operator`, `operatorId`, audit contract), ADR-0005 decision 4 and R7 (operator roster, ticket
location, "the allow-list is not operator authentication").

## Assumptions (confirm)

-   Child devices are Android only.
-   Languages `mk`/`sq`/`en` for all parent-facing help content and support replies (internal admin UI may be
    `en` only).
-   Parent MFA is mandatory; **operator MFA is mandatory too**.
-   Billing is in the first sellable release, so billing support and refund handling must exist at launch.
-   The support team is small (a few people) at launch; tooling must not assume a large organisation.

## Purpose and scope

Help parents solve problems without giving staff unnecessary access to children's data. Give the business the
operational and commercial numbers it needs from data that contains no child activity.

Three parts: (A) customer support for parents, (B) internal administration for staff, (C) business analytics.
Parent-facing analytics (screen-time trends and so on) are brief 12, not this brief.

## Functional requirements

### A. Customer support

-   **A-1 Help centre** (static, versioned content, `mk`/`sq`/`en`): FAQ, troubleshooting guides (pairing,
    permissions, VPN conflicts, "why is there a gap", sync delays), a **device-compatibility guide** (supported
    Android versions; OEM battery-management guides for Samsung, Xiaomi/Redmi, Pixel, Motorola), billing help,
    and an honest "what we can and cannot see" page (brief rules 1–3; never claim complete URL or message
    visibility).
-   **A-2 Contact and tickets**: "Contact support" form in the dashboard (signed-in) and a public contact address
    (signed-out, for parents locked out). Categories: technical, billing, cancellation, account access, privacy,
    feedback. The form warns "Do not include passwords, codes, or details about your child's activity".
    Attachments are off by default.
-   **A-3 Diagnostic bundle (opt-in)**: the parent can attach a **technical** snapshot of a device: app version,
    Android version, manufacturer/model, permission states, monitoring status, last sync and last policy
    times, sync error counts. **No activity data** (no apps used, no domains, no alerts content, no child name).
    The parent sees exactly what is sent before sending.
-   **A-4 Report a privacy issue**: separate category routed to the privacy owner (DPO or delegate) with its own
    response deadline (default acknowledgement within 3 business days); data-subject requests (access, export,
    deletion) are routed here when the in-product self-service does not cover them.
-   **A-5 Report a security vulnerability**: not a support ticket; points to the vulnerability disclosure process
    (brief 16, `security.txt`).
-   **A-6 Cancellation support**: self-service cancel is always available (brief 14); support can explain but
    never needs to be contacted to cancel.
-   **A-7 Account access recovery**: lost MFA factor → the manual MFA reset process (ADR-0002), only through the
    operator gate (below). Support never asks for a password, TOTP code, recovery code or secret, and tickets
    must never contain them (ADR-0005 R7).
-   **A-8 Manual MFA reset safeguards** (privacy review 2026-12; the ADR-0002 runbook implements them):
    1.  **Mailbox proof**: the request is confirmed through a single-use link sent to the account's email
        address; a request from the public contact address alone never starts a reset.
    2.  **72 h cooling-off** between the confirmed request and the reset, with notices at the start to the
        account email, to the other family members (R2) and in the account's in-app inbox; **any live session**
        of the account can cancel the reset during the cooling-off.
    3.  On execution: **all sessions revoked**, TOTP **re-enrolment** required at the next sign-in, and the
        reset is visible in the account's access history ("support action on your account").
    4.  Two operators and a ticket id as below (B-2, acceptance criteria).

### B. Internal administration

-   **B-1 Operator identity**: operators are **separate principals**, never parent accounts with a flag.
    Authentication through the organisation's identity provider (SSO) with phishing-resistant MFA where
    available, short sessions (default 8 h absolute, 30 min idle), separate token audience/issuer from parent
    and device tokens (same principle as L-e), and network restriction (VPN, zero-trust proxy, or IP allow-list;
    brief 16). The admin surface is a separate entry point, not part of the public parent API surface (ADR-0002:
    "never a public route without its own review and ADR").
-   **B-2 Roles (least privilege)**:

| Role | Can | Cannot |
|---|---|---|
| `SupportAgent` | Search accounts by exact email or id; view Tier 1 and Tier 2 data (below); view ticket-linked audit summaries; resend verification/notification emails; revoke a device pairing **only from an authenticated request**: a ticket submitted while signed in to the dashboard, or an Owner confirmation in the dashboard (ticket id required; never from an email or the public contact address alone) | See Tier 3 without a family grant; refunds; MFA reset; suspend accounts; change plans |
| `BillingAgent` | `SupportAgent` + subscription and payment details, refunds (full/partial) and goodwill credits through the provider, webhook dead-letter replay, promotion codes | Tier 3; MFA reset |
| `SupportLead` | `BillingAgent` + run the manual MFA reset (two-person: lead + second operator; A-8 safeguards), account suspension for abuse/fraud, request Tier 3 access from the family (the family grants it, B-4; no operator approves access to Tier 3) | Change feature flags or system config |
| `Engineer` (on-call) | System health, metrics, error logs, sync failure counts, feature flags, webhook dead-letter view | Parent emails in bulk; Tier 3; refunds |
| `PrivacyOfficer` | Process data-subject requests, view access logs of operators, approve/deny Tier 3 break-glass | Refunds, flags |
| `Admin` (2 people max) | Manage operator accounts and roles | Anything above without also holding that role |

-   **B-3 Data tiers** (the access model is defined on these):
    -   Tier 0, aggregates: counts and metrics with no identifiers.
    -   Tier 1, account metadata: parent email, account id, family id, created/verified dates, MFA enrolled
        (yes/no, never the secret), session count, plan and state, locale.
    -   Tier 2, device technical metadata: device id, model, Android version, app version, permission states,
        monitoring status, last sync, policy version applied, sync error counts. Children are shown as
        "Child 1, Child 2" with their device lists; **no names, ages or avatars**.
    -   Tier 3, child data: child profile details (nickname, age range, avatar), app usage, domains, alerts and
        their content, rules content, reports.
    -   **Tier 3 never includes the text of `child.*` requests** (help requests, interaction reports;
        privacy review 2026-12, brief 05 revision): even with a grant, operators see only the reason code and
        timestamps of those alerts, never the child-written message.
-   **B-4 Tier 3 access: purpose-bound, time-limited, audited, visible to the family.**
    -   Default: **no operator can read Tier 3**.
    -   **Family grant**: the Owner (or a co-parent per brief 10 roles) grants access from the dashboard for a
        specific ticket: scope (which child, which data category: usage, web activity, rules, alerts), duration
        (default and maximum **72 h**; up to 7 days only when the request states why support needs longer,
        shown to the parent), read-only. The parent can revoke it at any time.
    -   **Parent-initiated grants are preferred**: the parent can open a grant from their own ticket in the
        dashboard. When an operator requests access instead, the request email contains **no approve link**
        (the parent approves only after signing in to the dashboard), and **all family members** are notified of
        the request and of any grant (`account.support_access_requested`, brief 12).
    -   **Bound to a named operator**: every grant names exactly one operator (`OperatorId` required); no
        "any assigned agent" grants. A different operator needs a new grant.
    -   The operator states the ticket id and a purpose code (`troubleshoot_sync`, `troubleshoot_rules`,
        `billing_dispute`, `data_subject_request`) when opening Tier 3 data. Every view (not only the grant) is
        audited.
    -   **Visible to the family**: the access history (brief 07) shows "Support viewed <category> for <child>
        on <date> for request <ticket id>", without the operator's identity (ADR-0004 rendering rule).
    -   **Break-glass without a grant**: only for a legal obligation or a security incident, approved by the
        `PrivacyOfficer` plus a second approver, audited, and shown to the family unless the law forbids it
        (legal review). Default for the first sellable release: **no break-glass path is built**; such cases go
        through the privacy officer manually.
    -   **No impersonation** ("log in as parent") ever. Support sees dedicated read-only views.
    -   No export or download of Tier 3 data from the admin tools.
-   **B-5 Searches**: user (exact email or id; no partial-email browsing), family (id), device (id), subscription
    (provider id, family id). Results paged, minimal fields, every search audited (`admin.search` with the
    entity type and a **keyed HMAC** of the query (key in the secret store, brief 16 OPS-4), not the email in
    clear and not a plain hash, which could be reversed by guessing addresses).
-   **B-6 Actions** (each audited with `ActorType = operator`, `operatorId`, ticket id; most need a ticket id):
    revoke device pairing (B-2 authenticated-request rule), resend email, suspend/unsuspend account
    (abuse/fraud; parent notified with the reason category), manual MFA reset (operator gate, A-8), refund (via
    provider), webhook replay, plan correction after a reconciliation mismatch (brief 14), promotion management.
-   **B-7 Payments and refunds**: refunds and disputes are executed in the payment provider (its dashboard or API)
    by `BillingAgent`s; our system reflects them through webhooks and records the operator in the audit when the
    refund is started from our admin tool. Provider dashboard accounts follow the same roles and MFA rules.
-   **B-8 Feature flags**: in-house, stored in our database (`admin.feature_flags`): key, description, owner,
    on/off, optional percentage rollout keyed on a hash of the family id, expiry date (stale flags are listed).
    No third-party flag service receives identifiers in the first release. A flag may **never** enable new data
    collection without the disclosure and brief 08 review that collection needs.
-   **B-9 Promotions**: create/disable codes (backed by provider coupons, brief 14), view redemption counts.
-   **B-10 System health**: read-only views over the monitoring stack (brief 16): API health, sync success rate,
    webhook backlog and dead letters, alert delivery failures, background job status.
-   **B-11 Support ticket management**: in the chosen helpdesk tool (Q2), not in our database. Ticket ids follow
    the ADR-0005 pattern (`[A-Z]{2,6}-[0-9]{1,8}`) so they can be referenced in audit rows.

### C. Business analytics

-   **C-1 Metrics**: registered parents, active families (at least one sync in 7 days), active child devices,
    free vs paid families, trial starts and trial conversion, MRR, ARR, churn (logo and revenue), average
    revenue per paying family, payment failure rate, refund and dispute rate, LTV (derived), support volume by
    category, device sync success rate, policy delivery success rate, Android crash rate, alert delivery success.
    CAC needs marketing spend, entered manually; it is not computed from product data.
-   **C-2 Sources**: billing tables (brief 14), account and family counts, device health counters, sync and
    delivery metrics (brief 16), helpdesk counts, Play Console vitals for crash and ANR rates.
-   **C-3 Never sources**: child activity data (usage, domains, alerts content, rules content), child profile
    data, free text.
-   **C-4 Storage**: a nightly job writes **daily aggregates** into `analytics.daily_metrics` (date, metric key,
    dimension values from a fixed list such as plan code, interval, currency, country, app version, value).
    No family, parent, child or device id is stored in the analytics schema.
-   **C-5 Small groups**: any breakdown with fewer than 10 families in a cell is suppressed or merged ("other")
    in dashboards and exports, so a row cannot point to a family. Privacy review 2026-12: the k ≥ 10 rule is
    applied **when the aggregate is written and again at export time** (not only on display), and only a
    reviewed, limited set of dimension combinations is allowed, so cells cannot be re-identified by
    differencing several breakdowns.
-   **C-6 Tools**: in-house SQL views and a simple internal dashboard (or a self-hosted BI tool reading only the
    `analytics` schema). **No third-party product analytics SDK** in the child app; no tracking SDK or
    advertising identifier anywhere. The parent dashboard has no analytics script in the first release; if one
    is added later it must be cookie-less, self-hosted or EU-hosted, carry no identifiers, and pass review.

## User scenarios

1.  A parent's device stops syncing. They open the troubleshooting guide, then send a ticket with the opt-in
    diagnostic bundle. The agent sees app version, permission states and sync error counts and solves it
    without seeing any activity.
2.  A parent reports "the bedtime rule does not work". The agent asks for a grant; the parent grants "rules,
    child 1, 72 h". The agent sees the rule and its sync status. The parent's access history shows the view.
3.  A parent lost their phone and recovery codes. The support lead verifies identity per the runbook and runs
    the MFA reset with a second operator; the parent sees "support action on your account".
4.  A parent disputes a renewal. A billing agent refunds it in the provider; the family moves to Free per
    brief 14; the refund is audited.
5.  The founder checks MRR and churn for last month without any child data being read.

## Normal flows

**Ticket**: dashboard form → backend stores nothing but a delivery record (ticket id, category, family id,
timestamp) and forwards the form to the helpdesk API → helpdesk replies by email.

**Tier 3 grant**: operator requests access in the admin tool (ticket id, scope, purpose) → the parent gets an
in-app and email request → parent approves (scope can be narrowed) → `support.access_grant.created` audit →
operator views (each view audited) → grant expires or is revoked → `support.access_grant.ended`.
(Privacy review 2026-12: the email carries no approve link; approval happens only in the signed-in dashboard;
all family members are notified; the grant names one operator; parent-initiated grants are preferred, B-4.)

**Manual MFA reset**: per the ADR-0002 runbook, through the authenticated admin entry point (or CLI on a
restricted host until it exists), two operators, ticket-id-only reason, `auth.mfa.reset` with
`ActorType = operator`; with the A-8 safeguards (mailbox proof, 72 h cooling-off and notices, cancellable by any
live session, all sessions revoked, TOTP re-enrolment).

## Failure and recovery flows

-   Helpdesk API down: the ticket is queued in an outbox and retried; the parent sees "sent" only after
    acceptance; after 24 h of failure the parent is shown the public contact address.
-   Identity provider down: operators cannot sign in; there is no local fallback password. A documented
    break-glass operator account (sealed credentials, two-person) exists only for incidents and is alerted on use.
-   A grant expires mid-session: the next request is denied (403 `access_grant_expired`); no cached Tier 3 data in
    the admin UI.
-   An operator leaves: removed in the IdP; sessions end within the idle timeout; roles reviewed quarterly.
-   Analytics job fails: metrics for that day are recomputed on the next run (idempotent per date); no partial day
    is shown as complete.

## Platform and legal constraints

-   Staff access to children's data must be justified under the lawful basis and parental authority analysis of
    the brief 08 legal review; the grant model is designed so the parent's explicit request is the trigger.
-   Data-subject request deadlines (for example one month under GDPR-style laws) apply to export and deletion
    requests that reach support; the legal review confirms which law applies (North Macedonia, target markets).
-   The helpdesk, email and any BI vendor are processors: DPA, region, sub-processors and transfer analysis go into
    the brief 08 review. Recommend EU-hosted vendors.
-   Play Console vitals are Google-side data about our app; using them adds no SDK to the child app.

## Data, entities and API sketch

Module `Support` (schema `support`) and module `Admin` (schema `admin`); analytics schema `analytics` written only
by the analytics job role. ADR-0004 conventions apply.

| Entity | Key fields (sketch) |
|---|---|
| `Operator` | `Id`, `IdpSubject`, `OperatorId` (opaque `op_...`, ADR-0005 pattern), `Roles`, `Active`, `CreatedAt` (no name or email stored; the IdP holds them) |
| `SupportRequestRecord` | `Id`, `FamilyId?`, `TicketId`, `Category`, `CreatedAt`, `ForwardStatus` |
| `AccessGrant` | `Id`, `FamilyId`, `TicketId`, `OperatorId` (required; one named operator, B-4), `Scope` (child ids, categories), `Purpose`, `GrantedByUserId`, `InitiatedBy` (`parent` or `operator`), `GrantedAt`, `ExpiresAt` (default and max 72 h unless a stated need), `RevokedAt?` |
| `MfaResetRequest` | `Id`, `UserId`, `TicketId`, `MailboxConfirmedAt?`, `CoolingOffEndsAt`, `CancelledAt?`, `ExecutedAt?` (A-8) |
| `FeatureFlag` | `Key`, `Description`, `Owner`, `Enabled`, `RolloutPercent?`, `ExpiresAt` |
| `DailyMetric` (analytics) | `Date`, `MetricKey`, `Dimensions` (fixed keys), `Value` |

Parent API (`ParentMfa`, family scope from the token):
-   `POST /api/support/requests` → forwards to the helpdesk; `Idempotency-Key`; body cap 16 KB.
-   `POST /api/support/requests/{id}/diagnostics` (opt-in bundle; fields fixed by schema).
-   `GET /api/support/access-grants`, `POST /api/support/access-grants/{id}/approve`, `.../revoke`.

Admin API: separate host or path prefix behind the operator authentication and network restriction, for example
`/admin-api/...` with its own authorization policies per role. Its design (routes, operator token format,
exposure) needs its own ADR before implementation (required by ADR-0002 for the MFA reset path).

Audit: operator actions use `ActorType = operator` and `Data.operatorId` (ADR-0004), `ActorUserId` = the subject
account, `FamilyId` set, `Data.reason` = ticket id. New schema entries (ADR-0005 decision 4): `admin.search`,
`admin.device.revoked`, `admin.account.suspended`/`unsuspended`, `support.access_grant.created`/`ended`,
`support.tier3.viewed` (`category`, `childRef`), `billing.refund.issued`, `billing.webhook.replayed`,
`admin.flag.changed` (no `FamilyId`). Operator audit is retained at least as long as parent audit (12 months)
and is reviewable by the `PrivacyOfficer`.

## Privacy and security notes

-   Least privilege by default; Tier 3 is closed unless the family opens it. Brief 08 "role-based access and audit
    trail" is satisfied by B-2 to B-6.
-   The operator roster (`operatorId` → person) lives in the IdP / roster document, not in our database or logs
    (ADR-0005 R7).
-   Admin UI: no Tier 3 data in browser storage, no copy/export buttons for Tier 3, `no-store` caching, the same CSP
    rules as the parent dashboard (ADR-0006).
-   Search by exact email only, to prevent browsing the customer base.
-   Analytics: aggregates only, small-cell suppression, no third-party SDKs, no advertising ids. Logs used for
    metrics follow the "no personal data in logs" rule (CLAUDE.md rule 6).
-   Diagnostics bundle: fixed schema validated server-side; unknown fields rejected.

## Acceptance criteria

-   An operator without a family grant gets 403 for every Tier 3 endpoint (test per endpoint, enumerated).
-   No Tier 3 endpoint returns the text of a `child.*` request, even with a grant; only reason code and
    timestamps (test per endpoint; brief 09 revision gate).
-   Every operator action and every Tier 3 view creates an audit row with `ActorType = operator`, `operatorId`,
    ticket id, and `FamilyId`; the family's access history shows it without the operator's identity.
-   A grant expires on time (fake clock) and can be revoked by the parent with immediate effect; a grant without
    a named operator cannot be created; the grant-request email contains no approve link.
-   Operator tokens are rejected on parent and device endpoints and vice versa.
-   The manual MFA reset cannot run without two operators and a ticket id (closes the remaining half of the
    MfaReset gate together with its ADR and runbook), nor before mailbox proof and the end of the 72 h
    cooling-off; a live session can cancel it.
-   Device revocation by support is rejected unless it references a signed-in ticket or an Owner confirmation.
-   The analytics schema contains no family, parent, child or device identifier (schema test), and no breakdown
    cell under 10 families is written, displayed or exported.
-   The child app contains no analytics or crash SDK (dependency check in CI).
-   Help centre covers pairing, permissions, VPN conflicts, gaps, OEM battery settings and billing in
    `mk`/`sq`/`en`.

## Dependencies

Brief 10 (who can grant), brief 12 (grant request notifications), brief 14 (refunds, replay, billing data),
brief 16 (admin network exposure, IdP, monitoring stack), the admin-surface ADR, the helpdesk choice (Q2), the
email provider, the brief 08 legal review.

## Explicit non-goals

-   No unrestricted staff access to child data; no impersonation; no Tier 3 export.
-   No covert diagnostics: nothing is pulled from a child device without the parent sending it.
-   No third-party product analytics, advertising, or tracking SDKs.
-   No AI or automated review of child data by staff tools.

## MVP / later / out-of-scope

| Item | Class |
|---|---|
| Help centre (FAQ, troubleshooting, compatibility, billing) in `mk`/`sq`/`en`; contact form → external helpdesk; privacy-issue route; vulnerability-reporting link | MVP |
| Operator identity via IdP with MFA; roles; minimal read-only admin console (Tier 1/2 search, subscription view, device revoke, webhook replay) | MVP |
| Refunds via the provider dashboard (with role and MFA rules) | MVP |
| Manual MFA reset through an authenticated admin path or CLI, two-person, with A-8 safeguards | MVP (pre-production gate) |
| Family-granted Tier 3 access | MVP if support needs it at launch (Q4); otherwise Phase 2 |
| Opt-in diagnostics bundle | MVP (recommended) |
| Feature flags (in-house), system health views | MVP minimal |
| Business metrics (MRR, ARR, churn, trial conversion, payment failure, sync success, crash rate via Play vitals) | MVP (internal dashboard) |
| Promotion management UI, improved support tools, ticket integration in admin | Phase 2 |
| LTV/CAC reporting, cohort analysis | Phase 2–3 |
| Break-glass Tier 3 access | Out of scope for MVP (manual via privacy officer) |
| Impersonation, Tier 3 export, third-party analytics SDKs | Out of scope |

## Open questions for the product owner (recommended defaults apply until answered)

1.  **Admin surface (Q1)**: separate admin app + admin API behind SSO and network restriction (default), or CLI
    only at launch? Default: CLI for the MFA reset until the admin console exists, then the console. Needs an ADR.
2.  **Helpdesk tool (Q2)**: default an EU-hosted helpdesk with a DPA; tickets never stored in our database.
3.  **Operator IdP (Q3)**: which identity provider (for example the organisation's Google Workspace or Microsoft
    Entra ID)? Default: whichever the company already uses, with phishing-resistant MFA.
4.  **Tier 3 grants at launch (Q4)**: default yes, because rule and sync problems are hard to debug blind; grant
    default and maximum 72 h (up to 7 days only with a stated need, B-4; privacy review 2026-12 replaced
    "default 72 h, max 7 days").
5.  **Support hours and response targets (Q5)**: default business hours CET, first response 2 business days
    (1 for Premium "priority support"), privacy issues acknowledged in 3 business days.
6.  **Crash reporting (Q6)**: default Play Console vitals only (no SDK). A crash SDK would need a DPA, scrubbing
    and disclosure.
7.  **Suspension policy (Q7)**: grounds (fraud, abuse, legal), notice to the parent, appeal route. Default:
    suspension notified with a reason category; data retained; appeal via support.

## Review log

-   2026-12: privacy review changes applied (Tier 3 never includes `child.*` text; device revoke only from
    authenticated requests; manual MFA reset safeguards A-8; Tier 3 grants bound to a named operator, no approve
    link in email, all members notified, parent-initiated preferred, 72 h maximum unless a stated need;
    `admin.search` keyed HMAC; analytics k ≥ 10 at write and export time with limited dimension combinations;
    "MK/AL/EN" replaced by `mk`/`sq`/`en`).
