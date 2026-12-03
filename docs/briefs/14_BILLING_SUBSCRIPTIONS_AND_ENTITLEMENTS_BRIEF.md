# Billing, Subscriptions, and Entitlements -- Project Brief

Status: draft for product-owner review (2026-12-01). Source: feature catalogue sections 7.1, 11, 16.3, 18, 19.
Related: 00 (non-goals), 06 (backend), 08 (security, legal), 09 (roadmap, gates),
10_ACCOUNT_AND_FAMILY_MANAGEMENT (family owner, ownership transfer, deletion),
11_POLICY_ENGINE_AND_SCREEN_TIME (rules affected by entitlements),
12_NOTIFICATIONS_AND_REPORTING (billing alerts, delivery),
13_ARCHITECTURE_POLICY_ENTITLEMENTS_CAPABILITIES and ADR-0007 (where the entitlement engine sits),
15_SUPPORT_ADMINISTRATION_AND_ANALYTICS (refunds, revenue metrics), 16_DEPLOYMENT_AND_OPERATIONS (secrets, webhooks, alerts),
17_INTEGRATION_CONTRACTS (API conventions, event envelope, problem codes),
ADR-0004 (family scoping, audit), ADR-0005 (audit schema registry, alerting rules).

If brief 13 / ADR-0007 and this brief disagree about **where** the entitlement engine lives or how the
policy engine consumes it, 13 wins. This brief owns **what** is sold, the subscription lifecycle, and payments.
This brief also owns the **canonical entitlement key table** (FR-1a) and the **lifecycle → entitlement mapping**
(FR-2a); brief 13 references them (cross-brief alignment 2026-12, recorded at the end of brief 13).

## Assumptions (confirm)

-   Child devices are Android only. The child app never sells, prices, or links to a purchase.
-   Languages: Macedonian (`mk`), Albanian (`sq`), English (`en`) for every billing screen, email and invoice
    text (language tags as in briefs 07 and 10).
-   Parent MFA is mandatory (ADR-0002), so every billing endpoint runs under `ParentMfa`.
-   Billing (free + paid plans, payment lifecycle, entitlements) is part of the **first sellable release**.
-   Purchases happen on the **web dashboard** with a hosted checkout from a payment provider.
-   One family per parent in Phase 1 (ADR-0004). The subscription belongs to the **family**, and only
    the family **Owner** can buy, change, or cancel it (brief 10 defines roles).

## Purpose and scope

Sell the product as a subscription with clear, honest plans. Turn plan state into **entitlements** that the
backend enforces centrally. Never let billing state harm a child's data or silently change monitoring.

In scope: plans and limits, lifecycle, purchase/change/cancel flows, the payment-provider abstraction, webhooks,
failed payments, billing screens, the entitlement service contract, expiry and over-limit behaviour, currency,
tax/invoice questions, the Google Play billing question, PCI scope, billing alerts, data model, API sketch.

## Functional requirements

### FR-1 Plans (illustrative; every price and limit is a hypothesis to validate with customers)

| Feature (entitlement key, FR-1a) | Free | Family Plus | Family Premium |
|---|---|---|---|
| Price (monthly) | 0 | EUR 3.99 / MKD tbd | EUR 5.99 / MKD tbd |
| Price (annual, about 2 months free) | 0 | EUR 39.90 / MKD tbd | EUR 59.90 / MKD tbd |
| `children.max` | 1 | 3 | 5 |
| `devices.max` (per family) | 1 | 6 | 10 |
| `history.days` (what the parent can view) | 7 | 30 | 90 |
| App monitoring (catalogue `apps.monitoring`; not gated, no key) | yes | yes | yes |
| `rules.screen_time.basic` / `.advanced` (catalogue `screentime.rules`) | basic | advanced | advanced |
| `collection.web_activity` (catalogue `web.activity`) | **no** (catalogue said "limited"; see FR-1a note) | yes | yes |
| `rules.web_filtering.basic` / `.advanced` (catalogue `web.filtering`) | no | basic | advanced |
| Daily and weekly reports (catalogue `reports.weekly`; not gated, no key) | yes | yes | yes |
| `reports.advanced`, `reports.export` (advanced reports and export) | no | no | yes |
| `alerts.advanced` (catalogue `alerts.level`) | no (basic, safety and health) | no (basic) | yes |
| `support.priority` | no | no | yes |

-   "basic" and "advanced" are defined by brief 11 (rule types, section "Rule types and entitlement keys") and
    brief 12 (alert and report types, section "Entitlement mapping"). This brief only names the keys and values.
-   Safety and transparency features are **never** paywalled: device health, permission and monitoring-gap
    status, device unpaired/offline alerts, the child-device disclosure, data export, deletion, and access
    history are available on every plan and in every lifecycle state.
-   Plans are versioned. A price or limit change creates a new plan version. Existing subscribers stay on their
    version until they change plan or the product owner runs a documented migration with advance notice.

### FR-1a Canonical entitlement keys (single source; brief 13 and every consuming module reference this table)

Keys are an API contract between modules (brief 13 section 2): adding a key is additive; renaming needs an
alias period. Values are per plan version and live in `PlanFeature` (owned by the `Entitlements` module, see
the data sketch). Values marked "hypothesis" are to be validated with customers like the prices.

| Key | Kind | Free | Plus | Premium | Checked by (module, operation) | Notes |
|---|---|---|---|---|---|---|
| `children.max` | limit | 1 | 3 | 5 | Children: add child, restore child | over-limit: FR-9 |
| `devices.max` | limit (per family) | 1 | 6 | 10 | Devices: pairing-code creation **and** pairing completion; reassignment only if a new slot is needed | over-limit: FR-9 |
| `members.max` | limit (adults incl. Owner) | 4 | 4 | 4 | Identity: invitations (R2, brief 10) | brief 10 open question 7; unused before R2 |
| `rules.max` | limit (enabled + disabled rules per family; grants not counted) | 10 | 50 | 200 | Policies: create rule | hypothesis |
| `rules.screen_time.basic` | feature | yes | yes | yes | Policies (brief 11 mapping) | |
| `rules.screen_time.advanced` | feature | no | yes | yes | Policies (brief 11 mapping) | |
| `rules.web_filtering.basic` | feature | no | yes | yes | Policies (brief 11 mapping) | |
| `rules.web_filtering.advanced` | feature | no | no | yes | Policies (brief 11 mapping) | |
| `collection.web_activity` | feature | no | yes | yes | Policies (`collection.domains`), Reporting, Alerts | not entitled = not collected (brief 13 section 5, brief 03 revision) |
| `history.days` | limit (days) | 7 | 30 | 90 | Reporting and Alerts read window; activity retention (Q9) | |
| `alerts.advanced` | feature | no | no | yes | Alerts (brief 12 mapping) | |
| `reports.advanced` | feature | no | no | yes | Reporting (brief 12 mapping) | |
| `reports.export` | feature | no | no | yes | Reporting: CSV/PDF export (R2) | the personal-data export (brief 10) is never gated |
| `support.priority` | feature | no | no | yes | Support: ticket priority tag (brief 15 Q5) | |

-   **Not gated, no key** (every plan, every lifecycle state): app-usage measurement and daily/weekly reports;
    device health, permission and monitoring-gap status; health, offline, unpaired and `policy.not_applied`
    alerts; child help requests, interaction reports and trusted resources (brief 05 revision); emergency
    access (brief 11); the child-device disclosure; data export, deletion, access history; notification
    preferences.
-   **Free and domain activity**: the catalogue's "limited (top domains, today)" would mean collecting domains
    and hiding most of them, which brief 13 forbids ("not entitled" means "not collected"). Free therefore does
    not collect domain activity. If the product owner wants a Free web teaser, it must be defined as something
    that is collected *and* shown in full (open question Q12).
-   Retired catalogue names (`apps.monitoring`, `screentime.rules`, `web.activity`, `web.filtering`,
    `reports.weekly`, `alerts.level`, `policies.max`, `reports.history_days`) are not keys and must not appear
    in code.

### FR-2 Lifecycle states

Internal states of `Subscription.State`. "Entitlements" means which plan's `PlanFeature` set is applied.

| State | Meaning | Entitlements | Parent sees | Exits |
|---|---|---|---|---|
| `Free` | No paid subscription (the default; a family always has exactly one subscription row) | Free | Plan: Free, upgrade option | checkout → `PaymentPending` / `Active`; trial → `Trialing` |
| `Trialing` | Free trial of a paid plan (one per family, ever) | trial plan | Trial ends on date; days left | buy → `Active`; trial end without purchase → `Expired` |
| `PaymentPending` | First payment started but not confirmed (3-D Secure, async method, webhook not yet seen) | **previous** state's (Free, or the current paid plan on an upgrade) | "Payment being confirmed" | confirmed → `Active`; failed/abandoned (24 h) → previous state |
| `Active` | Paid and current | plan | plan, next billing date, amount | renewal failure → `PastDue`; cancel → `Active` + `CancelAtPeriodEnd`; period end with cancel → `Expired` |
| `PastDue` | Renewal charge failed; the provider retries automatically | **plan (unchanged)** | banner "payment failed, update card"; billing alert | retry succeeds → `Active`; retries exhausted → `GracePeriod` |
| `GracePeriod` | Automatic retries exhausted; waiting for the parent to fix payment | **plan (unchanged)** | stronger banner with the date paid features stop | payment fixed → `Active`; grace ends → `Suspended` |
| `Suspended` | Unpaid; the provider invoice is still open and payable | Free (plus the over-limit rules, FR-9) | "Paid features paused; pay to restore" | payment → `Active` (same subscription); after `SuspendedDays` → `Expired` |
| `Cancelled` | Terminal record of a cancellation that has taken effect (kept in history) | n/a (history only) | in history | n/a |
| `Expired` | Paid period, trial or suspension ended without payment | Free (plus FR-9) | "Your plan ended; you are on Free" | new checkout → `PaymentPending` / `Active` |
| `Refunded` | A full refund ended the subscription immediately | Free (plus FR-9) | in history | new checkout |
| `Replaced` | Superseded by another subscription (provider migration, currency change) | n/a (history only) | in history | n/a |
| `Paused` | **Not supported in the first sellable release** (later, if the provider supports it) | -- | -- | -- |

-   A family has **one current** subscription row; terminal rows (`Cancelled`, `Replaced`, `Refunded`,
    `Expired` once superseded) move to `SubscriptionHistory`.
-   Default durations (configurable, validated): provider retry window for `PastDue` up to 7 days;
    `GracePeriodDays` 7; `SuspendedDays` 30. So paid features keep working for up to about 14 days after a
    failed renewal, and nothing is deleted at any point.
-   Every transition is a pure function `(state, event, now) → (state', effects)` in the domain layer, unit
    tested for every row above (invalid transitions are rejected and logged as a reconciliation warning).

### FR-2a Lifecycle → entitlement state mapping (single mapping; brief 13 `EntitlementSet.State` uses it)

`EntitlementSet.State` (brief 13) is a coarse, plan-agnostic view for other modules and the dashboard:
`active` = the applied values are stable; `grace` = paid values still apply but will drop at `NextChangeAt`
unless payment is fixed; `restricted` = paid values are withheld while a payable invoice is open. The
**display status** in the dashboard header (brief 07: active, trial, grace, restricted) comes from
`GET /api/billing/subscription` and is derived as below.

| `Subscription.State` | Values applied | `EntitlementSet.State` | `NextChangeAt` | Display status |
|---|---|---|---|---|
| `Free` | Free | `active` | none | Free |
| `Trialing` | trial plan | `active` | `TrialEnd` | trial |
| `PaymentPending` | previous state's | previous state's | previous state's | previous + "payment being confirmed" |
| `Active` | plan | `active` | period end if `CancelAtPeriodEnd` or a scheduled downgrade, else none | active ("ends <date>" with `CancelAtPeriodEnd`) |
| `PastDue` | plan | `grace` | expected end of provider retries (if known) | grace ("payment failed") |
| `GracePeriod` | plan | `grace` | `GraceEndsAt` | grace ("paid features stop <date>") |
| `Suspended` | Free + FR-9 | `restricted` | `SuspendedUntil` | restricted ("pay to restore") |
| `Expired` | Free + FR-9 | `active` | none | Free ("your plan ended") |
| `Refunded` | Free + FR-9 | `active` | none | Free |
| `Cancelled`, `Replaced` | never the current row | -- | -- | -- |
| `Paused` | not supported | -- | -- | -- |

Over-limit is not a state: the entitlement read model reports it per limit (`overLimit`, brief 17), in any state.

### FR-3 Purchase (Owner only)

View plans → compare → choose monthly (annual later, FR-13) → optional promotion code → hosted checkout
(card details entered only on the provider page) → return to the dashboard → activation → confirmation email
and receipt/invoice (brief 12) → next billing date shown.

### FR-4 Changes (recommended rules)

| Change | When it takes effect | Money |
|---|---|---|
| Free → Plus/Premium | immediately after payment confirmation | full price for the first period |
| Plus → Premium (upgrade) | **immediately** | prorated charge for the rest of the period, shown before confirming |
| Premium → Plus, paid → Free (downgrade) | **at the next renewal** | no refund for the current period; paid features stay until the period ends |
| Monthly → annual | immediately, new annual period starts (proration credit applied) | prorated |
| Annual → monthly | at the next renewal | none |
| Cancel | at the end of the paid period (`CancelAtPeriodEnd`) | none (statutory withdrawal rights: open question Q6) |
| Reactivate | before the period ends: clears `CancelAtPeriodEnd`; after: new checkout | none / new charge |
| Restore previous purchase | "Sync my subscription" fetches the provider state (FR-6 reconciliation) | none |
| Transfer subscription | not supported; see ownership change below | -- |

-   Why: immediate upgrades give the parent what they paid for at once; downgrades at renewal never take
    away something already paid for and avoid refund handling.
-   A downgrade is scheduled, shown ("On 2027-01-14 your plan changes to Plus"), and can be undone before then.
    The over-limit selection (FR-9) is asked **when the downgrade is scheduled**, not at the renewal moment.
-   **Family ownership change** (brief 10, R2): the payment method belongs to a person, so it is never moved.
    The subscription runs to the end of the paid period with `CancelAtPeriodEnd = true`; the new Owner is
    asked to start their own checkout before that date. Both parents are told.
-   **Owner account deletion** (M8 / brief 10): cancels renewal immediately, no new charges; entitlements
    end with the family's deletion.

### FR-5 Payment-provider abstraction

-   Port `IPaymentProvider` in the Billing module, one adapter per provider. Domain code never sees provider SDK
    types. Operations: `CreateCheckoutSession`, `CreateCustomerPortalSession` (payment method, billing
    address, invoices), `PreviewChange`, `ChangePlan`, `CancelAtPeriodEnd`, `Resume`, `Refund(full|partial)`,
    `GetSubscription` and `GetCustomer` (reconciliation), `ParseAndVerifyWebhook(rawBody, headers)`.
-   Every mutating call passes a provider idempotency key derived from our own operation id.
-   Provider ids are stored as opaque strings (`ProviderCustomerId`, `ProviderSubscriptionId`, `ProviderPriceId`).
-   Provider choice is open (Q1). Candidate shapes:
    1.  **Merchant of Record** (the provider is the legal seller and handles VAT, invoices, and much of the
        chargeback work). Least tax work for a small team; higher fees; must support the seller's country,
        EUR and MKD.
    2.  **Payment service provider** (we are the merchant; provider gives checkout, subscriptions,
        invoicing). Lower fees; we own VAT registration, invoice content and fiscal rules.
    3.  **Local acquirer** for MKD cards. Possibly required for MKD pricing; recurring-billing support and
        hosted tokenisation must be verified.
    Recommendation: option 1 if a Merchant of Record accepts the legal entity and supports the currencies;
    otherwise option 2 with an accountant's sign-off on VAT. The abstraction makes a later switch possible,
    but a switch still needs customers to re-enter card details (tokens rarely move between providers).

### FR-6 Webhooks

-   Route `POST /api/billing/webhooks/{provider}`: anonymous (signature is the authentication), excluded
    from CSRF and cookies, body cap (default 64 KB), its own rate-limit bucket, **raw body** read before any
    parsing for signature verification.
-   **Verification**: provider signature (HMAC or public key) over the raw body with a timestamp tolerance
    (default 5 min). Failure → 400, no processing, counter `familysafety.billing.webhook.rejected`
    (tag `reason`), no body logged.
-   **Store, then acknowledge**: insert `WebhookEvent` with unique (`Provider`, `ProviderEventId`), status
    `Received`, then return 2xx. A unique violation (duplicate delivery) returns 2xx without new work.
    Processing runs in a background worker, never inside the provider's HTTP timeout.
-   **Provider is the source of truth; events are triggers.** The worker does not trust the event payload or
    its order. It calls `GetSubscription` and applies the current provider state through the transition
    function. Out-of-order, duplicate and late events therefore converge to the same result. Each
    subscription stores the provider's `LastSyncedProviderVersion` (or event timestamp) and ignores older data.
-   **Atomicity**: subscription state, `SubscriptionHistory` row, the recomputed family entitlement snapshot
    (Billing calls the `Entitlements` module's recalculation in the same transaction, brief 13), the audit
    event, and the outbox rows for alerts (brief 12) commit in **one transaction**. "Payment
    succeeded but entitlement update failed" therefore cannot leave a half state: the transaction rolls back,
    the `WebhookEvent` stays `Failed` with an attempt count, and the worker retries.
-   **Retries**: exponential backoff (1 min → 6 h, max 10 attempts), then `DeadLettered` + alert. A
    dead-lettered event can be replayed by an operator (brief 15) after the fix.
-   **Delayed webhooks**: on return from checkout the dashboard calls `POST /api/billing/sync`, which runs the
    same reconcile for the caller's family. The parent sees activation even if the webhook is late.
-   **Reconciliation job** (hourly for families in non-terminal paid states, daily for all paid families):
    compares provider state with ours, applies differences through the same path, counts mismatches
    (`familysafety.billing.reconcile.mismatch`), alerts above a threshold.
-   **Retention** (privacy review 2026-12; supersedes the earlier "payload kept 30 days"): the raw webhook
    payload is **not stored**. `WebhookEvent` keeps only `ProviderEventId`, `Type`, the provider's event
    timestamp and our processing fields; because the worker re-reads the provider state (`GetSubscription`),
    replay needs only the event id and type. If a provider integration ever needs the payload for replay, it
    is stored **encrypted** and deleted after **7 days**. The row is kept as an idempotency record for 13
    months.

### FR-7 Failed-payment scenarios (each with its outcome)

| Scenario | Outcome |
|---|---|
| First payment fails (declined, insufficient funds, invalid/expired card) | Stays/returns to `Free` (or previous plan); provider page shows the decline; no entitlement change; no billing alert email (the parent is on the page); audit `billing.checkout.failed` |
| 3-D Secure required / abandoned | `PaymentPending` up to 24 h; then back to previous state; abandoned checkouts never charge |
| Renewal fails | `PastDue`; entitlements unchanged; in-app banner + email "payment failed" to the Owner; provider retries |
| Retries exhausted | `GracePeriod` (7 days, entitlements unchanged) → `Suspended` → after 30 days `Expired`; alerts at each step (FR-11) |
| Provider temporarily unavailable at checkout | Checkout start returns 503 `billing_unavailable` with `Retry-After`; nothing created; the dashboard says "try again shortly". Renewals are the provider's job; our reconcile catches up |
| Payment succeeds, webhook delayed | `POST /api/billing/sync` on return, plus reconciliation; never a double charge (the checkout is one provider session) |
| Payment succeeds, entitlement update fails | Transaction rolls back, webhook event retried; reconcile repairs; alert if dead-lettered. The parent is never charged twice |
| Duplicate payment notification | Unique `ProviderEventId` → ignored; reconcile is idempotent |
| Duplicate checkout (double click, two tabs) | `Idempotency-Key` on checkout start returns the same session; a family with an `Active` paid subscription cannot open a new checkout (409 `subscription_exists`; use change plan) |
| Parent cancels during `PastDue`/`GracePeriod` | Open invoice is voided at the provider; state → `Expired` immediately (there is no paid period left); no further retries; Free + FR-9 |
| Subscription ends while child devices are offline | Server computes the new effective policy (brief 11/13); devices keep their last policy until they sync, then apply the new version. Events recorded before the change are still accepted when uploaded (FR-9 item 4). Nothing is deleted. The dashboard shows "pending sync" per device |
| Parent changes payment method | Through the provider portal; if `PastDue`/`GracePeriod`/`Suspended`, the provider retries the open invoice immediately; success → `Active` |
| Refund after a renewal | Full refund of the latest period → `Refunded`, entitlements Free immediately (+ FR-9). Partial refund (goodwill) → state unchanged. Both audited; refunds are done by billing staff (brief 15) |
| Chargeback / dispute | Treated like a full refund for entitlements; account not auto-suspended; flagged for billing staff |
| Card expiring before next renewal | Alert 30 and 7 days before (if the provider exposes expiry) |

### FR-8 Central entitlement service (backend-enforced)

-   One public contract owned by the `Entitlements` module (placement and method names per brief 13 section 2 /
    ADR-0007): `IEntitlements` with
    -   `CheckFeatureAsync(familyId, featureKey) → Allowed | Denied(reason)`
    -   `CheckLimitAsync(familyId, limitKey, requestedTotal) → Allowed | Denied(limit, current, max)`
    -   `GetAsync(familyId) → EntitlementSet { Version, Features, Limits, State, EffectiveAt, NextChangeAt? }`
    The set carries **no plan code** (brief 13 separation rule 1); the plan name shown to parents comes from
    `GET /api/billing/subscription`. (Earlier draft names `Check`, `CheckLimit`, `GetSnapshot` are replaced.)
-   The catalogue's questions map to calls:
    -   Can this family add another child? `CheckLimitAsync(children.max)`
    -   Connect another device? `CheckLimitAsync(devices.max)` at pairing-code creation **and** at pairing completion
    -   Access 90-day history? `GetAsync().Limits["history.days"]` clamps every report query (server side)
    -   Create another policy? `CheckLimitAsync(rules.max)` and `CheckFeatureAsync(rule type feature)` (brief 11)
    -   Use advanced filtering? `CheckFeatureAsync(rules.web_filtering.advanced)`
    -   Export advanced reports? `CheckFeatureAsync(reports.export)` (and `reports.advanced` for advanced content)
-   **Enforced on the backend** in every command and query that uses a gated feature. Angular only mirrors
    the snapshot to hide or explain controls. An architecture test lists every endpoint that needs an
    entitlement and asserts it calls the service (same style as the ADR-0003 endpoint enumeration).
-   **Snapshot table** `entitlements.family_entitlement_sets` (one row per family, `Version` increments; owned and
    written only by the `Entitlements` module, brief 13) is recomputed in the same transaction as any
    subscription change, so reads are one indexed lookup. Billing triggers the recomputation; it never writes the
    table itself.
-   **Limit races**: the limit check and the insert (child, device, policy) run in one transaction under a
    per-family, per-limit lock (for example `pg_advisory_xact_lock` on (family, limit key)), so two parallel
    "add child" calls cannot exceed the limit.
-   **Errors** (problem details, ADR-0001 shape; registry in brief 17): 403 `entitlement_required` with `feature`
    (and `requiredPlan`, filled only by the `Entitlements` module); 403 `plan_limit_reached` with `limit`,
    `current` and `max`. Never 404, never a generic 403.
-   The device never evaluates billing. It receives the **effective policy** (brief 11/13) that already
    reflects entitlements.

### FR-9 Expiry, downgrade, and over-limit behaviour

-   **A lapse never deletes anything.** Child profiles, devices, pairing, rules, alert settings, history and
    audit stay. Retention (brief 08, M7) is the only thing that deletes data; see Q9 for how retention relates
    to the plan's history window.
-   **Paid features**: rules that need a feature the family no longer has are kept but marked
    `suspended_by_plan` (the single status name used by briefs 11 and 13; the earlier draft name
    `inactive_entitlement` is retired); they are not sent to devices and are shown greyed out with the reason.
    They come back unchanged on upgrade.
-   **History**: reports are clamped to the current `history.days`; older data is hidden at once, not deleted
    at the transition. Whether and when it is later deleted by the retention job is the single Q9 rule.
-   **Over-limit families** (for example 3 children and 4 devices on Free). This is the single over-limit rule;
    briefs 11 and 13 reference it:
    1.  **Asked**: when a downgrade is scheduled, at the start of `GracePeriod`, and when the trial-ending alert
        is sent, the Owner is asked to pick which children and devices stay **active** within the new limits
        (`billing.selection_required`, FR-11).
    2.  **Applied** at the instant the limit actually drops (downgrade at renewal; entering `Suspended`,
        `Expired` or `Refunded`; trial end). If no choice was made by then, the default is: the
        earliest-created child, and that child's most recently synced device. Clarifications: deleted
        children are ignored; if the earliest-created child has no paired device, the earliest-created child
        that has one is used instead (so the one active slot is not spent on a child with nothing to monitor);
        ties are broken by the older Guid v7 id; when the new plan allows more than one, further slots are
        filled in the same order (children by creation, devices by most recent successful sync among the
        active children).
    3.  Non-selected children and devices become **paused (plan limit)**, state code `inactive_by_plan`
        (brief 13): the device receives a policy document with no rules and collection off and shows a plain
        status, "Monitoring is paused for this device. Your parent can turn it back on." (no billing or plan
        words, brief 13 open question 3); the server stops accepting new activity for them; and the dashboard
        shows a **monitoring gap**, never zero usage (CLAUDE.md rule 3). Heartbeat, capability reports, policy
        fetch, unpairing and child help requests (brief 05; safety is never paywalled) keep working on a
        paused device.
    4.  **Late uploads from offline devices**: events whose event time is before the pause instant were
        recorded while the family was entitled and are **accepted** when the device uploads them later,
        deduplicated by client event ID (brief 06, project rule 5). Events whose event time is at or after the
        pause instant are rejected per event with `not_entitled`, so the device drops them instead of retrying.
        Event time is judged after correcting by the device's last known server-time offset, with a 5-minute
        tolerance (brief 17). The same rule applies when a collection type ends (for example
        `collection.web_activity`, brief 13). Late events outside the retention window are rejected with
        `outside_retention`.
    5.  The Owner can change the selection at any time (at most once per day per item, to prevent rotation
        abuse), and upgrading resumes everything at once.
    6.  Adding a new child or device stays blocked until the family is within its limits.
-   The child device is never told about billing. The disclosure stays visible in every state.
-   Every change is explained to the parent before it happens (alerts in FR-11) and on the billing screen.

### FR-10 Billing management screens (dashboard)

-   **Plans and compare**: plans, prices in the chosen currency with VAT handling stated (Q5), feature table,
    the honest limitations note (no complete URL or message visibility, brief rule 2).
-   **My subscription**: plan, interval, state with plain text, amount, next billing date, scheduled changes,
    cancel / reactivate / change plan (with proration preview), "Sync my subscription".
-   **Payment method and billing details**: shown as brand + last 4 + expiry; "Change" opens the provider
    portal. Billing address and VAT/tax id (if applicable) are edited on the provider page where possible.
-   **Payment and invoice history**: date, amount, currency, status, invoice/receipt download.
-   **Over-limit selection** screen (FR-9).
-   Co-parents (brief 10, R2) see plan and state read-only; only the Owner sees amounts, payment method and
    invoices. Guardians see neither (brief 10 role table).
-   Every screen in `mk`/`sq`/`en`, with loading, empty, error and offline states (brief 07).

### FR-11 Billing alerts (delivered via brief 12; to the Owner; never to the child device)

Alert type codes are part of the brief 12 alert catalogue (source `billing`, group "billing"). Severities use
the brief 12 scale only (`info`, `attention`, `urgent`); no billing alert is `urgent`.

| Alert type | Trigger | Severity | Channels |
|---|---|---|---|
| `billing.payment_failed` | entering `PastDue` | attention | email + in-app |
| `billing.payment_action_required` | 3-D Secure or similar needed on a renewal | attention | email + in-app |
| `billing.grace_period_started` | entering `GracePeriod` | attention | email + in-app |
| `billing.grace_period_ending` | 2 days before `Suspended` | attention | email + in-app |
| `billing.paid_features_paused` | entering `Suspended` | attention | email + in-app |
| `billing.subscription_expiring` (`reasonCode`: `trial_ending`, `cancel_at_period_end`, `card_expiring`) | trial ends in 3 days; `CancelAtPeriodEnd` and period ends in 7 days; card expiring 30 and 7 days before renewal | info | email + in-app |
| `billing.subscription_expired` (`reasonCode`: `expired`, `refunded`) | entering `Expired`/`Refunded` | attention | email + in-app |
| `billing.selection_required` | over-limit selection needed and not yet made (FR-9 item 1) | attention | email + in-app |
| `billing.history_trim_scheduled` | a Q9 restoration buffer starts after `history.days` dropped | info | email + in-app |
| `billing.payment_received` | `Active` after checkout or renewal | info | email (receipt) + in-app |
| `billing.plan_changed` | upgrade applied; downgrade scheduled or applied | info | email + in-app |

Alerts are deduplicated per (family, alert type, provider invoice or period). Recipient: the Owner only
(co-parents see the plan state on the dashboard, Q11). Web push is used only if the Owner enabled push for the
billing group; quiet hours apply to push, not to email (brief 12). All billing emails above are transactional and
cannot be switched off (brief 12 "billing-critical").

### FR-12 Currency, pricing, promotions

-   Prices are set **per currency** (EUR and MKD), not converted at runtime. Amounts are stored as integer minor
    units with an ISO 4217 code.
-   The currency is chosen at the first checkout from the billing country and is then fixed for that billing
    customer (most providers require this). Changing currency = a new subscription (`Replaced`).
-   Promotions: provider-side coupons referenced by `Promotion` (code, percent or amount, duration in periods,
    expiry, max redemptions, plan restrictions). Validated by the provider at checkout. Referral programmes
    are later.
-   Trial: one per family, recommended 14 days of Premium **without a card** (Q4). Trial abuse control: one
    trial per family and per verified email. Privacy review 2026-12: the "per verified email" check uses a
    **keyed HMAC of the normalised email** (key in the secret store, brief 16 OPS-4), stored in a `TrialRecord`
    with a stated retention (default 24 months after the trial start, subject to the brief 08 legal review) and
    never the email itself; it survives account deletion only for that period and only as the HMAC. If the
    legal review does not accept this, the email criterion is dropped and only "one per family" remains.

### FR-13 Annual plans

The data model supports `Interval = month | year` from day one. Offering annual prices at launch is a product
decision (Q3; catalogue puts it in Phase 2 = release R2, brief 09 revision).

## User scenarios

1.  A parent on Free adds a second child and is told plainly that Free covers one child, with an upgrade link.
2.  A parent upgrades Plus → Premium mid-month, sees the prorated amount, confirms, and advanced filtering is
    available immediately.
3.  A renewal fails because the card expired; the parent gets an email, updates the card in the portal, and
    nothing ever stopped working.
4.  A parent cancels Premium; it keeps working until the period ends, then the family moves to Free, chooses
    which child stays active, and the other child's device shows "paused".
5.  A parent's webhook is delayed by an hour; after checkout the dashboard still shows the plan as active
    because the return flow reconciles.
6.  A tablet was offline when the family's plan lapsed and it became paused; when it reconnects, the usage it
    recorded before the pause is uploaded and shown, and nothing recorded after the pause is stored.

## Normal flows

**Checkout**: `POST /api/billing/checkout-sessions` (Owner, `Idempotency-Key`) → backend validates plan,
currency, promotion; creates/reuses `BillingCustomer` (provider customer with no data beyond what checkout
needs); creates the provider checkout session with metadata `familyId` and our operation id; state →
`PaymentPending`; returns `checkoutUrl` → parent pays on the provider page → provider redirects to
`/billing/return?session=...` → dashboard calls `POST /api/billing/sync` → `Active` → snapshot recomputed →
dashboard refreshes entitlements → confirmation email via outbox (brief 12).

**Renewal**: the provider charges → webhook → worker reconciles → `Active` with the new period → receipt.

**Downgrade**: `POST /api/billing/subscription/change` with the lower plan → provider schedules the change at
period end → `ScheduledChange` stored → over-limit selection requested if needed → at renewal the webhook
applies it.

## Failure and recovery flows

Covered in FR-6 and FR-7. In addition:
-   **Our API down during a renewal**: the provider retries webhook delivery for days; reconciliation repairs
    any gap after recovery.
-   **Database restore to an earlier point** (brief 16): run full reconciliation for all paid families before
    reopening billing endpoints (runbook step).
-   **Clock and time**: all billing times are provider timestamps or our UTC `TimeProvider`; period boundaries
    come from the provider, never from local midnight. Displayed in the parent's timezone.
-   **Entitlement mismatch** detected (snapshot differs from what the subscription implies): the snapshot is
    recomputed from the subscription and the mismatch is counted and alerted; never silently ignored.

## Platform and legal constraints

-   **PCI DSS scope**: card data never touches our servers, logs or database. Only provider-hosted checkout and
    portal pages (redirect, not a self-hosted form or iframe we control), aiming for the smallest
    self-assessment scope (SAQ A or the provider's equivalent; confirm with the provider). We store provider
    ids and, for display only, card brand, last 4 digits and expiry month/year.
-   **Google Play (research item R-1)**: the child app is distributed through Play. Google's Payments policy
    generally requires Play Billing for digital goods sold **in** the app, allows apps that only consume a
    service bought elsewhere, and restricts in-app links or calls to action toward other payment methods except
    in specific regional programmes. Our design: the child app sells nothing, shows no prices, no upgrade
    buttons and no links to purchase; purchase happens only in the parent web dashboard. This must be
    **verified** against the Payments policy current at submission time, for every target market (North
    Macedonia, EEA countries, others), including whether any child-app text about plan limits counts as a call
    to action. A future parent Android app would need its own analysis (Play Billing or a regional
    alternative). Owner: product owner + Play policy review (brief 08).
-   **Tax and invoices (needs legal and accounting input, Q5)**: VAT registration and rates for B2C digital
    services sold to consumers in North Macedonia and in EU member states (including EU OSS rules), whether
    prices are shown VAT-inclusive, invoice/receipt content and numbering, MK fiscal requirements, and the
    record-retention period for invoices and payment records. A Merchant of Record provider would take most
    of this on.
-   **Consumer law (Q6)**: right of withdrawal for digital services, cancellation and renewal-reminder rules,
    and refund obligations differ by market; the cancellation flow must be as easy as the purchase flow.
-   **Minors**: only a parent (adult account holder) can pay. Nothing on the child device can start a payment.

## Data, entities and API sketch

Module `Billing`, Postgres schema `billing` (ADR-0004 conventions: Guid v7, `DateTimeOffset` UTC,
`FamilyId` first in composite indexes, no cross-module navigation, audit through `IAuditLog` in the same
transaction). Entitlement entities live in module `Entitlements`, schema `entitlements` (brief 13); Billing
depends on `Entitlements` (one direction) to trigger recomputation.

| Entity | Key fields (sketch) |
|---|---|
| `SubscriptionPlan` | `Code` (`free`, `plus`, `premium`), `Version`, `Interval`, `Currency`, `AmountMinor`, `ProviderPriceId`, `IsPublic`, `ValidFrom/To` |
| `PlanFeature` (module `Entitlements`) | `PlanCode`, `PlanVersion`, `FeatureKey` (FR-1a keys only), `Value` (bool or int) |
| `Subscription` | `Id`, `FamilyId` (unique for the current row), `PlanCode`, `PlanVersion`, `Interval`, `State`, `CurrentPeriodStart/End`, `TrialEnd?`, `CancelAtPeriodEnd`, `ScheduledChange?`, `GraceEndsAt?`, `SuspendedUntil?`, `ProviderSubscriptionId?`, `LastSyncedProviderVersion`, `RowVersion` |
| `SubscriptionHistory` | `SubscriptionId`, `FamilyId`, `FromState`, `ToState`, `Cause` (enum), `OccurredAt`, `ProviderEventId?` |
| `FamilyEntitlementSet` (snapshot, module `Entitlements`) | `FamilyId` (PK), `Version`, `Features`, `Limits`, `State`, `EffectiveAt`, `NextChangeAt?` (brief 13; no plan code exposed through `IEntitlements`) |
| `EntitlementSelection` (module `Entitlements`) | `FamilyId`, `SubjectType` (child, device), `SubjectId`, `Active`, `ChangedAt`, `PausedAt?` (over-limit choice and the pause instant used by FR-9 item 4) |
| `BillingCustomer` | `FamilyId`, `OwnerUserId`, `Provider`, `ProviderCustomerId`, `Currency`, `Country` (2 letters) |
| `PaymentMethod` (display copy) | `BillingCustomerId`, `Brand`, `Last4`, `ExpMonth`, `ExpYear`, `IsDefault` |
| `Payment` | `FamilyId`, `ProviderPaymentId`, `AmountMinor`, `Currency`, `Status`, `RefundedMinor`, `CreatedAt` |
| `PaymentAttempt` | `PaymentId`, `AttemptedAt`, `Outcome`, `FailureCode` (provider code, no free text) |
| `Invoice` | `FamilyId`, `ProviderInvoiceId`, `Number`, `AmountMinor`, `TaxMinor`, `Currency`, `Status`, `PeriodStart/End`, `HostedUrl?` |
| `Promotion` | `Code`, `ProviderCouponId`, `Kind`, `Value`, `DurationPeriods`, `ExpiresAt`, `MaxRedemptions`, `PlanCodes` |
| `WebhookEvent` | `Provider`, `ProviderEventId` (unique pair), `Type`, `ProviderEventAt`, `ReceivedAt`, `Status`, `Attempts`, `NextAttemptAt`, `LastErrorCode`; no raw payload (FR-6 retention; only if a provider needs it for replay: `PayloadEncrypted`, deleted after 7 days) |
| `TrialRecord` | `FamilyId`, `EmailHmac` (keyed HMAC, never the email), `TrialStartedAt`, `DeleteAfter` (FR-12) |
| `IdempotencyRecord` | `FamilyId`, `UserId`, `Key`, `Operation`, `RequestHash`, `ResponseHash`, `CreatedAt` (24 h; shared convention, brief 17) |

Not stored: card numbers, CVC, bank details, full billing address (kept at the provider; we keep country only).

API (all `ParentMfa`, family scope only from the token, ADR-0004; mutations require the `Owner` role):

| Route | Notes |
|---|---|
| `GET /api/billing/plans` | Plans for the family's currency (or `?currency=`). Public pricing page is static content, not this endpoint |
| `GET /api/billing/subscription` | Current state, display status (FR-2a), scheduled change, next billing date. Co-parent: no amounts |
| `GET /api/family/entitlements` | Entitlement read model for the dashboard (owned by `Entitlements`, brief 13; shape in brief 17). Replaces the earlier draft route `GET /api/entitlements` |
| `POST /api/billing/checkout-sessions` | `{ planCode, interval, currency, promotionCode? }`, `Idempotency-Key` required → `{ checkoutUrl, expiresAt }`; 409 `subscription_exists`; 503 `billing_unavailable` |
| `GET /api/billing/subscription/change-preview?planCode&interval` | proration preview |
| `POST /api/billing/subscription/change` | `Idempotency-Key`; upgrade immediate, downgrade scheduled |
| `POST /api/billing/subscription/cancel` / `.../reactivate` | idempotent |
| `POST /api/billing/portal-sessions` | `{ portalUrl }` for payment method, address, tax id |
| `POST /api/billing/sync` | reconcile own family; rate-limited (for example 6 per minute per family) |
| `GET /api/billing/payments`, `GET /api/billing/invoices`, `GET /api/billing/invoices/{id}/document` | paged; 404 for another family's id |
| `PUT /api/family/entitlements/selection` | over-limit selection (Owner; owned by `Entitlements`). Replaces the earlier draft route `PUT /api/billing/entitlement-selection` |
| `POST /api/billing/webhooks/{provider}` | anonymous, signature-verified (FR-6); needs an ADR-0001 endpoint-enumeration allow-list entry |

-   Idempotency: `Idempotency-Key` (UUID) stored per (family, user, operation, key) for 24 h; a replay with the
    same body returns the stored result, with a different body 422 `idempotency_key_reused` (shared convention,
    brief 17).
-   Audit events (registered in the ADR-0005 schema registry, `FamilyId` required, allow-listed keys only):
    `billing.checkout.started`, `billing.checkout.failed`, `billing.subscription.state_changed` (`from`, `to`,
    `cause`), `billing.subscription.change_scheduled`, `billing.subscription.cancel_requested`,
    `billing.subscription.reactivated`, `billing.refund.issued` (`actorType = operator`). Entitlement changes are
    audited once, by the `Entitlements` module, as `entitlements.changed` (`version`, `previousVersion`, `cause`),
    and selections as `entitlements.selection.changed` (brief 13); the earlier draft names
    `billing.entitlements.changed` and `billing.selection.changed` are retired. Webhook-driven events use
    `ActorType = system`.

## Privacy and security notes

-   Billing data is the parent's data, kept apart from child data (separate schema, no joins into activity
    tables). Analytics read billing aggregates only (brief 15).
-   Never log webhook bodies, provider payloads, emails, billing addresses, card fields, or checkout URLs (they
    can carry session tokens). Log event ids, types, counts, outcome codes.
-   Webhook signing secrets and provider API keys come from the secret store (brief 16), never from config
    files or environment variables printed at startup. Separate keys per environment; test-mode keys can never
    be loaded in production (startup guard, same pattern as the ADR-0005 environment guard).
-   The provider receives the minimum: the Owner's email (for receipts, if the provider must send them), the
    billing country, and opaque `familyId` metadata. No child data, ever.
-   The provider is a processor (or a separate controller if Merchant of Record); a DPA and the transfer
    analysis go into the brief 08 legal review.
-   **Merchant of Record** (privacy review 2026-12): if chosen, the MoR is named in the privacy notice as a
    **separate controller** for the payment, tax and invoice data it collects; the contract and our
    configuration exclude any **marketing use** of parent data received through our checkout, and we send it
    nothing beyond the checkout minimum above.
-   Billing mutations are Owner-only and MFA-protected. Consider step-up (recent MFA) for cancel and payment
    method changes later.

## Acceptance criteria

-   Every state in FR-2 has a unit-tested transition table, and every state has defined entitlements and a
    defined FR-2a mapping.
-   Every endpoint that uses a gated feature calls the entitlement service (architecture test), and a family
    over its limit gets 403 `plan_limit_reached` from the API even if the dashboard is bypassed.
-   Two parallel "add child" calls at the limit never both succeed.
-   Duplicate, out-of-order, delayed and replayed webhooks all converge to the provider state; an invalid
    signature is rejected and nothing is processed.
-   A failed entitlement update rolls back the whole webhook transaction and is retried; no double charge in
    any FR-7 scenario.
-   Expiry, refund, suspension and downgrade delete no child, device, rule, or history row at the transition
    (test asserts row counts before and after); any later trim happens only in the retention job under the Q9
    rule, after its buffer and notice.
-   Over-limit families get the selection flow; paused devices produce a visible monitoring gap, not zero usage.
-   A device paused while offline uploads events recorded before the pause instant and they are stored once;
    events after the pause instant are answered `not_entitled` and not stored.
-   No card data, webhook payload, email or checkout URL appears in logs (extend the ADR-0005 secret-in-logs
    test with billing sentinels).
-   No raw webhook payload is stored (schema test on `WebhookEvent`); no email in clear in `TrialRecord`.
-   The child app contains no price, purchase flow, or purchase link (Play review checklist item).
-   All billing screens and emails exist in `mk`, `sq` and `en`.

## Dependencies

Brief 10 (Owner role, ownership transfer, deletion), brief 11 and 13 / ADR-0007 (effective policy,
entitlement placement), brief 12 (email and in-app delivery, outbox), brief 15 (refunds, replay, revenue
metrics), brief 16 (secrets, webhook ingress, alerting), brief 17 (problem codes, idempotency, event
envelope), an email provider (receipts and alerts), the payment provider decision (Q1), legal and accounting
review (Q5, Q6), Play policy review (R-1).

## Explicit non-goals

-   No in-app purchases in the child app; no selling to children.
-   No storing or processing card data ourselves.
-   No paywall on safety, transparency, export, deletion or access history.
-   No deletion of child data as a consequence of non-payment.
-   No crypto, bank-transfer invoicing, or B2B/school licensing in the first sellable release.

## MVP / later / out-of-scope

| Item | Class |
|---|---|
| Free, Plus, Premium monthly; lifecycle states except `Paused`; checkout; upgrade/downgrade/cancel/reactivate; webhooks + reconciliation; entitlement service; over-limit flow; billing screens; billing alerts; EUR pricing | MVP (first sellable release) |
| MKD pricing | MVP if the chosen provider supports MKD settlement; otherwise later (Q2) |
| Free trial | MVP (recommended), card-less (Q4) |
| Promotion codes | MVP minimal (provider coupons); campaigns later |
| Annual plans | Later (Phase 2 = R2) unless the product owner pulls it in (Q3) |
| Referral discounts, introductory pricing | Later (R2) |
| Regional pricing, more providers | Later (R4) |
| Pause subscription, subscription transfer between families | Later / if provider supports (R2 or later) |
| Parent Android app purchases (Play Billing) | Out of scope until a parent app exists |
| B2B, schools, invoicing by bank transfer | Out of scope |

## Open questions for the product owner (recommended defaults apply until answered)

1.  **Payment provider (Q1)**: which provider and legal entity country? Default: a Merchant of Record if one
    accepts the entity and supports EUR (and MKD); else a PSP with accountant sign-off. Needs research on
    availability for a North Macedonian entity.
2.  **Prices and MKD (Q2)**: EUR 0 / 3.99 / 5.99 are hypotheses. MKD prices are set separately (not FX). Default:
    validate with 10–20 target parents before launch; set MKD at a rounded local price point.
3.  **Annual plans at launch (Q3)**: default no (Phase 2), model ready.
4.  **Trial (Q4)**: default 14-day Premium trial, no card, one per family.
5.  **VAT and invoices (Q5)**: VAT registration, inclusive pricing display, invoice format, MK fiscal rules,
    record retention. Default: show VAT-inclusive consumer prices; no launch until an accountant signs off.
6.  **Consumer law (Q6)**: withdrawal right, refund policy. Default: cancel any time effective at period end,
    plus whatever the legal review requires (for example a 14-day withdrawal right).
7.  **Grace durations (Q7)**: default up to 7 days of provider retries + 7-day grace + 30-day suspension.
8.  **Over-limit default (Q8)**: default selection = earliest child + its most recently synced device (with the
    FR-9 clarifications); paused items stop collection and enforcement; events recorded before the pause are
    still accepted when uploaded late. Alternative: keep everything working read-only and only block new
    additions (simpler, weaker plan differentiation).
9.  **Activity retention vs plan window (Q9)**. This is the **single rule** for briefs 13 (open question 1),
    14 and ADR-0007 (open question 1). Data minimisation (brief 08) argues against storing 90 days for a family
    that can see 7. Options: (a) plan-independent retention (one fixed period for every family, for example
    90 days; a lapse never shortens storage; simplest, keeps more data on Free); (b) retention follows the plan
    window: stored activity data (usage, domain observations, enforcement facts, alerts other than child
    requests, daily aggregates) is kept for the current `history.days`; when `history.days` drops, older data is
    hidden at once and is deleted by the M7 retention job after a **30-day restoration buffer**, with notice to
    the Owner when the buffer starts (`billing.history_trim_scheduled`, FR-11); an upgrade within the buffer
    restores visibility. **Default: (b), subject to the brief 08 legal review.** Under either option profiles,
    devices, rules, settings, audit (12 months), billing records (legal period) and child requests (12 months,
    brief 05 revision) are never trimmed by plan. The trim is a deletion path: it belongs to the M7 retention
    job, is covered by the M8 deletion ADR, and is re-applied after a backup restore (brief 16 OPS-7).
    **Privacy review 2026-12 (refines default (b); still subject to the legal review):** effective retention =
    **min(parent retention setting, plan `history.days`)**, so a parent can always keep less than the plan
    allows; during the 30-day buffer the hidden data is **not used for any purpose** (no reports, alerts,
    analytics, exports or support views) and the Owner's notice offers **"delete now"**; a **13-month hard
    cap** applies to every stored activity record on every plan. Child requests follow the brief 05 revision
    privacy review (text 90 days after acknowledgement or 6 months; reason code and timestamps 12 months), not
    "12 months" as written above.
10. **Google Play (R-1)**: confirm the "child app sells nothing" approach against the current Payments policy in
    every target market before the first Play submission.
11. **Co-parent billing visibility**: default plan and state only; amounts, invoices and payment method
    Owner-only; billing alerts to the Owner only. Applies from R2, when co-parents exist (brief 10).
12. **Free plan and web activity (Q12)**: default Free collects no domain activity (FR-1a). Alternative: a Free
    web feature that is collected and fully shown (for example 1-day history), never "collected but hidden".
13. **Rule and report differentiation (Q13)**: `rules.max` values (10 / 50 / 200) and which reports are
    `reports.advanced` in R1 (brief 12 mapping) are hypotheses. Default: as in FR-1a and brief 12; review with
    the price validation (Q2).

## Review log

-   2026-12: privacy review changes applied (no raw webhook payload storage; trial-abuse email check as keyed
    HMAC with stated retention or dropped; Merchant of Record as separate controller without marketing use;
    Q9 refined: min of parent setting and plan window, unused hidden data, "delete now", 13-month cap).
