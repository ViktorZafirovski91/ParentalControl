# ADR-0007: Separate policy, entitlements, and device capability

- Status: **Proposed** (2026-12-01)
- Date: 2026-12-01
- Deciders: solution-architect (proposal); product owner (open questions); security-privacy-reviewer and qa-engineer (gate before Accepted)
- Related: briefs 06 (modules), 11 (policy engine), 13 (architecture brief for this decision), `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md` (plans and lifecycle, written in parallel), 01/03 (device capability), 08 (minimisation); ADR-0004 (module boundaries, family scoping, audit); catalogue section 19

## Context

The first sellable release includes paid plans (brief 14), parent rules
(brief 11), and an Android agent whose enforcement depends on
user-granted permissions and device class (brief 11 feasibility table).
Without an explicit split, three concerns mix: plan checks scattered in
feature code, parent rules silently changed by plan changes, and the
dashboard claiming "blocked" for rules a device cannot enforce. The
catalogue makes this decision mandatory before feature implementation.

Constraints: modular monolith, one `AppDbContext`, module-owned schemas,
cross-module access through public interfaces only, no broker or outbox
yet (ADR-0004); entitlements enforced on the backend (catalogue 11.7);
no child data beyond need (rule 6); the device must never claim more
than it does (rules 2, 3).

## Options

1.  **Inline plan checks.** Each feature checks the plan (`if plan ==
    Premium`). Least code now. Plan logic spreads across modules, plan
    changes need code changes everywhere, and rules get deleted or
    mutated on downgrade. Rejected.
2.  **Three modules with explicit contracts and a server-side compile
    step** (chosen). `Policies` owns rules and compiled per-device
    documents; `Entitlements` exposes feature/limit keys through
    `IEntitlements` and calls change handlers in the same transaction;
    `Devices` owns capability reports and health. A read model in
    `Policies` combines the three into an effective enforcement status.
3.  **Device-side entitlement evaluation.** Send the plan to the device
    and let it decide. Simpler server, but the device becomes a policy
    enforcement point for billing (tamperable), it learns payment state
    (minimisation), and offline devices drift. Rejected.
4.  **External entitlement / feature-flag SaaS.** Mature tooling, but
    another processor of family data (brief 08 legal review), another
    availability dependency, and the entitlement values come from our
    own subscription state anyway. Rejected for now.

## Decision

Option 2.

- **Separation rules**: no module outside `Entitlements`/`Billing`
  references plan codes or subscription states (architecture test);
  rules never store entitlement results; capability never changes rules;
  the device receives no plan data.
- **`IEntitlements`**: `GetAsync`, `CheckFeatureAsync`,
  `CheckLimitAsync` over stable keys (`children.max`, `devices.max`,
  `members.max`, `rules.max`, `rules.screen_time.*`,
  `rules.web_filtering.*`, `collection.web_activity`, `history.days`,
  `alerts.advanced`, `reports.*`). Values come from brief 14.
- **Change propagation without a broker**: `IEntitlementChangeHandler`
  implementations (Policies, Reporting, Alerts) are called in the same
  transaction as the entitlement change and only mark work
  (`NeedsCompile`, history window). Background workers do the rest.
- **Authority**: write-time checks give immediate feedback (403
  `entitlement_required`); the compile-time check is authoritative and
  resolves races with plan changes.
- **Downgrade**: rules become `suspended_by_plan`, never deleted;
  restored on upgrade. Suspension takes effect when the entitlement ends
  (after brief 14's grace period).
- **Collection gating**: the compiled document's `collection` section is
  derived from entitlements, parent settings, and permissions; not
  entitled means not collected.
- **Capability**: devices send capability reports (heartbeat and on
  change); the server derives device health; reports are untrusted input
  that only affect displayed state.
- **Effective enforcement status**: per rule × device, ordered states
  `disabled`, `suspended_by_plan`, `scheduled/expired`, `not_delivered`,
  `failed`, `not_supported`, `needs_permission`, `interrupted`,
  `notify_only`, `applied` (brief 13 section 4). The dashboard shows
  this, not the configured intent.

## Consequences

- One place to change plan contents (brief 14 + `Entitlements`); feature
  modules depend on keys, which are reviewed when added.
- An extra compile step and read model in `Policies`; rule changes reach
  devices asynchronously (brief 11 targets: 60 s p95 with FCM).
- In-transaction change handlers couple the entitlement write to
  handler correctness; handlers must stay cheap (mark only). If handler
  count or cost grows, move to an outbox (new ADR).
- The device stays plan-agnostic, so plan changes never need an app
  update, and the agent cannot be patched to unlock paid features
  server-side.
- Parents see honest statuses ("Warnings only on this device",
  "Interrupted since …"), which may look less impressive than
  competitors' claims but follows rules 2 and 3.

## Alternatives

See Options 1, 3, 4. Also considered: storing a denormalised
"effective rule" table instead of computing status from acks and
capability; rejected because it duplicates truth and goes stale when a
capability report arrives without a policy change.

## What would change this decision

Multiple backend instances or a message broker (move change handlers to
an outbox); a plan model that needs per-child or per-device entitlements
(extend the keys, not the separation); Device Owner support (adds
mechanisms, not states); a legal requirement to keep collected data
beyond the entitlement window (affects collection gating and retention,
brief 13 open question 1).

## Open questions (product owner; defaults apply until answered)

1. Retention vs history entitlement: the single rule is **brief 14 Q9**
   (also brief 13 open question 1). Default after the privacy review
   2026-12: retention = min(parent setting, plan `history.days`); after a
   reduction, hidden data is unused for any purpose and deleted after a
   30-day buffer with notice and "delete now"; 13-month hard cap; subject
   to legal review. (Earlier text here: "plan window + 30 days after
   downgrade, then delete"; superseded by brief 14 Q9.)
2. Suspension timing: default at the end of brief 14's grace period, with
   advance notice.
3. Child-facing text for suspended rules: default neutral, no plan
   details.
4. Free plan domain collection: default none; the open question is
   **brief 14 Q12** (any Free web feature must be collected and fully
   shown, never "collected but hidden").

## Implementation slices (after the device pairing ADR)

- **backend-developer**: E1 `Entitlements` module skeleton with
  `IEntitlements`, keys, a static plan table until brief 14 lands, change
  handlers, architecture test. E2 `Policies` compile step + `collection`
  section + authoritative check. E3 capability report endpoint, health
  derivation. E4 enforcement-status read model and API.
- **android-developer**: A1 capability report (permissions, VPN,
  Private DNS, mechanisms) in heartbeat. A2 per-rule ack with mode.
  A3 honour `collection` gating (no domain collection when off).
- **dashboard-developer**: W1 entitlement hints and 403
  `entitlement_required` handling. W2 enforcement-status per rule and
  device with causes and "since". W3 device health page.

## Review log

- 2026-12-01: Proposed by solution-architect with briefs 10–13.
- 2026-12: privacy review changes applied (open questions 1 and 4 point at brief 14 Q9 and Q12).
