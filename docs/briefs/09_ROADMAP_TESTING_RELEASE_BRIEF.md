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
