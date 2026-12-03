# Angular Parent Dashboard -- Project Brief

## Purpose

Give parents a clear overview of a child's digital activity, safety
alerts, and configured limits.

## Main screens

1.  Overview: screen time, application usage, domain activity, device
    health.
2.  Applications: per-app duration, sessions, trends.
3.  Websites: observed domains, categories, timestamps, detection
    confidence.
4.  Alerts: severity, explanation, source, parent action.
5.  Parental policies: schedules, limits, category rules, exceptions.
6.  Devices: pairing, permissions, VPN status, last synchronization.
7.  Privacy and audit: collected data, retention, access history.

## Technology

Angular with standalone components, Signals for view state, RxJS for
asynchronous streams, typed API clients, and SignalR for live alert
updates.

## UX principles

-   Make missing permissions and monitoring gaps obvious.
-   Distinguish observed facts from estimates and classifications.
-   Avoid alarmist wording and unsupported conclusions.
-   Provide clear explanations for every alert and parent action.
-   Support mobile and desktop layouts and accessible controls.

## Acceptance criteria

A parent can pair a device, understand its monitoring status, inspect
daily/weekly reports, manage supported policies, and review alerts
without needing technical knowledge.

## Revision 2026-12

Additions only; the text above stays normative. Related: ADR-0006
(dashboard foundation), briefs 10, 11, 12, 13,
`14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`, 17 (API
conventions, problem-code registry, read models).

### Languages (from the start)

-   Macedonian (`mk`, Cyrillic), Albanian (`sq`), English (`en`) in the
    first release. Every user-visible string is externalised from the
    first feature screen on; no hard-coded text, no string
    concatenation for sentences, ICU plural/select rules, locale-aware
    dates, times, numbers, and durations.
-   Language comes from the parent's account setting (brief 10), then
    the browser, then `en`. Switching does not lose state.
-   Server problem codes are mapped to localized texts client-side
    (already keyed on `code`, ADR-0006); server texts are never shown
    raw.
-   The i18n mechanism (compile-time `@angular/localize` per locale vs a
    runtime library) is decided in a dashboard ADR before the second
    feature screen; it must work under the strict CSP.
-   Release gate: no missing keys in any of the three locales (build
    check); translations reviewed by native speakers.

### Loading, empty, error, offline states

-   Every data view has four designed states: loading (skeleton, no
    layout jump), empty (explains why and what to do, e.g. "No device
    paired yet – Pair a device"), error (calm text, retry, `traceId`
    available for support), offline (browser offline banner; cached
    view is marked as possibly outdated; actions disabled with a
    reason).
-   503 `service_busy` and 429 show "busy, try again" and honour
    `Retry-After` (ADR-0005).

### Data freshness

-   Every activity view shows when its data was last updated per device
    ("Ana's phone: synced 12 min ago"; "tablet: last synced 2 days
    ago"), and reports show "Data up to <time>" (brief 12).
-   Device health states and monitoring gaps (brief 13) are shown next
    to the data they affect, never only on the Devices screen.

### Enforcement status

-   Rules show the **effective** status per device (brief 13 section 4):
    "Waiting for device", "Active", "Warnings only on this device",
    "Needs <permission>", "Interrupted since …", "Not active on your
    current plan". The UI never says "blocked" for `notify_only`.
-   Rule editor shows the conflict preview from `POST
    /api/rules/preview` and who created conflicting rules (brief 11).

### Family and child management screens

-   Family: members and roles, invitations (send, revoke), leave,
    ownership transfer, family settings (name, time zone, language),
    family activity log, family deletion (brief 10; multi-parent parts
    are Phase 2).
-   Children: list, add (nickname, preset avatar, age band, time zone),
    edit, age-band preset diff, remove with restore window, devices per
    child, reassign device.
-   Account: change password, change email, sessions (revoke one or
    all), access history (rendered by `ActorType`, ADR-0001/0004),
    data export, account deletion with grace-period banner.

### Subscription status

-   Header/home shows plan and status (active, trial, grace, restricted)
    and next important date; plan name and display status come from
    `GET /api/billing/subscription` (mapping in brief 14 FR-2a); billing
    screens are defined in
    `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`.
-   Feature gates use `GET /api/family/entitlements` for hints and
    handle 403 `entitlement_required` and 403 `plan_limit_reached` with
    an explanation and an upgrade path (Owner) or "ask the family owner"
    (other roles). The UI never hides data that exists without saying
    why.

### Notification preferences

-   Per alert group: channels, minimum severity, frequency; per-child
    overrides; quiet hours; daily/weekly summary settings; enable or
    disable web push for this browser (the browser's endpoint is removed
    on sign-out) (brief 12).
-   Alert inbox: filters, read/unread per parent, acknowledge, dismiss,
    delivery status per alert, live updates through SignalR.

### Export

-   Report export (CSV, PDF; Phase 2) and personal data export (MVP,
    brief 10) as background jobs with status and single-use download.

### Additional acceptance criteria

-   All screens pass with `mk`, `sq`, and `en`, including long Albanian
    and Cyrillic strings, without truncation of key information.
-   Each data view has loading, empty, error, and offline states covered
    by component tests.
-   Every activity number on screen has a visible freshness indicator
    and, where applicable, a gap indicator.
-   Entitlement denial is handled on every feature route without a
    broken screen.

### Classification

| Item | Class |
|---|---|
| i18n mk/sq/en, four data states, freshness, enforcement status | MVP |
| Child management, account settings, sessions, access history, data export, deletion | MVP |
| Subscription status and entitlement handling | MVP |
| Notification preferences, inbox, web push | MVP |
| Family member management (invites, roles, transfer) | Later (Phase 2) |
| Report export CSV/PDF, child comparison | Later (Phase 2) |

### Privacy review 2026-12: offline state and browser storage

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. It makes "cached view" in the offline state above
precise; everything else above stays normative.

-   The "cached view" of the offline state is the data **already in
    memory** in the open tab (Signals/RxJS state). It is never persisted:
    no child, activity, alert, report or help-request data is written to
    `localStorage`, `sessionStorage`, IndexedDB, Cache Storage or a
    service-worker cache. After a reload while offline, the view shows
    the offline state without data.
-   The web-push service worker (brief 12) handles only the minimal push
    payload (alert id and a generic localized text; no alert group or
    type, brief 12 and brief 17 IC-13), caches **no API responses**, and
    fetches nothing on behalf of the page; details are loaded after
    sign-in through the normal API calls.
-   Acceptance: an automated test (brief 09 revision gate) signs in,
    loads every data view, and asserts that Web Storage, IndexedDB and
    Cache Storage contain no child, activity or alert data.

### Review log

-   2026-12: privacy review changes applied.
