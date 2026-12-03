# Integration Contracts -- Project Brief

Status: draft for product-owner and team review (2026-12-01), written by solution-architect in the cross-brief
consistency pass. Related: 01, 02, 03 (device data), 05 revision (child requests), 06 (backend, idempotency,
event fields), 07 (dashboard, problem codes), 08 (minimisation), 10 (account, family, reassignment), 11 (policy
document, ack, conformance vectors), 12 (alerts, push, SignalR), 13 (entitlements, capability, enforcement
status), 14 (entitlement keys, over-limit, idempotency), 15 (operator surface), 16 (versioning, CI, metrics);
ADR-0001 (error model, tokens, L-e), ADR-0003 (endpoint enumeration tests), ADR-0004 (scoping, audit), ADR-0005
(audit schema registry, EventIds, 503), ADR-0006 (dashboard client), ADR-0007; the device pairing ADR (to be
written).

## Assumptions (confirm)

-   One repository holds the backend, the dashboard and the Android agent; all three pipelines run in the same CI
    (brief 16 OPS-2). Contracts are therefore checked in-repo, not through an external broker.
-   The dashboard is served same-origin with the API and deployed together with it (ADR-0001, ADR-0006). The
    Android agent is released through Google Play on its own schedule, so old agents talk to new servers for
    weeks (brief 16 OPS-10).
-   Languages `mk`, `sq`, `en`: every problem code and every device-facing status has localized text on its
    client; servers never send display text that a client shows raw (brief 07).
-   Parent MFA is mandatory; device credentials and operator credentials are separate principals (ADR-0001 L-e,
    brief 15 B-1).
-   Billing and entitlements are in R1, so entitlement contracts exist from Phase A (brief 09 revision).

## Purpose and scope

Define the shared contracts between backend modules and between the Android agent, the backend and the
dashboard, so the three can be built in parallel slices and still fit: API conventions, the error-code registry,
idempotency, pagination, time and versioning fields, family scoping, the device authentication and pairing
contract (as a list of what the pairing ADR must decide), the device ingestion envelopes, the policy document and
its acknowledgement, the shared conformance vectors, dashboard read models, notification payload minimisation,
audit and log naming, and how all of this is tested in CI.

Out of scope: the behaviour behind each contract (owned by the briefs referenced in each section), the operator
admin API (its own ADR, brief 15), and the pairing protocol details (pairing ADR).

## Functional requirements

### IC-1 Routes, naming and versioning

**Route families** (canonical; brief 06 "API examples" are superseded by this map):

| Prefix | Principal | Owner brief | Examples |
|---|---|---|---|
| `/api/auth/*` | anonymous / cookie / bearer (ADR-0001) | 10, ADR-0001/0002 | `register`, `login`, `email/verify`, `token/refresh` |
| `/api/me/*` | parent (the caller's account) | 10, 12 | `sessions`, `password`, `notification-preferences`, `push-endpoints` |
| `/api/family/*` | parent (the caller's single family) | 10, 13, 14 | `GET /api/family`, `members`, `invitations`, `entitlements`, `entitlements/selection`, `activity`, `exports` |
| `/api/children/{childId}/*` | parent | 10, 11, 12, 13 | `rules`, `reports`, `enforcement-status`, `extensions`, `emergency-access`, `presets/apply` |
| `/api/rules/{ruleId}`, `/api/alerts/*` | parent | 11, 12 | `preview`, `history`, `read`, `acknowledge` |
| `/api/devices/{deviceId}/*` | parent (device resources seen by the parent) | 10, 13 | `GET /api/devices`, `health`, `reassign`, `DELETE` (unpair) |
| `/api/billing/*` | parent (Owner for mutations); webhook anonymous + signature | 14 | `subscription`, `checkout-sessions`, `webhooks/{provider}` |
| `/api/support/*` | parent | 15 | `requests`, `access-grants` |
| `/api/device/*` | **device** (the calling device itself) | 11, 13, 17, pairing ADR | `pair`, `heartbeat`, `policy`, `policy/ack`, `events/batch`, `assignment`, `fcm-token` |
| `/hubs/family` | parent (SignalR) | 12 | `alertCreated`, `enforcementStatusChanged` |
| `/admin-api/*` | operator | 15 (own ADR) | not designed here |

Mapping of the brief 06 examples: `POST /api/devices/pair` → parent `POST /api/children/{childId}/pairing-codes`
plus device `POST /api/device/pair` (pairing ADR); `GET /api/devices/{id}/status` →
`GET /api/devices/{id}/health`; `POST /api/activity/app-usage/batch` and `POST /api/activity/domains/batch` →
`POST /api/device/events/batch` (IC-8); `GET /api/reports/daily|weekly` →
`GET /api/children/{childId}/reports?period=`; `GET /api/policies`, `PUT /api/policies/{id}` →
`/api/children/{childId}/rules`, `/api/rules/{ruleId}`.

**Naming**: lowercase kebab-case path segments, plural collections, singular for "the caller's own" resource
(`/api/family`, `/api/device`); JSON properties camelCase; enum values snake_case strings; ids are Guid v7 in
canonical lowercase hyphenated form; amounts are integer minor units plus an ISO 4217 code (brief 14); durations
are integer seconds unless the domain fixes another unit in the field name (`minutes` in brief 11 limits).
Optional fields are omitted rather than sent as `null` in responses; the server ignores unknown request
properties on parent endpoints (ADR-0001).

**Versioning**:
-   **Parent API**: unversioned paths. The dashboard ships with the API; changes are additive; a removal is
    announced one release ahead and the dashboard's version check prompts a reload (brief 16 OPS-10).
-   **Device API**: every request carries `FS-Agent-Version` (semantic app version) and `FS-Agent-Contract`
    (`<major>.<minor>` of the device contract). The server supports the current and the previous **minor** of the
    current major (brief 16 OPS-10). Additive changes bump the minor; a breaking change needs a new major under a
    new prefix (`/api/device/v2/...`) and its own ADR. An unsupported contract or an agent below the minimum
    version gets 426 `agent_upgrade_required` with `minAgentVersion`; the agent shows a plain "please update"
    screen and keeps enforcing its last policy.
-   **Event and document schemas**: every event type and the policy document carry an integer `schemaVersion`
    (project rule 5). The server accepts the current and the previous version of each event type and compiles
    the highest policy-document version the device declares in its capability report.

### IC-2 Principals and family scoping

| Principal | Scope source (only) | Never from | Cross-family access |
|---|---|---|---|
| Parent | `ICurrentParent.FamilyId` (`fid` claim) and `FamilyRole` | route, query, body | 404, never 403 (ADR-0004) |
| Device | `ICurrentDevice` (`DeviceId`, `FamilyId`, current `ChildId` from `DeviceAssignment`), built from the device credential (pairing ADR) | body (device requests carry no `deviceId` or `familyId`) | impossible by construction; mismatched ids → 404 |
| Operator | none implicit: every admin request names the family and is checked against role and grant (brief 15) | parent or device tokens | 403 `access_grant_expired` / role denial |

Tokens of one principal type are rejected on every other surface (ADR-0001 L-e, brief 15 acceptance criteria);
the ADR-0001 endpoint-enumeration test is extended to device and operator endpoints with their own fallback
policies.

### IC-3 Error model and problem-code registry

-   RFC 9457 problem details as in ADR-0001: `type` = `https://familysafety.local/problems/<code>` (host replaced
    once a domain exists), `title`, `status`, extension members `code` (stable snake_case) and `traceId`, plus the
    code's documented extension members. `ValidationProblemDetails.errors` keys are field names and values are
    error **codes**, never echoed input. Clients key on `code` only (brief 07).
-   **Registry**: `docs/specs/api/problem-codes.md` lists every code with HTTP status, extension members, owner
    module, and the source decision. Each backend module declares its codes in one constants class; a CI test
    asserts that every code the backend can emit is in the registry, that codes are unique, and that every code
    has a dashboard i18n key in `mk`, `sq`, `en` (device-facing codes: an Android string resource in all three).
    A code is never reused for a different meaning; retired codes stay listed as retired.
-   **Ownership**: the module that emits a code owns it; "Platform" codes are owned by the host infrastructure.
    Adding or changing a code is a contract change (IC-15) and needs a DEVLOG entry.

Initial registry content:

| Code | HTTP | Owner | Extension members | Source |
|---|---|---|---|---|
| `validation_failed` | 400 | Platform | `errors` | ADR-0001 |
| `not_found` | 404 | Platform | | briefs 11, 12 |
| `version_conflict` | 412 | Platform | | briefs 10, 11, 12 |
| `precondition_required` | 428 | Platform | | this brief (missing `If-Match` on a versioned update) |
| `idempotency_key_reused` | 422 | Platform | | brief 14, IC-4 |
| `payload_too_large` | 413 | Platform | | ADR-0001 |
| `rate_limited` | 429 | Platform | `Retry-After` header | ADR-0001 |
| `service_busy` | 503 | Platform | `Retry-After` header | ADR-0005 |
| `csrf_header_missing` | 403 | Identity | | ADR-0001 |
| `mfa_required` | 403 | Identity | | ADR-0001 |
| `invalid_credentials` | 401 | Identity | | ADR-0001 |
| `account_locked` | 423 | Identity | `retryAfter` | ADR-0001 |
| `invalid_mfa_code` | 401 | Identity | `attemptsRemaining` | ADR-0001/0002 |
| `mfa_challenge_expired` | 401 | Identity | | ADR-0001/0002 |
| `mfa_unavailable` | 503 | Identity | | ADR-0005 |
| `invalid_refresh_token`, `refresh_token_superseded`, `refresh_token_reused`, `session_expired` | 401 | Identity | | ADR-0001 |
| `email_already_registered` | 409 | Identity | | ADR-0001; **retired** when email verification ships (brief 10) |
| `mfa_already_enabled`, `mfa_setup_not_started`, `mfa_setup_expired` | 409 | Identity | | ADR-0002 |
| `token_invalid` | 400 | Identity | | brief 10 |
| `family_not_empty`, `invitation_not_pending`, `ownership_transfer_required`, `email_change_failed` | 409 | Identity | | brief 10 |
| `entitlement_required` | 403 | Entitlements | `feature`, `requiredPlan?` | briefs 13, 14 |
| `plan_limit_reached` | 403 | Entitlements | `limit`, `current`, `max` | briefs 13, 14 |
| `range_too_large` | 400 | Reporting | `maxDays` | brief 12 |
| `subscription_exists` | 409 | Billing | | brief 14 |
| `billing_unavailable` | 503 | Billing | `Retry-After` header | brief 14 |
| `access_grant_expired` | 403 | Support (admin API) | | brief 15 |
| `agent_upgrade_required` | 426 | Devices | `minAgentVersion` | this brief (proposed; pairing ADR confirms) |
| `pairing_code_invalid` | 400 | Devices | | proposed; pairing ADR confirms (one code for unknown, expired, used) |
| `device_revoked` | 401 | Devices | | proposed; pairing ADR confirms (unpaired or removed device) |

`rule_not_supported` (brief 11) is a **status** in a 2xx rule response and in enforcement status, not a problem
code. Per-event ingestion results (IC-8) are statuses, not problem codes.

### IC-4 Idempotency

-   **Parent creating POSTs**: optional `Idempotency-Key` header (UUID), **required** where brief 11/14/15 say so
    (checkout sessions, plan change, extensions, support requests). Stored per (family, user, operation, key) for
    24 h with a hash of the request body and the stored response. Same key and body → the stored response;
    same key, different body → 422 `idempotency_key_reused`; a concurrent duplicate waits for or returns the first
    result (unique constraint on the record).
-   **What the idempotency store keeps** (privacy review 2026-12; makes "the stored response" above precise): the
    response status, a **hash** of the response body and the **id of the created resource**; a replay re-reads the
    resource through the normal, family-scoped query. Where a response cannot be rebuilt that way, the stored
    body is **encrypted** at rest. Response bodies with child data or free text are never stored in clear.
-   **Device writes**: idempotent by the client-generated `eventId` (Guid v7) per device (project rule 5); policy
    acks by (`deviceId`, `policyVersion`) (brief 11); heartbeats by `eventId`. A duplicate is answered as success
    (`duplicate`), never as an error.
-   **Provider webhooks**: unique (`Provider`, `ProviderEventId`) (brief 14).
-   **Outbound side effects** (email, push, provider calls): an idempotency key per delivery or operation
    (briefs 12, 14).

### IC-5 Pagination, filtering, concurrency

-   Collections that can grow (alerts, access history, family activity, payments, invoices) use **cursor**
    paging: `?limit=` (default 50, max 200) and `?cursor=` (opaque, validated, never a raw offset); response
    `{ items: [...], nextCursor: string | null }`. Order is fixed per endpoint (newest first for histories).
-   Time filters are instants, half-open `[from, to)`. Report periods use local dates plus the child's policy
    time zone (brief 12).
-   Versioned updates (child profile, family settings, rules, notification preferences) use `ETag` /
    `If-Match`: mismatch → 412 `version_conflict`; missing → 428 `precondition_required`.

### IC-6 Time, time zone and schema-version fields

-   Instants: ISO 8601 UTC with `Z`, millisecond precision. Local dates `YYYY-MM-DD` and local times `HH:mm` are
    always accompanied by an IANA `timeZone`; offsets alone are never used.
-   Every device-originated record carries `eventId`, `eventTime` (instant), `timeZone` (IANA zone of the device
    at that time) and `schemaVersion`; the server adds `receivedAt` from its `TimeProvider` and stores all of
    them (project rule 5). Batches carry `sentAt` and the device's last known `clockOffsetMs`
    (server minus device), so skew is visible and the server can judge event time (IC-8).
-   Day boundaries for budgets and reports are computed in the **child's policy time zone** (brief 11, 12), not
    the device's.
-   Server-side expiries use the server `TimeProvider` only (ADR-0004).

### IC-7 Device authentication and pairing contract (pairing ADR still to be written)

Contract fixed here, whatever the ADR chooses: device calls use `Authorization: Bearer <device token>` with a
device-only audience and key (or a required token-type claim, ADR-0001 L-e); no cookies and no CSRF header on
`/api/device/*`; TLS only; scope only from `ICurrentDevice`; device tokens never pass `Parent`/`ParentMfa`, and
parent or operator tokens never pass the device policy.

**The pairing ADR must decide**:
1.  **Credential shape and lifetime**: a non-exportable key pair in Android Keystore with short-lived device
    access tokens obtained by a signed challenge (recommended to evaluate first), or a long-lived opaque secret
    with rotation; server-side storage as hash or public key only; rotation cadence.
2.  **Token separation (L-e)**: separate audience and signing key (recommended) vs token-type claim; the
    device authorization policy, its fallback, and the extended endpoint-enumeration test.
3.  **Pairing flow**: parent creates a code (`POST /api/children/{childId}/pairing-codes`, Owner/CoParent);
    code length, alphabet and QR content; TTL (for example 10 min); single use; per-code attempt limit, per-IP
    and per-family rate limits plus the edge rule (brief 16 OPS-9); `devices.max` checked at code creation **and**
    at completion (brief 14 FR-8); what the device must show before completing (disclosure version shown and
    accepted, recorded).
4.  **Device identity**: server-issued Guid v7 `deviceId`; behaviour on reinstall, factory reset, or pairing
    the same physical device twice; what is shown to the parent.
5.  **`ICurrentDevice`** and the global `IFamilyOwned` query-filter decision deferred by ADR-0004.
6.  **Unpair, child removal and reassignment**: what the device receives (`device_revoked`), local purge,
    credential rotation on reassignment and the 7-day upload window for pre-reassignment events on the old
    credential (brief 10).
7.  **FCM registration**: `PUT /api/device/fcm-token`, rotation, encryption at rest, deletion on unpair.
8.  **Heartbeat cadence**, offline thresholds (briefs 12, 13) and how `clockOffsetMs` is computed.
9.  **Minimum agent version** and the `agent_upgrade_required` rules (IC-1).
10. **Attestation** (for example Play Integrity): default not in R1; privacy and Play implications if added.
11. **Device rate limits and body caps** for ingestion (IC-8 defaults below as the starting point).
12. **Audit events**: `device.pairing_code.created|expired`, `device.paired`, `device.unpaired`,
    `device.reassigned`, `device.credential.rotated` (schemas per IC-14).
13. **Problem codes**: confirm `pairing_code_invalid`, `device_revoked`, `agent_upgrade_required` (IC-3).

### IC-8 Event ingestion envelope (device → backend)

**Decision**: one typed batch endpoint for all device facts, `POST /api/device/events/batch`, instead of one
endpoint per type (brief 06 examples). Reasons: one offline queue, one retry and acknowledgement path, one
idempotency rule, ordered upload, and a schema registry per event type on the server. Heartbeat and policy ack
stay separate endpoints because they return data the device needs at once (server time, policy version).

Request (gzip allowed; body cap 512 KB after decompression; at most 500 events):

```json
{
  "batchId": "0193a5f2-…",
  "sentAt": "2026-12-01T10:15:00.123Z",
  "clockOffsetMs": -1200,
  "events": [
    {
      "eventId": "0193a5f1-…",
      "type": "app_usage.interval",
      "schemaVersion": 1,
      "eventTime": "2026-12-01T09:00:00.000Z",
      "timeZone": "Europe/Skopje",
      "payload": { "packageName": "org.example.app", "start": "2026-12-01T09:00:00.000Z",
                   "end": "2026-12-01T09:12:30.000Z", "quality": "measured" }
    }
  ]
}
```

Response 200 (also when some or all events are rejected):

```json
{
  "batchId": "0193a5f2-…",
  "receivedAt": "2026-12-01T10:15:01.004Z",
  "serverTime": "2026-12-01T10:15:01.004Z",
  "policyVersion": 42,
  "results": [ { "eventId": "0193a5f1-…", "status": "accepted" } ]
}
```

-   **Per-event status**: `accepted`; `duplicate` (already stored; success); `rejected` with `reason` ∈
    `validation_failed`, `unknown_type`, `unsupported_schema`, `not_entitled`, `outside_retention`. The device
    deletes an event from its queue on `accepted`, `duplicate` or any `rejected` (all rejections are permanent);
    it retries the whole batch only on network errors, 5xx, 429 or 503 (exponential backoff with jitter,
    honouring `Retry-After`). Envelope errors return 400 `validation_failed` and the device keeps the events.
-   **Device local queue** (privacy review 2026-12): the Room queue is **capped** both by age (events older than
    the family's retention window are dropped; the window is sent in the policy document) and by size (a fixed
    maximum per event type; the oldest non-`child.*` events are dropped first and the drop is reported as a gap).
    The queue and all cached child data are **purged on unpair, child removal and reassignment** (IC-7 item 6,
    brief 10). A `child.*` event's content is deleted from Room as soon as it is `accepted` or `duplicate` (brief
    05 revision). **Release builds have no verbose logging**: no event content, domain, package name or message
    reaches Logcat.
-   `batchId` is for correlation and metrics only; idempotency is per `eventId`.
-   **Entitlement and pause rules** (brief 14 FR-9 item 4, brief 13): the server corrects `eventTime` by
    `clockOffsetMs` and allows 5 minutes of tolerance. Events before the pause or entitlement end are accepted
    when uploaded late; later ones are `not_entitled`. Events more than 5 minutes in the future after correction
    are `validation_failed`. Events older than the family's retention window are `outside_retention`.
    `child.*` events are never `not_entitled` (safety is never paywalled).
-   **Attribution**: the server attributes each event to the child assigned to the device at `eventTime`
    (`DeviceAssignment`, brief 10), including late uploads; the old credential after a reassignment may upload
    only events with event time before the reassignment instant (brief 10).
-   **Storage**: `eventId`, `deviceId`, `familyId`, `childId`, `type`, `schemaVersion`, `eventTime`, `timeZone`,
    `receivedAt`, batch `clockOffsetMs`; payload columns per type. `FamilyId` first in indexes (ADR-0004).

Initial event types (payloads are the minimum; full JSON Schemas live in `docs/specs/schemas/events/`):

| Type | Payload (minimum) | Rules / brief |
|---|---|---|
| `app_usage.interval` | `packageName`, `appLabel?`, `start`, `end`, `quality` (`measured`/`estimated`) | brief 02; the server builds daily aggregates in the policy time zone |
| `domain.observation` | `domain` (lowercase, A-label; minimised on the device to eTLD+1 plus at most one label, brief 03 revision), `bucketStart`, `bucketMinutes`, `count`, `detection` (`dns`), `action` (`observed`/`blocked`), `ruleId?`, `ruleRevision?`, `attributedPackage?` (optional, **off by default** until the brief 03 attribution test passes; then only when reliably attributable) | brief 03; only when `collection.domains = on`; never for trusted support resource domains |
| `enforcement.web_block_summary` | `ruleId`, `ruleRevision`, `bucketStart`, `bucketMinutes`, `count` (no domain) | brief 13 section 5; used when filtering runs but domain collection is off |
| `enforcement.block_shown` | `packageName`, `reasonCode`, `ruleId?`, `ruleRevision?` | brief 11; feeds `app.blocked_attempt` |
| `enforcement.budget_threshold` | `budgetRef`, `threshold` (75/90/100), `localDate` | brief 11 `BudgetThresholdEvent` |
| `permission.changed` | `permission` (`usage_access`, `vpn_consent`, `notifications`, `overlay`, `battery_optimization`), `state` (`granted`/`missing`) | briefs 01, 13; gap timelines and coverage |
| `monitoring.paused`, `monitoring.resumed` | `cause` (code) | brief 01 open question 2026-12 / brief 11 OQ1 decide who may pause |
| `device.clock_changed` | `kind` (`clock`/`time_zone`), `deltaSeconds?`, `newTimeZone?` | brief 11 |
| `child.help_request` | `reason` (picklist code), `message?` (≤ 500 chars, child-written) | brief 05 revision; urgent; sent with expedited work |
| `child.interaction_report` | `reason`, `appPackage?` (chosen by the child), `message?` | brief 05 revision |
| `child.check_in_response` | `checkInId`, `answer` (code) | brief 05 revision (R2) |


**Trusted support resources (privacy review 2026-12, normative):** opening the trusted support resource list or any resource creates no event of any type, and the dashboard shows no counter for it.

### IC-9 Heartbeat and capability report

`POST /api/device/heartbeat`: body = the brief 13 section 3 capability report plus `eventId`, `eventTime`,
`timeZone`, `schemaVersion`, and `supportedDocumentSchemaVersions`. Response:
`{ serverTime, policyVersion, deviceState: "active" | "inactive_by_plan", minAgentVersion? }`. Idempotent by
`eventId`. Never entitlement-gated. Reports are untrusted input: validated enums and ranges; they only change
displayed state (brief 13).

### IC-10 Policy document and acknowledgement

`GET /api/device/policy` (`If-None-Match: "<policyVersion>"` → 304, else 200 with `ETag`):

```json
{
  "schemaVersion": 1,
  "policyVersion": 42,
  "issuedAt": "2026-12-01T10:00:00.000Z",
  "serverTime": "2026-12-01T10:00:00.000Z",
  "policyTimeZone": "Europe/Skopje",
  "deviceState": "active",
  "collection": { "usage": "on", "domains": "off", "notificationCounts": "off" },
  "essentialApps": { "packages": ["com.example.dialer"] },
  "rules": [
    { "id": "0193…", "revision": 3, "type": "downtime", "scope": "child",
      "subject": { "kind": "bedtime" },
      "windows": [ { "start": "21:00", "end": "07:00", "days": [1,2,3,4,7] } ],
      "allowedDuringWindow": ["com.example.maps"] }
  ],
  "integrity": { "alg": "sha-256", "hash": "<base64url over the RFC 8785 canonical form without 'integrity'>" }
}
```

-   Contains only entitled, active-or-future rules for this device's child (brief 11, 13). **Never** contains
    plan, price, payment, rule `name`/`description` (parent free text; the agent renders each rule from its type
    in the child's language), or activity data. A schema test asserts these fields are absent (brief 13).
-   Unknown optional fields are ignored by the agent; an unknown rule `type` is acknowledged per rule as
    `not_supported`; an unknown document `schemaVersion` or a hash mismatch → the agent keeps the previous
    document and acks `failed` (`unsupported_schema` / `invalid_document`) (brief 11).
-   Child display data the agent needs for the disclosure (nickname, preset avatar, language) comes from
    `GET /api/device/assignment`, not from the policy document, so snapshots do not retain it.
-   Ack: `POST /api/device/policy/ack` `{ policyVersion, eventId, eventTime, timeZone, schemaVersion,
    documentStatus: "applied" | "failed", failureReason?, results: [ { ruleId, revision, status: "applied" |
    "needs_permission" | "not_supported" | "failed", mode?: "enforce" | "notify_only", reasonCode? } ] }`;
    idempotent by (`deviceId`, `policyVersion`).
-   FCM data message to the device: `{ "type": "policy_changed", "policyVersion": 42 }` only (IC-13).

### IC-11 Shared conformance vectors

-   Location `docs/specs/policy-vectors/` (brief 11), organised as `v<documentSchemaVersion>/<area>/<name>.json`
    with a `README.md` describing the format. One file per case:
    `{ id, description, document, instant, target: { kind: "app", packageName } | { kind: "domain", domain },
    domainCategories?, usage: { deviceSecondsToday, apps: { <package>: seconds } }, expected: { decision,
    reason, ruleId? } }`.
-   The backend test project and the Android unit tests both enumerate the same directory (Android via a Gradle
    test-resources source set pointing at the repo path; no copies). Both must pass 100 % (brief 11 acceptance).
    A precedence change is a vector change first, reviewed by backend and Android.
-   Vectors use synthetic package names and domains only (no real child data).

### IC-12 Dashboard read models and realtime events

`GET /api/family/entitlements` (all roles that can view the family; brief 13):

```json
{
  "version": 7, "state": "active", "effectiveAt": "…Z", "nextChangeAt": null,
  "features": { "rules.web_filtering.basic": true, "collection.web_activity": true },
  "limits": { "children.max": { "max": 3, "current": 2, "overLimit": false },
              "history.days": { "max": 30 } },
  "selectionRequired": false,
  "historyAvailableFrom": "…Z"
}
```

No plan code, price or payment state (the plan name and display status come from `GET /api/billing/subscription`,
brief 14 FR-2a). Keys are exactly the brief 14 FR-1a keys.

`GET /api/children/{childId}/enforcement-status`:
`{ computedAt, rules: [ { ruleId, revision, devices: [ { deviceId, state, cause?, mode?, since, deliveredVersion?,
lastSeenAt? } ] } ] }` with `state` from the brief 13 section 4 list.

`GET /api/devices/{deviceId}/health`:
`{ state, causes: [], gaps: [ { measure, cause, since } ], lastHeartbeatAt, lastSyncAt, policy: { latestVersion,
ackedVersion?, status: "current" | "pending" | "stale" | "device_offline" } }` with `state` from the brief 13
section 3 list.

SignalR `/hubs/family` (group from the token's `fid`; `access_token` redacted in logs, ADR-0001 L9): events
`alertCreated`, `alertUpdated`, `enforcementStatusChanged`, `deviceHealthChanged`, `entitlementsChanged`. Payloads
carry ids, a type and a version only; the dashboard refetches through REST, so authorization stays in one place.

### IC-13 Notification payload minimisation

| Channel | Allowed content | Never |
|---|---|---|
| Web push to a parent browser (FCM) | `alertId`, localized generic title/body; child nickname only with the parent's opt-in (brief 12 Q1) | alert `group`, type or severity, any child-request marker (privacy review 2026-12; details are fetched after sign-in), domain, app name, facts, child message, plan or payment data |
| Email | localized template, totals in summaries, a dashboard link (plus a single-use token where the flow needs one, brief 10); nickname only with opt-in | domains, app names, child messages and `child.*` reasons, alert facts, card data |
| FCM data to a child device | `type` ∈ {`policy_changed`, `assignment_changed`, `check_in_available` (R2)} and `policyVersion` | rule content, child data, plan or billing data |
| SignalR | ids, event type, version | content of any kind |

Each payload has a JSON Schema with `additionalProperties: false` in `docs/specs/schemas/payloads/`; tests build
every template and validate the payload against it (brief 12 acceptance criteria).

### IC-14 Audit and log naming

**Audit event types** (ADR-0004 `EventType`, max 100 chars): `<prefix>.<object>[.<detail>].<event>`, lowercase
ASCII, snake_case segments, the last segment a past-tense verb or state (`created`, `revoked`,
`deletion_scheduled`). Docs may group siblings with `|` (`policy.rule.created|updated`); code never does.

| Prefix | Owner module | Examples |
|---|---|---|
| `auth` | Identity | `auth.login.failed`, `auth.email.verified` |
| `family` | Identity | `family.member.joined`, `family.settings.updated` |
| `child` | Children | `child.created`, `child.restored` |
| `device` | Devices | `device.paired`, `device.reassigned` |
| `policy` | Policies | `policy.rule.updated`, `policy.extension.granted` |
| `entitlements` | Entitlements | `entitlements.changed`, `entitlements.selection.changed` |
| `billing` | Billing | `billing.subscription.state_changed`, `billing.refund.issued` |
| `alert` | Alerts | `alert.acknowledged` |
| `notifications` | Notifications | `notifications.preferences.updated` |
| `report` | Reporting | `report.exported` |
| `privacy` | Privacy | `privacy.export.requested` |
| `support` | Support | `support.access_grant.created`, `support.tier3.viewed` |
| `admin` | Admin | `admin.search`, `admin.flag.changed` |

-   A module writes only its own prefixes; a new prefix is added to this table first. Every event type is
    registered in the ADR-0005 decision 4 schema registry (`FamilyId` required or not, keys, value rules) before
    first use; `FamilyId` is required for every family-scoped event.
-   **`Data` allow-list conventions**: ids (Guid), enumerated codes (`OneOf`), bounded integers (`IntRange`),
    version numbers, and only the anchored, length-capped patterns of ADR-0005 (ticket id, `operatorId`). Never
    emails, names, nicknames, free text, domains, package names, rule names, amounts or card fields, tokens, or
    IP addresses (client info lives only in the dedicated columns, off until the legal review).
-   **Actors**: `ActorType` ∈ `parent`, `anonymous`, `system`, `operator`; `ActorUserId` is the subject account
    on anonymous, system and operator events (ADR-0001, ADR-0004). Devices are not audit actors in R1: device
    facts are events (IC-8), not audit rows; adding a `device` actor type needs an ADR.
-   **Log EventId ranges** (`LoggerMessage`, fixed ids; existing: Infrastructure 1–999, Identity 1000–1999): Audit
    2000–2999, Children 3000–3999, Devices and pairing 4000–4999, Activity ingestion 5000–5999, Policies
    6000–6999, Entitlements 7000–7999, Billing 8000–8999, Alerts 9000–9999, Notifications 10000–10999, Reporting
    11000–11999, Classification 12000–12999, Privacy 13000–13999, Support and Admin 14000–14999. Each module
    states its range in its log class header; an architecture test checks that ids are unique and inside the
    module's range.
-   **Metrics**: `familysafety.<module>.<name>`, tags from fixed sets only, never a user, family, device or child
    id (brief 16 OPS-5).

### IC-15 Contract artefacts and contract testing

**Options considered**: (A) consumer-driven contracts (Pact) between the dashboard, the agent and the API;
(B) schema snapshots: the backend's generated OpenAPI documents and hand-maintained JSON Schemas committed under
`docs/specs/`, checked for drift and breaking changes in CI, with shared fixtures validated by every consumer;
(C) generated clients only. **Decision: B**, optionally with C for TypeScript types. Pact adds a broker and
three-language tooling for consumers that live in the same repository and the same CI run; B catches the same
drift there with less machinery. Revisit (switch to A) if the clients move to separate repositories or release
trains, a third-party client appears, or contract bugs keep reaching staging despite B.

| Artefact | Location | Checked by |
|---|---|---|
| OpenAPI, parent API | `docs/specs/api/openapi-parent.json` (generated at build) | backend CI: regenerate and fail on an uncommitted diff; breaking-change check against the last release tag |
| OpenAPI, device API | `docs/specs/api/openapi-device.json` | same; a breaking change without a new major fails CI; android-developer review required |
| Problem-code registry | `docs/specs/api/problem-codes.md` | backend test (emitted ⊆ registry, unique), dashboard test (i18n key in mk/sq/en), Android test (device-facing codes) |
| Event, heartbeat, ack, policy-document schemas and fixtures | `docs/specs/schemas/` and `docs/specs/fixtures/` | backend serializer tests produce output that validates; Android unit tests parse every fixture and validate what they produce |
| Payload schemas (push, email model, FCM data, SignalR) | `docs/specs/schemas/payloads/` | backend template tests |
| Policy conformance vectors | `docs/specs/policy-vectors/` | backend and Android CI (IC-11) |
| Audit schema registry | code (ADR-0005 decision 4) | existing schema-matrix and pattern architecture tests |

-   Every contract change is in the same pull request as the code that implements it and gets a DEVLOG entry.
    The serving module owns its contract; device contract changes need android-developer review; dashboard-facing
    changes need dashboard-developer review (CODEOWNERS once CI exists).

## User scenarios

1.  A dashboard developer adds the enforcement-status screen using only `docs/specs/api/openapi-parent.json` and
    the fixtures, before the backend endpoint is deployed.
2.  An Android developer adds a field to `app_usage.interval`; the schema bump (v1 → v2, additive) is reviewed,
    the server accepts v1 and v2, and older agents keep working.
3.  A backend change accidentally renames `deviceState`; the device OpenAPI breaking-change check fails the pull
    request.
4.  A tablet offline for three days uploads 1,800 events in four batches; 12 were already stored from an earlier
    interrupted upload and come back `duplicate`; nothing is double counted.

## Normal flows

1.  Device: queue facts in Room → upload batches (`events/batch`) on WorkManager schedule or expedited for
    `child.*` → delete per-event results → heartbeat → if `policyVersion` advanced, fetch policy → apply → ack.
2.  Dashboard: load read models through REST → subscribe to `/hubs/family` → refetch on events.
3.  CI: build → generate OpenAPI → diff against `docs/specs` → breaking-change check → run fixtures and vectors in
    all three pipelines → problem-code registry tests.

## Failure and recovery flows

-   **Partial batch**: invalid events are rejected individually; the rest are stored; the device never resends
    rejected events.
-   **Lost response**: the device resends the batch; every event comes back `duplicate`.
-   **Clock skew or manual clock change**: `clockOffsetMs` correction and the 5-minute tolerance; implausible
    future times rejected; `device.clock_changed` recorded (brief 11).
-   **Old agent after a server upgrade**: the previous minor stays supported; beyond that, 426
    `agent_upgrade_required`, and the agent keeps enforcing its last policy.
-   **Schema drift between pipelines**: caught in CI by the snapshot and fixture checks, never in production.
-   **Device credential revoked while events are queued**: 401 `device_revoked`; the agent purges per the pairing
    ADR (brief 10 child removal) and tells the child plainly.

## Platform constraints

WorkManager batching and Doze delay uploads (brief 01); FCM data messages are best-effort (brief 11 polling
fallback); request bodies from devices are compressed to save data (brief 09 data budgets); browsers cannot set
`FS-Agent-*` headers on device routes, which is irrelevant because devices are not browsers.

## Data / entities and API sketch

New shared items only (behaviour entities live in their briefs): `docs/specs/` tree (above);
`IdempotencyRecord` convention (family, user, operation, key, request hash, response status, response hash and
created resource id, or an encrypted response where it cannot be rebuilt; 24 h; IC-4); per-module problem
code constants; per-module audit schema registrations; per-module EventId ranges. Device endpoints:
`POST /api/device/pair` (pairing ADR), `POST /api/device/heartbeat`, `GET /api/device/policy`,
`POST /api/device/policy/ack`, `POST /api/device/events/batch`, `GET /api/device/assignment`,
`PUT /api/device/fcm-token`.

## Privacy and security notes

-   Device payloads carry the minimum per type (IC-8 table); free text exists only in child-written requests
    (brief 05) and is never logged, never in audit `Data`, never in push or email.
-   No `deviceId`/`familyId` in device request bodies: scope comes only from the credential, so a stolen batch
    cannot be replayed into another family.
-   Contract artefacts and vectors contain synthetic data only.
-   Problem details never echo input; `traceId` is the only correlation id clients see.
-   Push, email and FCM payload schemas forbid extra properties, so a new field needs a reviewed schema change.
-   The device keeps the minimum locally: a capped queue, purged on unpair or reassignment, and no verbose
    logging in release builds (IC-8).

## Acceptance criteria

-   Every backend route matches the IC-1 route map and naming; an architecture test lists routes per prefix and
    principal, and token-type separation is tested for parent, device and operator surfaces.
-   Every problem code the backend can emit is in the registry and localized in `mk`, `sq`, `en`.
-   Replaying the same batch three times stores each event once; a mixed batch returns per-event results in order.
-   A device paused or downgraded while offline: pre-pause events stored once; later ones `not_entitled`;
    `child.*` events always accepted.
-   The policy document schema test proves the absence of plan, billing, free-text and child-display fields.
-   Conformance vectors run unchanged in backend and Android CI.
-   The OpenAPI snapshot and breaking-change checks run on every pull request; a deliberate breaking change to a
    device route fails CI.
-   Every push, email and FCM payload validates against its `additionalProperties: false` schema; the web-push
    schema has no `group` property.
-   Audit event types follow IC-14 and are registered; log EventIds are unique and in range.
-   The idempotency store holds no response body with child data in clear (schema test).
-   Android tests: the local queue respects its age and size caps, is empty after unpair or reassignment, and a
    release build emits no event content to Logcat.

## Dependencies

Pairing ADR (IC-7), brief 16 CI (OPS-2) for the pipelines, briefs 11–14 for the behaviour behind each contract,
ADR-0005 decision 4 (audit schema registry), ADR-0006 (dashboard problem-code mapping).

## Explicit non-goals

-   No public or third-party API in R1; no API keys for external clients.
-   No device-side entitlement data, no plan data in any device payload.
-   No GraphQL, gRPC or message broker for these contracts in R1 (brief 06: add only on measured need).
-   No contract broker service in R1.

## Classification

| Item | Class |
|---|---|
| Route map, naming, problem-code registry, idempotency, pagination, time fields, family scoping | MVP (Phase A) |
| OpenAPI snapshot + breaking-change check, registry tests | MVP (Phase A) |
| Device envelope, heartbeat, assignment, JSON Schema fixtures | MVP (Phase B) |
| Policy document, ack, conformance vectors | MVP (Phase C) |
| Read models and SignalR events | MVP (Phases B–C) |
| Payload schemas for push, email, FCM | MVP (Phase C) |
| Generated TypeScript/Kotlin clients | Later, optional |
| Consumer-driven contracts (Pact) | Later, only if the "revisit" conditions in IC-15 occur |
| Signed policy documents (beyond hash + TLS) | Later |
| Device API v2 prefix | Only for a breaking change |

## Open questions for the product owner (recommended defaults apply until answered)

1.  **Domain observation granularity (Q1)**: default per-domain 15-minute buckets with a request count; no
    per-request timestamps (minimisation, brief 08; supports "repeated attempts within 1 h", brief 12).
2.  **Late-upload horizon (Q2)**: default accept late events as long as they are inside the family's retention
    window (`outside_retention` beyond), plus the 7-day old-credential window after reassignment (brief 10).
3.  **Old agent support (Q3)**: default current and previous minor of the device contract; older agents are
    asked to update; non-security deprecations announced at least 30 days ahead.
4.  **Device attestation in R1 (Q4)**: default no (Play Integrity adds a Google dependency and disclosure; revisit
    if abuse appears).

## Review log

-   2026-12: privacy review changes applied (IC-4 idempotency store keeps response hash and resource id or an
    encrypted response; IC-8 capped device queue, purge on unpair and reassignment, no verbose release logging,
    `attributedPackage` off by default, hostname minimisation; IC-13 no alert `group` in web push).
