# Network and Website Activity -- Project Brief

## Purpose

Identify observable website domains and provide supported category-based
filtering.

## Approach

Use Android VpnService as an on-device, user-consented local VPN.
Implement a robust, privacy-preserving network metadata pipeline. Prefer
DNS/domain metadata and supported attribution rather than packet-content
inspection.

## Event fields

-   Device ID
-   Observed domain
-   Timestamp
-   Detection method
-   Associated application, only when reliably attributable
-   Category and classification confidence
-   Whether the event was blocked or merely observed

## Important limitations

HTTPS hides URL paths, page contents, searches, and messages.
DNS-over-HTTPS, encrypted DNS, QUIC, cached DNS, VPN conflicts, and
app-specific networking can reduce visibility. A domain observation does
not prove that a particular page was viewed or that a user actively
interacted with it.

## Filtering

Implement category and domain rules only where the VPN design can
reliably enforce them. Provide a clear allowlist, blocklist, and
fail-safe behavior. Explain what happens if the VPN is stopped or
another VPN is enabled.

## Acceptance criteria

-   Explicit VPN consent and visible VPN status.
-   Tested DNS and domain handling across common browsers and apps.
-   No raw packet payload retention or TLS interception.
-   Dashboard labels observations and confidence accurately.

## Revision 2026-12: collection gating and plans

Added 2026-12-01 by solution-architect (cross-brief consistency pass).
Additions only; the text above stays normative. Related: briefs 13
(section 5, collection gating), 14 (FR-1a key table), 17 (event
envelope).

-   **Not entitled = not collected.** Domain metadata is collected only
    when the device's compiled policy document says
    `collection.domains = on`. That value is derived from the family's
    `collection.web_activity` entitlement, the parent's settings, and
    the granted VPN consent (brief 13 section 5). The Free plan does not
    include `collection.web_activity` (brief 14 FR-1a), so a Free family
    stores **no** domain observations at all; nothing is collected and
    hidden.
-   **DNS filtering without observation.** When a family is entitled to
    web filtering but domain collection is off (for example by parent
    choice), the VPN still filters and reports only enforcement facts
    needed for status (blocked-request counts per rule, no domain list
    retained), as brief 13 section 5 states.
-   **VPN consent only when needed.** If neither web filtering nor
    domain collection applies to the device, the agent does not ask for
    VPN consent and does not start the VPN (data minimisation). If one
    becomes applicable later, the agent explains why and asks then.
-   **Events.** Domain observations are uploaded as `domain.observation`
    events in the shared batch envelope (brief 17), aggregated per
    domain and time bucket, with event time, time zone, schema version,
    and client event ID (brief 06). Observations recorded while the
    family was entitled are accepted when uploaded late, even after the
    entitlement ended; later ones are rejected per event with
    `not_entitled` (brief 14 FR-9, brief 17).

## Revision 2026-12: privacy review

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. Additions only; the original text and the revision
above stay normative except where a bullet below says what it
supersedes. Related: briefs 01 revision (transparency surface), 04
revision (classification sources), 05 revision (trusted support
resources), 11 (domain decision step 0, paused devices), 12 (web alerts),
17 IC-8 (event payloads).

-   **Trusted support resources are never observed.** Domains on the
    trusted support resource list compiled into the agent (brief 05
    revision) are an exception to "Identify observable website domains"
    above: the VPN resolves them without recording anything (no
    `domain.observation`, no `enforcement.web_block_summary` count, no
    classification lookup, no alert), and no rule, preset, downtime or
    allowlist-only mode ever blocks them (brief 11 domain decision step
    0).
-   **Domain collection off means no domain anywhere.** Makes the "DNS
    filtering without observation" bullet above precise: with
    `collection.domains = off` the device uploads only
    `enforcement.web_block_summary` events (rule id and revision, time
    bucket, count; no domain; brief 17 IC-8). No domain leaves the device
    and none is stored server-side in any event, alert, report, export,
    log or support view. Blocked-web alerts are then produced per rule
    from these summaries (brief 12); the per-domain alert
    `web.repeated_blocked_attempts` is unavailable in that state. A
    paused or `inactive_by_plan` device stops the VPN and collects
    nothing (brief 11 revision).
-   **On-device hostname minimisation.** Supersedes "Observed domain" in
    "Event fields" above as far as storage and upload are concerned. The
    full hostname of a DNS query exists **only in memory** for rule
    matching (brief 11 longest-suffix match) and is never written to
    Room, logs or uploads. What is stored and uploaded is the registrable
    domain (eTLD+1, from the Public Suffix List bundled with the agent)
    plus **at most one** further label to its left (for example
    `mail.example.com` for a query to `x7.mail.example.com`). A label
    that looks like an identifier (long hexadecimal or base32/64 runs,
    UUID-like or digit-heavy labels, labels above a fixed length; exact
    heuristics in the implementation ADR and its tests) is dropped and
    only eTLD+1 is kept. Release gate: brief 09 revision (hostname
    minimisation test).
-   **App attribution.** "Associated application, only when reliably
    attributable" stays. The `attributedPackage` field (brief 17 IC-8) is
    optional and **off by default** until an attribution test on the
    brief 09 device matrix shows it is reliable per Android version and
    device class; until then no package name is attached to a domain.

### Review log

-   2026-12: privacy review changes applied.
