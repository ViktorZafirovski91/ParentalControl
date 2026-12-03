# Website Classification and Safety -- Project Brief

## Purpose

Classify observable domains and identify known malicious or
age-inappropriate destinations.

## Classification dimensions

-   Malware and phishing
-   Adult content
-   Gambling
-   Dating
-   Violence
-   Drugs
-   Social media
-   Messaging
-   Gaming
-   Education
-   News
-   Unknown / unclassified

## Detection sources

Combine curated parent-managed rules, reputable domain-reputation
services, and a maintained internal classification catalogue. Record
provider, update time, category, confidence, and reason.

## Risk engine

Use explainable rules rather than opaque scores alone. Example signals
include a known phishing classification, a parent-blocked category, or
repeated access to a flagged domain. Do not infer harmful intent from a
single domain visit.

## Parent actions

Review, allow, block where technically supported, or dismiss an alert.
Keep an audit trail of policy changes.

## Acceptance criteria

-   Every alert includes a reason and source.
-   False positives can be reported and overridden by an authorized
    parent.
-   Unknown domains are not automatically described as dangerous.
-   Classification data is refreshed and versioned.

## Revision 2026-12

Additions only; the text above stays normative. Related: briefs 11
(policy engine), 12 (alerts), 13 (entitlements), 10 (age bands).

### Category list (stable codes)

| Code | Label | Note |
|---|---|---|
| `malware_phishing` | Malware and phishing | security category |
| `adult` | Adult content | |
| `gambling` | Gambling | |
| `dating` | Dating | |
| `violence` | Violence | |
| `drugs` | Drugs | |
| `social_media` | Social media / social networks | catalogue "Social networks" maps here |
| `communication` | Communication | **replaces "Messaging"**: web messaging, webmail, voice/video calling services |
| `gaming` | Gaming | |
| `education` | Education | |
| `news` | News | |
| `search_engines` | Search engines | new |
| `video_streaming` | Video streaming | new |
| `shopping` | Shopping | new |
| `entertainment` | Entertainment | new (non-video entertainment, humour, celebrity, music sites) |
| `unknown` | Not yet classified | never described as dangerous |

-   **Messaging reconciliation**: `messaging` is kept as an accepted
    alias of `communication` in catalogue imports and parent rules
    (normalised on write); stored data and reports use `communication`
    only. A rule saved with `messaging` is stored as `communication`.
-   A domain may carry several categories, each with provider,
    catalogue version, confidence, and reason. Block decisions use the
    brief 11 rule: any blocked category blocks.
-   Category codes are an API contract; adding a code is additive,
    renaming needs an alias.

### Filtering profiles

-   **Age-based profiles**: each age band from brief 10 (`under_6`,
    `6_8`, `9_12`, `13_15`, `16_17`) has a preset of category blocks,
    for example: `malware_phishing`, `adult`, `gambling`, `dating`,
    `drugs` blocked for every band; `violence` blocked up to `13_15`;
    `social_media` and `communication` blocked up to `9_12` (editable).
    Presets are copied into ordinary rules (brief 11), never linked
    live. Final preset contents need product and child-safety review.
-   **Scheduled filtering**: category or domain blocks limited to time
    windows (for example `gaming` blocked on school days 08:00–14:00)
    are `web_*_access` rules with schedule fields (brief 11). MVP:
    weekly windows; holiday calendars later.
-   **SafeSearch / restricted-mode enforcement** through DNS for search
    engines and video streaming: later, platform-limited (brief 11).
-   **Allowlist-only mode** (only listed domains, useful for `under_6`):
    later; it blocks unknown domains by the parent's explicit choice and
    still never labels them dangerous.

### Rule conflict resolution

Precedence between domain rules, category rules, temporary exceptions,
parent-approved access, and schedules is defined only in brief 11
("Deterministic precedence"). This brief does not define its own order.
False-positive overrides are explicit domain allow rules, so they win
over category blocks, including `malware_phishing`; the dashboard shows
a warning before saving such an override, and the change is audited.

### Classification

| Item | Class |
|---|---|
| Extended category list, Messaging → Communication alias | MVP |
| Age-based presets | MVP |
| Scheduled category/domain rules (weekly windows) | MVP, platform-limited (VPN) |
| SafeSearch / restricted mode via DNS, allowlist-only mode, holiday calendars | Later |

### Privacy review 2026-12: classification sources

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. It narrows how the "reputable domain-reputation
services" in "Detection sources" above may be used; the rest stays
normative.

-   **Allowed sources**: (a) a **downloaded catalogue** (a provider feed
    or our internal catalogue, imported server-side and versioned; a
    compiled subset may be shipped to devices for filtering), or (b) a
    **server-side lookup that carries no identifier**: only the domain is
    sent (no family, child, device or account id, no device IP, no
    per-child timing), batched and cached so a lookup cannot be linked
    to a child.
-   **Never per child to third parties**: the device never calls a
    third-party reputation service, and the server never sends a
    child's, family's or device's domain history or any identifier to
    one.
-   **Any third-party lookup or feed is a listed processor** (brief 08
    revision: processor list with region and DPA; data-flow diagram).
-   Domains on the trusted support resource list (brief 05 revision) are
    never classified, observed or blocked (brief 03 revision, brief 11
    domain decision step 0).

### Review log

-   2026-12: privacy review changes applied.
