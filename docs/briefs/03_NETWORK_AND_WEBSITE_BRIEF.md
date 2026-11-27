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
