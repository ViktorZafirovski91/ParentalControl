# Application Inventory and Usage -- Project Brief

## Purpose

Provide accurate, understandable reports of application usage and screen
time.

## Data to collect

-   Package identifier and display name where available.
-   Usage start/end or aggregated foreground duration.
-   Daily usage totals and session counts.
-   Collection timestamp and data-quality indicator.

## Android implementation

Use UsageStatsManager and UsageEvents after the user explicitly grants
Usage Access. Persist normalized summaries locally. Avoid collecting
unrelated device data. Package inventory must respect Android
package-visibility rules and Google Play policy; do not assume
unrestricted installed-app enumeration.

## Backend outputs

Daily and weekly aggregates per device and application. Preserve source
timestamps and timezone information.

## Dashboard

Show app name, duration, session count, trend, and date filter. Clearly
distinguish measured values from estimates.

## Acceptance criteria

-   Usage totals are validated against Android Settings on
    representative devices.
-   Timezone changes and daylight-saving transitions are tested.
-   Missing access is shown as a monitoring gap, not as zero usage.
