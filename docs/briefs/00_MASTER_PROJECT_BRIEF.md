# Family Safety -- Master Project Brief

## 1. Product vision

Build a transparent Android parental-control and digital-safety
platform. A child-facing Android agent collects permitted device-usage
and network metadata; an ASP.NET Core backend processes and stores
events; an Angular dashboard lets a parent review activity, configure
age-appropriate rules, and receive alerts.

## 2. Goals

-   Report application usage and screen time.
-   Identify visited website domains where technically observable.
-   Classify domains and flag known risky destinations.
-   Provide configurable alerts and supported website restrictions.
-   Synchronize reliably when connectivity is intermittent.
-   Make monitoring visible, understandable, secure, and
    age-appropriate.

## 3. Explicit non-goals

-   No covert surveillance, keylogging, password capture, hidden screen
    capture, or packet-content interception.
-   No promise to read private messages from WhatsApp, Instagram,
    Telegram, or other third-party apps.
-   No guarantee of complete URL visibility or uninterrupted background
    execution.
-   No bypassing Android permissions, encryption, or app-store policies.

## 4. Target platform and stack

-   Child device: Android, Kotlin, Jetpack Compose, MVVM/Clean
    Architecture.
-   Local persistence: Room.
-   Background synchronization: WorkManager.
-   App activity: UsageStatsManager with user-granted Usage Access.
-   Network metadata/filtering: Android VpnService with explicit system
    consent.
-   Backend: ASP.NET Core Web API, modular monolith, PostgreSQL.
-   Dashboard: Angular, Signals, RxJS, charts.
-   Notifications: Firebase Cloud Messaging.
-   Realtime updates: SignalR where useful.

## 5. Main product areas

1.  Device enrollment and health.
2.  Application inventory and usage.
3.  Domain-level network activity.
4.  Website categorization and risk rules.
5.  Parental policies and supported filtering.
6.  Alerts and reporting.
7.  Privacy, security, consent, and audit.

## 6. Success criteria for MVP

-   A parent can securely create an account and pair a child device.
-   The device reports application usage summaries with clear permission
    status.
-   The device reports observable domains without claiming complete
    browsing history.
-   The parent can view daily and weekly summaries.
-   Configured risk rules generate understandable alerts.
-   Events survive offline periods and synchronize without duplication.
-   The child device clearly indicates active monitoring and available
    controls.

## 7. Delivery approach

Start with a modular monolith backend and a native Android agent.
Validate Android permissions, battery behavior, VPN compatibility, and
Google Play policy before expanding scope. Release the MVP before
advanced integrations.
