# Backend, API, and Data Platform -- Project Brief

## Purpose

Provide secure identity, device enrollment, event ingestion, policy
delivery, reporting, and alert processing.

## Architecture

Start with an ASP.NET Core modular monolith: - Identity and family
management - Device management - Activity ingestion - Website
classification - Policy management - Alert engine - Reporting - Audit
and retention

Use PostgreSQL for durable data. Add Redis or a message broker only when
measured workload justifies it.

## Core entities

Parent, ChildProfile, Device, Application, AppUsageSummary,
DomainActivity, WebsiteCategory, SafetyAlert, MonitoringPolicy,
PermissionStatus, SyncBatch, AuditEvent.

## API examples

-   POST /api/devices/pair
-   GET /api/devices/{id}/status
-   POST /api/activity/app-usage/batch
-   POST /api/activity/domains/batch
-   GET /api/reports/daily
-   GET /api/reports/weekly
-   GET /api/alerts
-   GET /api/policies
-   PUT /api/policies/{id}

## Reliability

Use idempotent event IDs, batch ingestion, server-side validation,
bounded retries, and explicit sync acknowledgements. Store event time,
received time, timezone, and schema version.

## Security

Use TLS, short-lived tokens, refresh-token rotation, device-specific
credentials, least-privilege authorization, rate limits, audit logs,
encrypted backups, and retention controls.
