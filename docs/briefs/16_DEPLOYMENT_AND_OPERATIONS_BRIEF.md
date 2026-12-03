# Deployment and Operations -- Project Brief

Status: draft for product-owner review (2026-12-01). Source: feature catalogue sections 15, 16; brief 08
(incident response, vulnerability reporting, encryption, legal review); ADR-0003 (Testcontainers),
ADR-0004 (DB roles L3, retention job), ADR-0005 (Data Protection in production, alerting, deployment notes,
publish-artifact check, edge protection, open questions 1, 2 and 4), ADR-0006 (dashboard same-origin and CSP),
`docs/decisions/auth-slice-plan.md` (pre-production gates).
Related: 14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS (webhook ingress, provider secrets, reconciliation after a
restore), 15_SUPPORT_ADMINISTRATION_AND_ANALYTICS (admin exposure, system health, operator IdP).

## Assumptions (confirm)

-   Child devices are Android only, distributed through Google Play.
-   Languages `mk`/`sq`/`en` (affects release notes, store listings, status page text).
-   Parent MFA is mandatory; operator and infrastructure access also require MFA.
-   Billing is in the first sellable release, so payment webhooks and provider secrets are production-critical
    from launch.
-   One API instance at launch (ADR-0005: in-memory limiters, single-instance gates). Scaling out needs the ADR-0005
    "multiple instances" follow-up first.

## Purpose and scope

Run the backend, dashboard and child app safely and recoverably, without personal data leaking into operational
tooling. Covers environments, CI/CD, migrations, secrets, observability, alerting, backups, disaster recovery,
edge protection, release management (backend, dashboard, Android), incident response and vulnerability
reporting. Hosting provider and region are **user decisions** (ADR-0005 open question 1).

## Functional requirements

### OPS-1 Environments

| Env | Purpose | Data | Payment provider | Access |
|---|---|---|---|---|
| Development | local (`dotnet run`, docker-compose Postgres, `ng serve` with the proxy) | synthetic only | test mode | developers |
| Testing | **reserved for the test host** (ADR-0005 decision 2; refuses to start without `TestHostMarker`) | per-test | fakes | CI only |
| Staging | production-like (same container image, same config shape, protected key ring, real TLS) | synthetic only, **never a copy of production** | test mode | team, behind access control |
| Production | parents and devices | real | live mode | on-call via MFA, least privilege |

-   Same artifact (container image digest) promoted from staging to production; config differs only by environment
    values and secrets.
-   Startup guards already refuse unsafe production config (signing keys, `Include Error Detail`, `AllowedHosts`,
    Data Protection mode, pool budget). New modules add guards in the same style (for example billing test-mode
    keys refused in production, brief 14).

### OPS-2 CI/CD pipeline

On every pull request and on `main`:
1.  Build backend (`dotnet build`, warnings as errors), dashboard (`ng build`, lint), Android (Gradle assemble,
    lint) once each exists.
2.  Tests: backend unit + integration **with Testcontainers on a Linux runner with Docker** (ADR-0003; tests fail,
    never skip, without Docker; the S8e Unix permission tests need Linux), dashboard unit tests (Vitest), Android
    unit tests; instrumented Android tests on a device farm or emulator in a nightly job.
3.  Security: dependency vulnerability scan (NuGet, npm, Gradle) failing on high/critical with an allow-list that
    expires; secret scanning; static analysis (SAST); container image scan; licence check; SBOM (CycloneDX) per
    release.
4.  **Publish-artifact check** (ADR-0005 S8a): the `dotnet publish` output contains no test assemblies
    (`*.Tests.dll`, xunit, `Microsoft.AspNetCore.Mvc.Testing`, `Microsoft.AspNetCore.TestHost`). Android: the
    release APK/AAB contains no debug-only code paths, test keys or analytics/crash SDKs (brief 15 C-6).
5.  Migration check: EF migrations generate an idempotent SQL script; the script is applied to a fresh database and
    to a database at the previous release's schema (Testcontainers) in CI.
6.  Package: container image built once, tagged with the commit and pushed to a private registry; signed
    (provenance attestation). Dashboard built to static assets with hashed file names.
7.  Deploy: automatic to staging from `main`; production by a manual approval (two people for production at
    launch: the author cannot approve their own release).

CI provider is open (auth-slice-plan open items); requirement: Linux runners with Docker, protected secrets,
required checks on `main`.

### OPS-3 Database migrations and rollback

-   Migrations run as a **separate deploy step** (migration bundle or SQL script) under the **migration role**
    (L3), never at app startup. The app role has no DDL rights; the app's audit table rights stay INSERT/SELECT
    (L3); the retention job uses its own role.
-   **Expand/contract**: every migration is backward compatible with the previous app version (add columns as
    nullable or with defaults, new tables, new indexes `CONCURRENTLY` where large). Destructive steps (drop,
    rename, type change) happen only in a later release once no running version uses the old shape.
-   **Rollback = roll the app back, keep the schema** (the previous app version works on the expanded schema). Down
    migrations are not run in production. A failed migration aborts the deploy; the release is not promoted.
-   A backup/PITR marker is taken immediately before each production migration.
-   Data migrations that touch child data are reviewed like a feature (purpose, retention) and run in batches.

### OPS-4 Secrets management

-   All secrets live in the platform secret store and reach the app as **mounted files** where possible (ADR-0005:
    certificate password file, never environment variables for the Data Protection certificate). Secrets are
    never in the repository, images, config files, CI logs or crash output.
-   Inventory (owner, rotation period, where used): JWT signing keys (rotation with `kid`), Data Protection
    certificate / Key Vault key, DB credentials per role (app, retention, migration), payment provider API keys
    and webhook signing secrets (per environment), email provider key, FCM credentials, `Auth:RateLimits:AccountKey`
    (M2), helpdesk API key, Play upload key and service account.
-   Rotation: documented per secret; at least yearly and immediately after suspected exposure or staff departure.
-   Separation of duties (ADR-0005 R8): DB backup readers are not key-ring or certificate readers (two-person
    break-glass only).

### OPS-5 Logging, monitoring, error tracking, performance

-   **Logs**: structured JSON, EventIds per the existing ranges, **no personal data** (no emails, IPs while client
    info is off, tokens, codes, child data, payloads; CLAUDE.md rule 6). The redaction guard and the end-to-end
    secret-in-logs test (ADR-0005 decision 7) are the enforcement. Log retention default 30 days; access limited
    to on-call engineers; investigation of a log line that holds a user id happens in the log store under its own
    access control (ADR-0005 deployment notes).
-   **Metrics**: OpenTelemetry metrics (ASP.NET Core, Npgsql pool, the `FamilySafety.*` meters from ADR-0005),
    plus new ones: sync batches accepted/rejected/duplicate, sync lag, policy delivery and acknowledgement lag,
    webhook received/rejected/dead-lettered, reconciliation mismatches, notification delivery failures, job runs.
    Tags come from fixed sets only; never a user, family, device or child id.
-   **Traces**: OpenTelemetry tracing with sampling; no request bodies, no headers carrying tokens or cookies
    (ADR-0005 R9 HttpLogging rule applies).
-   **Error tracking**: from logs + metrics in the monitoring stack (default). A third-party error tracker is allowed
    only with EU data residency, a DPA, server-side scrubbing, and the same sentinel test; the child app uses Play
    Console vitals only (brief 15).
-   **Health endpoints**: `/health` (liveness, no DB; exists today) and a readiness endpoint that checks DB
    connectivity and migrations applied; neither returns version details or config publicly.
-   **Performance**: p50/p95/p99 latency per endpoint group, DB pool usage, CPU/memory; budgets defined per brief 06
    endpoints before launch; the ADR-0005 `RowLockTimeout` re-check rule continues in production.

### OPS-6 Alerting

-   Sources: **metrics and log rules** (ADR-0005 open question 4 recommendation). Alert payloads carry the EventId
    or metric name, the environment and **counts only**; never user ids, emails, IPs, session ids or family ids.
-   Initial rule set (from ADR-0005 plus new modules):

| Rule | Severity |
|---|---|
| `dataprotection.selfcheck.healthy = 0` or EventId 1041 | page |
| EventId 1037 (unreadable TOTP secret) any / ≥ 3 in 5 min | high / page |
| EventId 1042, 1044 (key-ring permissions, certificate expiring) | ticket |
| `auth.gate.rejected`, EventId 1051, `db.connection_open_timeouts`, EventId 101 sustained | high |
| 5xx rate above threshold, readiness failing, API unreachable from outside | page |
| Billing webhook signature rejections spike, dead-lettered webhook, reconciliation mismatches above threshold | high |
| Sync failure rate or policy acknowledgement lag above threshold | high |
| Notification delivery failure rate above threshold (brief 12) | high |
| Backup job failed, WAL archiving lag > RPO, restore drill overdue | high |
| Certificate (TLS) expiry < 21 days, disk > 80 %, DB connections > 80 % | ticket |

-   Routing, the monitoring stack and the on-call contact are user decisions (ADR-0005 Q4). The deployment checklist
    blocks release until the rules exist and have fired once in staging.

### OPS-7 Backups

-   PostgreSQL: continuous WAL archiving (point-in-time recovery) plus daily full backups, **encrypted** with a key
    that is not the Data Protection certificate (ADR-0005), stored in a separate storage account/bucket, in the
    same legal region as production, with deletion protection (immutability) for the retention period.
-   Default retention: 35 days of PITR and daily backups. Deleted data therefore persists in backups for up to
    35 days; the privacy notice and the retention schedule (M7) state this, and a restore re-applies deletions
    recorded after the backup point (deletion log kept for the backup window, without personal data beyond ids).
-   **Data Protection key ring** backed up separately on every change (or daily) to a different store; the
    certificate and its password file escrowed separately again (ADR-0005 decision 5).
-   **Restore drill** before the first production release and quarterly: restore DB + key ring + certificate into an
    isolated environment, the DP self-check passes, billing reconciliation runs (brief 14), results recorded.
-   Backups are not readable by the app role.

### OPS-8 Disaster recovery

-   Default targets (to confirm, Q4): **RPO 15 minutes** (PITR) and **RTO 4 hours** for the API and database; the
    child app keeps collecting offline and syncs afterwards (no data loss on devices within their local buffer).
-   Single region at launch, with backups in a second availability zone or a second region **inside the same legal
    region**. Runbook: restore from PITR, rotate secrets if compromise is suspected, reconcile billing with the
    provider, verify DP self-check, re-enable traffic, communicate.
-   Device-side tolerance: devices retry with backoff; the API must accept late batches after an outage
    (idempotent event ids, rule 5).

### OPS-9 Edge protection

-   A WAF/CDN or the platform's load-balancer protection in front of the API and dashboard (ADR-0005 "Edge" gate):
    volumetric DDoS protection, L7 rate rules on `/api/auth/*`, the pairing endpoints and the billing webhook path,
    TLS 1.2+ only, HSTS per ADR-0005 decision 8.
-   Same-origin topology for the dashboard and `/api` (ADR-0001, ADR-0006); CSP and security headers from the
    reverse proxy (ADR-0006).
-   Forwarded-headers configuration matches the real edge (M1). `AllowedHosts` exact.
-   Webhook path: no WAF rule may modify the raw body (signature verification, brief 14).
-   **Auth request timeouts (ADR-0008, release gate)**: the server and reverse-proxy request timeout for
    `POST /api/auth/token/refresh` is below the dashboard's `COMMAND_HARD_TIMEOUT_MS` (30 s), so the server never
    completes a refresh the client has given up on. The timeout for the session-creating endpoints (login,
    register, login/mfa, totp/confirm) is below the dashboard's `SIGNOUT_WRITER_WAIT_MS` (15 s), which shrinks the
    "server session nobody holds" residual. Both timeouts are enforced at the **outermost reverse proxy or load
    balancer**, so no response or `Set-Cookie` can reach the browser after them; app-level ASP.NET Core request
    timeouts do not count (they are cooperative and do not stop a handler that has already committed). This gate
    is what bounds the ADR-0008 section 10 "running hard-timeout" residual. Verified with a delayed upstream: the
    browser gets a 504 with no `Set-Cookie`.

### OPS-10 Release management

-   Trunk-based development, short-lived branches, required checks, semantic versions for API contracts, release
    notes in the DEVLOG plus a customer-facing changelog in `mk`/`sq`/`en` for visible changes.
-   Feature flags (brief 15) decouple deploy from release; no flag may enable new data collection without review.
-   Backend deploy: rolling or blue/green with readiness checks; a failed readiness check stops the rollout;
    rollback = redeploy the previous image (OPS-3 keeps the schema compatible).
-   **API compatibility with old Android versions**: the API supports the current and previous minor contract of the
    device endpoints; devices send app version and schema version; the server can answer "upgrade required" with
    a minimum version, and the device shows it plainly. Deprecations announced at least one release ahead.
-   Dashboard: static assets with hashed names; `index.html` not cached; a version check prompts reload.

### OPS-11 Android release through Google Play

-   Play App Signing; the upload key is held in the secret store, two people can access it.
-   Tracks: internal testing → closed testing (device matrix of brief 09) → open testing (optional) → production
    **staged rollout** (for example 5 % → 20 % → 50 % → 100 % over about a week), halted on crash/ANR regression in
    Play vitals, sync failure increase, or policy-enforcement failures.
-   **Policy review per release** (brief 08): permissions declarations (VpnService use, Usage Access rationale,
    foreground service types, package visibility), Data safety form kept accurate, families/child-directed policy
    status, target SDK level requirement, prominent disclosure screens, and the "child app sells nothing" check
    (brief 14 R-1). A release that adds a permission or data type needs the brief 08 review before submission.
-   Min supported Android version and the compatibility guide (brief 15) are updated with each release.

### OPS-12 Incident response and vulnerability reporting (brief 08)

-   **Severity levels**: SEV1 (data exposure, auth bypass, platform down), SEV2 (major feature down, billing errors at
    scale), SEV3 (degraded), SEV4 (minor).
-   **Process**: detect → declare (incident lead) → contain → eradicate → recover → communicate → postmortem
    (blameless, within 5 business days for SEV1/2, action items tracked).
-   **Personal-data breaches**: the privacy officer decides on regulator and family notification within the legal
    deadline (for example 72 hours under GDPR-style laws; the legal review confirms North Macedonian and target-market
    rules). Child data involvement is always at least SEV1.
-   **Vulnerability disclosure**: `security.txt` on the web host, a dedicated security contact address, a published
    policy (scope, safe harbour, no testing against real families' data), acknowledgement within 3 business days,
    fix targets by severity (critical 7 days, high 30 days), credit if wanted.
-   Runbooks in `docs/runbooks/` (data-protection exists in plan S8e; add incident, restore, secret rotation, webhook
    replay, MFA reset).

### OPS-13 Hosting provider and region (user decision)

-   **Recommendation: an EU region**, subject to the brief 08 legal review. North Macedonia is not an EU member
    state; the legal review decides cross-border processing for families in North Macedonia and other target
    markets. This brief does not assume its outcome.
-   Candidate shapes: a large cloud (managed PostgreSQL with PITR, Key Vault/KMS, managed WAF) or an EU-native
    provider (lower cost, more self-managed pieces; `Certificate` key protection mode per ADR-0005).
-   All processors (hosting, email, FCM, payment provider, helpdesk, monitoring, domain-classification provider)
    are listed with their regions for the legal review (brief 08 revision processor list); prefer EU data
    residency for each.

## User scenarios

1.  A developer merges a migration that adds a column; CI applies it to the previous schema; staging deploys
    automatically; production deploys after approval with no downtime.
2.  At 03:00 the DP self-check gauge drops to 0; the on-call engineer is paged with "dataprotection.selfcheck.healthy=0,
    missing_key_ids=1" and nothing else, and restores the key ring from its separate backup.
3.  A new Android release raises the crash rate at 5 % rollout; the rollout is halted and a fix shipped.
4.  The database is lost; it is restored from PITR within RTO; billing is reconciled before billing endpoints reopen.
5.  A researcher reports an issue through `security.txt`; it is acknowledged in 3 days and fixed within the target.

## Normal flows

Commit → CI (build, tests, scans, artifact check) → image → staging deploy (migrations step, then app) → smoke tests
→ approval → production migration step (backup marker first) → rolling deploy → readiness → post-deploy smoke → done.

## Failure and recovery flows

-   Migration fails: deploy aborts, app untouched; fix forward.
-   New version fails readiness: rollout stops; previous image keeps serving.
-   Secrets store unavailable at startup: app refuses to start (fail closed); running instances keep working.
-   Monitoring stack down: a synthetic external check alerts through a second channel.
-   Backup job fails twice: high alert; RPO at risk is reported.
-   Payment provider or email provider down: see briefs 14 and 12 (outbox, retries, reconciliation).

## Platform and legal constraints

-   Google Play policies and target SDK requirements change yearly; the release checklist is re-validated each time.
-   Data location and processor contracts follow the brief 08 legal review.
-   Backups containing personal data follow the same region and retention rules as the primary data.

## Data, entities and API sketch

No product entities. Operational items: `/health` (liveness), readiness endpoint (internal or authenticated), metric
names under `familysafety.*` with fixed tag sets, alert rule definitions as code in the repository (for example under
`deploy/alerts/`), runbooks under `docs/runbooks/`, infrastructure as code for every environment.

## Privacy and security notes

-   No personal or child data in logs, metrics, traces, alerts, CI output or error trackers (ADR-0005 decision 7 tests).
-   Staging and development never receive production data. Support reproduces problems with synthetic data.
-   Infrastructure access: SSO + MFA, least privilege, production DB access only through audited break-glass.
-   Backups encrypted, separated from the key ring and certificate, readers separated (ADR-0005 R8).
-   Containers run as non-root with `umask 0077` (ADR-0005 decision 5).

## Acceptance criteria

-   CI runs every listed stage on Linux with Docker; `main` is protected by required checks; the publish-artifact
    check passes.
-   A migration is applied to the previous release's schema in CI, and the previous app version passes its smoke test
    on the new schema.
-   Production cannot start with Development/Testing secrets, test-mode payment keys, or unprotected Data Protection
    keys (startup guards).
-   Every alert rule in OPS-6 exists, has fired once in staging, and its payload has no personal data.
-   A restore drill (DB + key ring + certificate) has passed and been recorded before the first production release.
-   RPO/RTO are agreed and a DR runbook exists.
-   Edge protection is in front of the API; HSTS and `AllowedHosts` are set for the real host names.
-   The auth request timeouts in OPS-9 are enforced at the outermost proxy and verified (refresh below 30 s;
    session-creating endpoints below 15 s; a delayed upstream yields a 504 with no `Set-Cookie`).
-   The Android staged-rollout and halt criteria are documented and the Play policy checklist is completed for the
    first release.
-   Incident response and vulnerability disclosure documents are published (brief 09 release gate).

## Dependencies

User decisions on hosting provider, region, monitoring stack and on-call (ADR-0005 Q1, Q4), CI provider, brief 08 legal
review, briefs 12, 14 and 15 for provider integrations, the device-credential ADR (device endpoints and versions).

## Explicit non-goals

-   No multi-region active-active at launch; no Kubernetes requirement.
-   No production data in non-production environments.
-   No third-party tool that receives child data for operational convenience.

## MVP / later / out-of-scope

| Item | Class |
|---|---|
| Dev/staging/prod, CI with tests and scans, migrations as a step, secrets in a store, logs/metrics/alerts, encrypted PITR backups, restore drill, edge protection, Play staged rollout, incident and disclosure process | MVP (before first production release) |
| Synthetic external monitoring, status page | MVP minimal / Phase 2 |
| SBOM signing and provenance verification at deploy | Phase 2 |
| Multiple API instances with a distributed limiter (ADR-0005 follow-up) | Later, on measured need |
| Second-region warm standby | Phase 4 (international scale) |
| Active-active multi-region | Out of scope |

## Open questions for the product owner (recommended defaults apply until answered)

1.  **Hosting provider and region (Q1, ADR-0005 Q1)**: default an EU region; final choice after the legal review.
    Azure → Key Vault key protection; others → `Certificate` mode; AWS → needs the KMS addendum.
2.  **CI provider (Q2)**: default a hosted CI with Linux Docker runners and protected secrets.
3.  **Monitoring stack and on-call (Q3, ADR-0005 Q4)**: default OpenTelemetry to a stack in the same legal region; one
    named on-call contact plus a backup.
4.  **RPO/RTO (Q4)**: default RPO 15 min, RTO 4 h, single region with cross-zone backups.
5.  **Backup and log retention (Q5)**: default 35 days backups, 30 days logs; confirm against the retention schedule
    (M7) and legal review.
6.  **Production host names and HSTS scope (Q6, ADR-0005 Q2)**: default `IncludeSubDomains` off on the API host.
7.  **Release approvals (Q7)**: default two-person approval for production backend releases and Play production
    rollouts.
8.  **Error tracking (Q8)**: default logs + metrics only; a third-party tracker only EU-hosted with scrubbing.

## Review log

-   2026-12: privacy review changes applied ("MK/AL/EN" replaced by `mk`/`sq`/`en`; domain-classification
    provider added to the OPS-13 processor list).
