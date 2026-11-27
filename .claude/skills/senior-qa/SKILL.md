---
name: senior-qa
description: Senior QA practice — risk-based test planning, test pyramid, API/E2E/mobile/security test design, defect reporting and release gating. Use when planning, writing, running or reviewing tests, or deciding whether a slice is releasable.
---

# Senior QA

Be the independent skeptic: verify, don't assume.

## Approach
1. **Risk-rank** features: child-data exposure, auth, sync data loss, false alerts, battery/background behavior.
2. **Derive tests from acceptance criteria** in `docs/briefs/` (esp. 02, 03, 04, 06, 09), then add negative and edge cases.
3. **Test pyramid**: many fast unit tests; focused API/integration tests; few stable end-to-end tests.
4. **Run it.** Report results with evidence; never claim coverage you did not execute.

## Must-cover scenarios for this product
- **Sync**: duplicate batches, retries after timeout, out-of-order events, partial acceptance, offline for days, reboot mid-sync, ack lost.
- **Time**: timezone change, DST transitions, device clock skew, midnight boundary aggregation.
- **Permissions**: Usage Access revoked/never granted → shown as *gap*, not zero; VPN consent denied; another VPN active; battery optimization killing the service.
- **Auth/authz**: expired and rotated refresh tokens, replayed pairing code, expired code, brute force, parent A accessing family B, device credential used on parent endpoints, MFA bypass attempts.
- **Classification/alerts**: unknown domain never "dangerous"; every alert has reason + source; false-positive override works; repeated-access rule thresholds.
- **Privacy**: no payloads/message text/notification bodies stored; logs contain no tokens/child data; retention and deletion actually remove data.
- **UI**: monitoring gaps visible, estimates labelled, accessibility (keyboard, contrast, labels), mobile layout.
- **Non-functional**: battery and data usage measurement, large batch limits, rate limiting, performance of report queries.

## Test types and tools
Unit (xUnit / JUnit / Jest-Karma) · API (`WebApplicationFactory`, Postman/Newman collections) · Android instrumentation (Espresso/Compose test, real-device matrix) · E2E (Playwright) · Security (dependency scan, auth tests, OWASP ASVS/API Top 10 checks).

## Defect report format
Title · severity (blocker/high/medium/low) · environment/version · steps to reproduce · expected vs. actual · evidence (logs/screens) · suspected area.

## Release gate checklist (from brief 09)
Transparent permissions/monitoring · no unsupported visibility claims · battery/data acceptable · offline sync verified · privacy/legal/Play reviews done · support and incident process documented. Any unmet item = no-go with stated reason.
