# Family Safety — Project Memory

Transparent Android parental-control platform: Kotlin child agent → ASP.NET Core API (PostgreSQL) → Angular parent dashboard.
Full specs live in `docs/briefs/` (read the relevant brief before working on an area).

## Repository layout

```
docs/briefs/        Source-of-truth product briefs (00 master … 09 roadmap)
docs/decisions/     Architecture Decision Records (ADR-NNNN-title.md)
docs/DEVLOG.md      Chronological change log (what/why/who/verification)
docs/devlog/        activity.jsonl: automatic file-change audit trail (hook)
backend/            ASP.NET Core modular monolith (src/, tests/)
android/            Kotlin + Compose child agent (to be created)
dashboard/          Angular parent dashboard (to be created)
.claude/agents/     Main agent + subagents
.claude/skills/     Role skills (engineer, developer, QA)
```

## Brief map

| Area | Brief |
|---|---|
| Vision, goals, non-goals, MVP | 00 |
| Android agent | 01, 02, 03, 05, 11 |
| Domain classification and risk | 04 |
| Backend, API, data | 06, 17 |
| Dashboard | 07 |
| Security, privacy, legal | 08 |
| Roadmap, tests, release gates (see 09 "Revision 2026-12" phases) | 09 |
| Accounts, families, child profiles | 10 |
| Policy engine, screen time, enforcement | 11 |
| Alerts, notifications, reporting | 12 |
| Policy / entitlement / device-capability separation (ADR-0007) | 13 |
| Billing, subscriptions, entitlements | 14 |
| Support, administration, analytics | 15 |
| Deployment and operations | 16 |
| Integration contracts (APIs, events, error codes) | 17 |

Briefs 04, 05, 07 and 09 have appended "Revision 2026-12" sections; where a revision differs from the original text, the revision wins.

## Non-negotiable rules (from the briefs)

1. Monitoring is transparent. Never build covert capture, keylogging, accessibility scraping, notification-text harvesting, TLS interception, or packet-payload retention.
2. Never claim complete URL, browsing-history, or message visibility. A domain observation is not proof of a page view.
3. Missing permission = a monitoring gap, never zero usage.
4. Unknown domains are never labelled dangerous. Every alert carries a reason and a source.
5. Events are idempotent (client event IDs), store event time, received time, timezone, and schema version.
6. Collect the minimum data each feature needs. No secrets, tokens, or child data in logs.

## Working agreements

- Roles: `family-safety-lead` (main agent) plans and delegates; specialists implement; `qa-engineer` and `security-privacy-reviewer` gate work before it is called done.
- Any non-trivial design choice gets an ADR in `docs/decisions/`.
- Definition of done: builds, tests written and passing, no brief rule violated, docs/ADR updated, **DEVLOG entry added**.
- **Change logging**: every change (code, config, dependency, schema, agent/skill/tooling, decision) gets an entry at the top of `docs/DEVLOG.md` using its template: what, why, who, verification, gate verdicts, follow-ups. `docs/devlog/activity.jsonl` is written automatically by a hook for Write/Edit; it does not replace DEVLOG entries (shell changes like dotnet add or git are not captured). Never put secrets or child data in either log.
- Report outcomes faithfully. If something was not run or verified, say so.

## Stack defaults

- Backend: .NET 10, ASP.NET Core, EF Core + PostgreSQL, ASP.NET Identity + own JWT with refresh rotation, TOTP MFA, monorepo.
- Pairing: short-lived code/QR from dashboard, backend issues device-specific credential.
- Dashboard: Angular standalone + Signals + RxJS + SignalR. Android: Kotlin, Compose, MVVM, Room, WorkManager.
