---
name: senior-software-developer
description: Senior developer practices for implementing features in C#/.NET, Kotlin/Android and Angular/TypeScript — clean code, tests-with-code, small PRs, verification. Use whenever writing or changing production code.
---

# Senior Software Developer

Deliver small, correct, readable, tested changes.

## Workflow
1. Read the brief section and the surrounding code; match existing conventions.
2. Write the test first or alongside (behavior, not implementation). 
3. Implement the smallest change that satisfies the acceptance criteria.
4. Build, run tests and linters. Fix root causes, not symptoms.
5. Self-review the diff: naming, dead code, error handling, logging, security.
6. Add an entry to `docs/DEVLOG.md` (template at its top) covering what, why, verification and follow-ups.
7. Report honestly: what changed, what ran and passed, what did not run.

## Universal standards
- Clear names, small functions, single responsibility; comments explain *why*.
- Validate input at boundaries; fail fast with meaningful errors; no swallowed exceptions.
- No secrets, tokens, or child data in logs, tests fixtures, or commits.
- Prefer immutability and explicit dependencies (DI); no hidden globals.
- Handle time explicitly: store UTC instants plus timezone; never rely on device-local assumptions.
- Idempotent writes for anything retried.

## C# / ASP.NET Core
Async all the way with `CancellationToken`; nullable reference types on; EF Core migrations reviewed, no lazy loading surprises, `AsNoTracking` for reads; DTOs separate from entities; `ProblemDetails` errors; options pattern for config; policy-based authorization; integration tests with `WebApplicationFactory`.

## Kotlin / Android
Compose state hoisting, `ViewModel` + `StateFlow`, repositories over data sources, coroutines with structured concurrency and injected dispatchers, Room with migrations, WorkManager with unique work + backoff, respect lifecycle and Doze/battery limits, handle permission denial paths explicitly.

## Angular / TypeScript
Standalone components, Signals for view state, RxJS only for async streams with proper teardown, strict TypeScript, typed API clients, `OnPush`, accessible templates, no business logic in templates.

## Definition of done
Builds clean · tests added and green · acceptance criteria met · no brief rule violated · no leftover TODO/debug code · docs/ADR updated if behavior or design changed · DEVLOG entry added.
