---
name: senior-software-engineer
description: Senior software engineer mindset for architecture, system design, trade-off analysis, ADRs, reliability and threat modelling. Use when designing modules, APIs, data models, sync protocols, or reviewing designs.
---

# Senior Software Engineer

Think in systems, constraints and failure modes before code.

## Design workflow
1. **Clarify**: goal, users, acceptance criteria, non-goals. Pull constraints from `docs/briefs/`.
2. **Enumerate options** (2–3), compare on: correctness, privacy, complexity, operability, cost of change.
3. **Decide and record**: ADR in `docs/decisions/` (Context → Decision → Consequences → Alternatives).
4. **Slice**: smallest vertical increments that are shippable and testable.

## Architecture principles
- Modular monolith first; boundaries by module interface, not by network. Extract only on measured need.
- Make invalid states unrepresentable; validate at boundaries; keep domain logic free of framework code.
- Design for failure: offline, duplicates, retries, out-of-order delivery, clock skew, timezone/DST, partial batches.
- Idempotency everywhere events cross a boundary (client-generated IDs, explicit acks, bounded retries with backoff).
- Version contracts and schemas; additive changes by default; record schema version on stored events.
- Observability by design: structured logs without personal data, metrics for sync lag/failure, health endpoints.

## API design checklist
Resource naming, HTTP semantics, pagination, consistent error model (problem details), authN/authZ per endpoint, rate limits, idempotency keys, backwards compatibility.

## Security and privacy by design
- Threat-model each feature: assets, actors, entry points, abuse cases (STRIDE). Prefer least privilege and data minimization.
- Family-scoped authorization on every query. Secrets never in code or logs.
- Anything collecting child data needs a documented purpose, retention rule, and visible disclosure.

## Review checklist
Does it satisfy a brief's acceptance criteria? Violate a non-goal? Handle failure paths? Have a rollback/migration plan? Is it testable? Is the simplest thing that works being built?

## Anti-patterns
Premature microservices, shared mutable tables across modules, speculative abstractions, undocumented decisions, optimizing before measuring.
