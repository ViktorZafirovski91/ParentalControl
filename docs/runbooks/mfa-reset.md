# Runbook: manual MFA reset (stub)

- Status: **stub (S8b, 2026-12-03)**. The reset must **not** run in production until the MfaReset pre-production gate is closed (auth-slice-plan.md, "Pre-production gates"): an invocation path that authenticates the operator (CLI on a restricted host, or an admin tool with its own authentication and its own ADR), and this runbook completed.
- Design: ADR-0002 "Manual MFA reset", ADR-0004 (`ActorType = operator`), ADR-0005 decision 4 (operator actor, R7).

## What the reset does

`MfaReset.ResetAsync(userId, ticketId, operatorId, ct)` (service only, no HTTP route). Under the user row lock and in one commit: clears the TOTP secret and `TwoFactorEnabled`, deletes all recovery codes, kills every outstanding MFA challenge, revokes every session (`mfa_reset`), and writes `auth.mfa.reset` with `ActorType = operator`, `step = reset`, `reason = <ticket id>`, `operatorId = <opaque id>`. It does not touch the lockout counter. The parent's next login is a pre-enrollment login and they enroll a new authenticator.

Results: `Reset`, `UserNotFound`, `Contended` (row busy, retry), `OperatorNotAllowed` (operator id not in `Support:OperatorIds`, or the list is empty). A malformed ticket or operator id is refused with an error that does not repeat the value.

## Inputs

- **Ticket id**: the support ticket id only, `\A[A-Z]{2,6}-[0-9]{1,8}\z` (at most 15 characters, for example `SUP-1042`). Never free text, never a name or email.
- **Operator id**: the operator's opaque id, `\Aop_[a-z0-9]{6,32}\z`, listed in `Support:OperatorIds` (at most 50, unique; empty by default, which means every reset is refused).

## Where operator and ticket data live (ADR-0005 R7)

- The application stores only the opaque `operatorId` and the ticket id.
- **Operator roster** (`operatorId` → person): a document owned by the **support lead**, outside the application, its database and its logs. Readers: the support lead and the security/privacy owner. Retention: at least as long as any audit row naming the id (12 months, M7) plus the dispute window decided in the brief 08 legal review. Location: _to be filled in by the support lead_.
- **Ticket contents** (the parent's request, identity-verification notes): the **support ticket system**. Readers: the assigned support staff, the support lead, the security/privacy owner. Retention: the support retention schedule (to be recorded in the PIA/retention schedule, M7). Location: _to be filled in_.
- Tickets must **never** contain a password, TOTP secret, `otpauthUri`, or recovery code.

## Important

- **`Support:OperatorIds` is not operator authentication.** It only limits which opaque ids can appear in the audit row. Anyone who can invoke the reset can claim any listed id. Operator authentication must come from the invocation path, which does not exist yet.
- Revoked sessions' access tokens stay valid for up to 10 minutes (ADR-0001). Until an MFA/credential epoch exists, the procedure must wait out that window before telling the parent the reset is complete.
- **Migration rollback:** rolling back past migration `20261203101425_AuditActorTypeOperator` fails once any audit row has `ActorType = operator` (the restored check constraint does not allow it). Handle those rows by hand first, or treat the rollback as unsupported once a reset has run.

## Procedure (to be completed before production)

1. Verify the parent's identity out of band and record it in the ticket (no secrets in the ticket).
2. _Invocation path: open (CLI or admin tool, separate ADR)._
3. Run the reset with the ticket id and your operator id; on `Contended`, retry.
4. Wait 10 minutes (access-token residual), then tell the parent to sign in and enroll a new authenticator.
5. Close the ticket with the reset time; never paste codes or secrets.
