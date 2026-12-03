using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Mfa;

public enum MfaResetResult
{
    Reset,
    UserNotFound,

    /// <summary>The account row was busy (lock timeout). Nothing changed; the operator retries.</summary>
    Contended,

    /// <summary>
    /// The operator id is not in <c>Support:OperatorIds</c>, or the list is empty (the default). Nothing was read or
    /// changed.
    /// </summary>
    OperatorNotAllowed,
}

/// <summary>
/// Manual MFA reset, the Phase 1 support path (ADR-0002 "Manual MFA reset", S7; operator actor ADR-0005 decision 4).
/// A service operation with no route, run only after out-of-band identity verification. Under the user row lock and
/// in one commit it clears the TOTP columns and <c>TwoFactorEnabled</c>, deletes all recovery codes, kills every
/// outstanding challenge (<c>ExpiresAt = CreatedAt</c>; the filter and the value use no clock, so a reset run on a
/// clock that is ahead or behind still kills every challenge any node could see as live),
/// revokes every session (<c>mfa_reset</c>, ADR-0001 revocation rules), and writes <c>auth.mfa.reset</c>
/// (actor <c>operator</c>, step <c>reset</c>, the ticket id as reason, the opaque operator id) and
/// <c>auth.sessions.revoked_all</c> (always). It verifies no credential and does not touch the lockout counter. The
/// next login is a pre-enrollment login.
/// <para>
/// The <c>Support:OperatorIds</c> allow-list only limits which ids can appear in the audit row; it is <b>not</b>
/// operator authentication (ADR-0005 R7). The reset must not run in production until the MfaReset gate (an
/// authenticated invocation path and the runbook, <c>docs/runbooks/mfa-reset.md</c>) is closed.
/// </para>
/// </summary>
public sealed class MfaReset(
    AppDbContext db,
    AccountAttemptGuard attemptGuard,
    SessionRevocation revocation,
    IAuditLog auditLog,
    IOptions<SupportOptions> supportOptions,
    ILogger<MfaReset> logger)
{
    private const int MaxRounds = 2;

    /// <param name="ticketId">Support ticket id only (<c>\A[A-Z]{2,6}-[0-9]{1,8}\z</c>, at most 15), never free text.</param>
    /// <param name="operatorId">Opaque operator id (<c>\Aop_[a-z0-9]{6,32}\z</c>) listed in <c>Support:OperatorIds</c>.</param>
    /// <exception cref="ArgumentException">A malformed ticket or operator id (the value is not echoed).</exception>
    public async Task<MfaResetResult> ResetAsync(Guid userId, string ticketId, string operatorId, CancellationToken cancellationToken)
    {
        if (!IdentityAuditSchemas.TicketId.IsMatch(ticketId))
        {
            throw new ArgumentException("The ticket id must be a support ticket id such as 'SUP-1042' (2-6 capitals, '-', 1-8 digits).", nameof(ticketId));
        }

        if (!IdentityAuditSchemas.OperatorId.IsMatch(operatorId))
        {
            throw new ArgumentException("The operator id must be an opaque id: 'op_' followed by 6 to 32 of a-z, 0-9.", nameof(operatorId));
        }

        if (!supportOptions.Value.OperatorIds.Contains(operatorId, StringComparer.Ordinal))
        {
            IdentityLog.MfaResetRefused(logger, userId);
            return MfaResetResult.OperatorNotAllowed;
        }

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return MfaResetResult.UserNotFound;
        }

        try
        {
            for (var round = 1; round <= MaxRounds; round++)
            {
                // Once started, the reset completes or rolls back as a whole: no cancellation.
                await using var attempt = await attemptGuard.BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
                if (attempt is not null)
                {
                    return await ResetUnderLockAsync(attempt, ticketId, operatorId);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            db.ChangeTracker.Clear();
            IdentityLog.MfaResetContended(logger, userId);
            return MfaResetResult.Contended;
        }
    }

    private async Task<MfaResetResult> ResetUnderLockAsync(AccountAttemptScope attempt, string ticketId, string operatorId)
    {
        var none = CancellationToken.None;
        var userId = attempt.User.Id;

        await attempt.ExecuteAsync(() => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.TwoFactorEnabled, false)
            .SetProperty(u => u.TotpSecretProtected, (string?)null)
            .SetProperty(u => u.TotpPendingSecretProtected, (string?)null)
            .SetProperty(u => u.TotpPendingExpiresAt, (DateTimeOffset?)null)
            .SetProperty(u => u.TotpEnabledAt, (DateTimeOffset?)null)
            .SetProperty(u => u.TotpLastUsedStep, (long?)null)
            .SetProperty(u => u.ConcurrencyStamp, Guid.NewGuid().ToString()), none));
        await attempt.ExecuteAsync(() => db.Set<RecoveryCode>().Where(c => c.UserId == userId).ExecuteDeleteAsync(none));
        var killed = await attempt.ExecuteAsync(() => db.Set<MfaChallenge>()
            .Where(c => c.UserId == userId && c.ConsumedAt == null && c.ExpiresAt > c.CreatedAt)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ExpiresAt, c => c.CreatedAt), none));
        var revoked = await attempt.ExecuteAsync(() =>
            revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.MfaReset, AuditActorType.System, none, credentialChange: true));

        var familyId = await attempt.ExecuteAsync(() => db.Set<FamilyMembership>().AsNoTracking()
            .Where(m => m.UserId == userId).Select(m => (Guid?)m.FamilyId).SingleOrDefaultAsync(none));
        auditLog.Record(new AuditEntry(AuthAuditEvents.MfaReset, AuditOutcome.Success)
        {
            Severity = AuditSeverity.Warning,
            ActorType = AuditActorType.Operator,
            ActorUserId = userId, // the subject account; the operator is named only by the opaque operatorId
            FamilyId = familyId,
            Data = new Dictionary<string, object?>
            {
                [AuditDataKeys.Step] = AuthSteps.Reset,
                [AuditDataKeys.Reason] = ticketId,
                [AuditDataKeys.OperatorId] = operatorId,
            },
        });
        await attempt.CommitAsync(none);

        IdentityLog.SessionsRevokedAll(logger, userId, revoked, SessionRevokedReasons.MfaReset);
        IdentityLog.MfaResetCompleted(logger, userId, killed);
        return MfaResetResult.Reset;
    }
}
