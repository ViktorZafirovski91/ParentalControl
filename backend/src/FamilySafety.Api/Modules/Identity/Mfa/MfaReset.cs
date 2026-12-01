using System.Text.RegularExpressions;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

public enum MfaResetResult
{
    Reset,
    UserNotFound,

    /// <summary>The account row was busy (lock timeout). Nothing changed; the operator retries.</summary>
    Contended,
}

/// <summary>
/// Manual MFA reset, the Phase 1 support path (ADR-0002 "Manual MFA reset", S7). A service operation with no
/// route, run only after out-of-band identity verification. Under the user row lock and in one commit it clears
/// the TOTP columns and <c>TwoFactorEnabled</c>, deletes all recovery codes, kills every outstanding challenge
/// (<c>ExpiresAt = CreatedAt</c>; the filter and the value use no clock, so a reset run on a clock that is ahead
/// or behind still kills every challenge any node could see as live),
/// revokes every session (<c>mfa_reset</c>, ADR-0001 revocation rules), and writes <c>auth.mfa.reset</c>
/// (actor system, the ticket reference as reason) and <c>auth.sessions.revoked_all</c> (always). It verifies no
/// credential and does not touch the lockout counter. The next login is a pre-enrollment login.
/// </summary>
public sealed partial class MfaReset(
    AppDbContext db,
    AccountAttemptGuard attemptGuard,
    SessionRevocation revocation,
    IAuditLog auditLog,
    ILogger<MfaReset> logger)
{
    private const int MaxRounds = 2;

    /// <param name="ticketReference">A support ticket code (letters, digits, <c>_ . -</c>, at most 64), never free text.</param>
    public async Task<MfaResetResult> ResetAsync(Guid userId, string ticketReference, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(ticketReference) || !TicketReferencePattern().IsMatch(ticketReference))
        {
            throw new ArgumentException("The ticket reference must be a code of 1 to 64 letters, digits, '_', '.', or '-'.", nameof(ticketReference));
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
                    return await ResetUnderLockAsync(attempt, ticketReference);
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

    private async Task<MfaResetResult> ResetUnderLockAsync(AccountAttemptScope attempt, string ticketReference)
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
            ActorType = AuditActorType.System,
            ActorUserId = userId, // the subject account, not the operator
            FamilyId = familyId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = ticketReference },
        });
        await attempt.CommitAsync(none);

        IdentityLog.SessionsRevokedAll(logger, userId, revoked, SessionRevokedReasons.MfaReset);
        IdentityLog.MfaResetCompleted(logger, userId, killed);
        return MfaResetResult.Reset;
    }

    [GeneratedRegex("^[A-Za-z0-9_.\\-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex TicketReferencePattern();
}
