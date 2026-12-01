using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Audit entries shared by the code-verifying steps. Data holds only reason codes, counts, and method names: never
/// a submitted code, recovery code, secret, or token (ADR-0004). <c>ActorUserId</c> is the subject account.
/// MFA events carry the account's <c>FamilyId</c> where the membership is known, so brief 07's access history can
/// list them per family without joining other tables (ADR-0002 pre-production item, security L-3).
/// </summary>
internal static class MfaAudit
{
    /// <summary>
    /// The family of the account, read from the membership (authoritative, not the token's <c>fid</c>). Inside an
    /// <c>AccountAttemptScope</c> call it through <c>ExecuteAsync</c>.
    /// </summary>
    public static Task<Guid?> FamilyIdOfAsync(AppDbContext db, Guid userId, CancellationToken cancellationToken) =>
        db.Set<FamilyMembership>().AsNoTracking()
            .Where(m => m.UserId == userId).Select(m => (Guid?)m.FamilyId).SingleOrDefaultAsync(cancellationToken);

    /// <param name="actor">Anonymous for <c>login/mfa</c>; parent for bearer-authenticated steps (confirm, regenerate).</param>
    public static AuditEntry ChallengeFailed(
        Guid userId, string reason, AuditActorType actor, Guid? sessionId = null, Guid? familyId = null, int? attemptsRemaining = null, string? method = null)
    {
        var data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason };
        if (attemptsRemaining is { } remaining)
        {
            data[AuditDataKeys.AttemptsRemaining] = remaining;
        }

        if (method is not null)
        {
            data[AuditDataKeys.Method] = method;
        }

        return new AuditEntry(AuthAuditEvents.MfaChallengeFailed, AuditOutcome.Failure)
        {
            ActorType = actor,
            ActorUserId = userId,
            SessionId = sessionId,
            FamilyId = familyId,
            Data = data,
        };
    }

    /// <summary>Password failure of a bearer-authenticated step (setup): <c>auth.login.failed</c> per the ADR-0002 checklist.</summary>
    public static AuditEntry PasswordFailed(Guid userId, string reason, Guid? sessionId, Guid? familyId) =>
        new(AuthAuditEvents.LoginFailed, AuditOutcome.Failure)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = userId,
            SessionId = sessionId,
            FamilyId = familyId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason },
        };

    public static AuditEntry LockoutStarted(Guid userId, int retryAfterSeconds, AuditActorType actor, Guid? sessionId = null, Guid? familyId = null) =>
        new(AuthAuditEvents.LockoutStarted, AuditOutcome.Failure)
        {
            Severity = AuditSeverity.Warning,
            ActorType = actor,
            ActorUserId = userId,
            SessionId = sessionId,
            FamilyId = familyId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.RetryAfterSeconds] = retryAfterSeconds },
        };
}
