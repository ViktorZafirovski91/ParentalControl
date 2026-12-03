using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Audit entries shared by the code-verifying steps. Data holds only reason codes, counts, and method names: never
/// a submitted code, recovery code, secret, or token (ADR-0004). <c>ActorUserId</c> is the subject account.
/// Every MFA event carries the account's <c>FamilyId</c> and a <c>step</c> (<see cref="AuthSteps"/>), so brief 07's
/// access history can list them per family without joining other tables (ADR-0005 decision 4). The failure and
/// lockout entries built here are written inside the transaction that moves a security counter; their schemas accept
/// a null family for a membership-less account (<c>AuditFamilyIdPresence.WhenAccountHasFamily</c>), so a missing
/// membership can never roll the counter back (S8b security gate M-1).
/// </summary>
internal static class MfaAudit
{
    /// <summary>
    /// The family of the account, read from the membership (authoritative, not the token's <c>fid</c>). Inside an
    /// <c>AccountAttemptScope</c> call it through <c>ExecuteAsync</c>. Null when the account has no membership: pass
    /// it on as is; never let it gate a counter, challenge-kill, or revocation write (ADR-0005 decision 4).
    /// </summary>
    public static Task<Guid?> FamilyIdOfAsync(AppDbContext db, Guid userId, CancellationToken cancellationToken) =>
        db.Set<FamilyMembership>().AsNoTracking()
            .Where(m => m.UserId == userId).Select(m => (Guid?)m.FamilyId).SingleOrDefaultAsync(cancellationToken);

    /// <param name="step"><see cref="AuthSteps.LoginMfa"/>, <see cref="AuthSteps.Confirm"/>, or <see cref="AuthSteps.Regenerate"/>.</param>
    /// <param name="actor">Anonymous for <c>login/mfa</c>; parent for bearer-authenticated steps (confirm, regenerate).</param>
    /// <param name="familyId">The account's membership family (<see cref="FamilyIdOfAsync"/>); null only without a membership.</param>
    /// <param name="attemptsRemaining">
    /// <c>login/mfa</c> only, and never with <c>secret_unavailable</c>. The key-level audit schema cannot express this
    /// cross-key condition, so it is enforced here: a violating call throws <see cref="ArgumentException"/>.
    /// </param>
    public static AuditEntry ChallengeFailed(
        Guid userId, string step, string reason, AuditActorType actor, Guid? familyId, Guid? sessionId = null, int? attemptsRemaining = null, string? method = null)
    {
        if (attemptsRemaining is not null)
        {
            // Programming errors; the messages name only the rule, never a value.
            if (!string.Equals(step, AuthSteps.LoginMfa, StringComparison.Ordinal))
            {
                throw new ArgumentException("attemptsRemaining is only allowed on the MFA login step.", nameof(attemptsRemaining));
            }

            if (string.Equals(reason, AuthAuditEvents.MfaFailedReasons.SecretUnavailable, StringComparison.Ordinal))
            {
                throw new ArgumentException("attemptsRemaining is not allowed when the TOTP secret is unavailable.", nameof(attemptsRemaining));
            }
        }

        var data = new Dictionary<string, object?> { [AuditDataKeys.Step] = step, [AuditDataKeys.Reason] = reason };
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

    /// <summary>
    /// Password failure of the bearer-authenticated setup step: <c>auth.login.failed</c> with step <c>setup</c> (ADR-0002
    /// checklist). Unlike password login it carries the family, which is read anyway for the session's account.
    /// </summary>
    public static AuditEntry PasswordFailed(Guid userId, string reason, Guid? sessionId, Guid? familyId) =>
        new(AuthAuditEvents.LoginFailed, AuditOutcome.Failure)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = userId,
            SessionId = sessionId,
            FamilyId = familyId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason, [AuditDataKeys.Step] = AuthSteps.Setup },
        };

    /// <param name="step">The step whose failure started the lockout (any of <see cref="AuthSteps"/> except reset).</param>
    public static AuditEntry LockoutStarted(Guid userId, string step, int retryAfterSeconds, AuditActorType actor, Guid? familyId, Guid? sessionId = null) =>
        new(AuthAuditEvents.LockoutStarted, AuditOutcome.Failure)
        {
            Severity = AuditSeverity.Warning,
            ActorType = actor,
            ActorUserId = userId,
            SessionId = sessionId,
            FamilyId = familyId,
            Data = new Dictionary<string, object?>
            {
                [AuditDataKeys.Step] = step,
                [AuditDataKeys.RetryAfterSeconds] = retryAfterSeconds,
            },
        };
}
