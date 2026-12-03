using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

public abstract record RegenerateOutcome
{
    public sealed record Regenerated(IReadOnlyList<string> RecoveryCodes) : RegenerateOutcome
    {
        protected override bool PrintMembers(System.Text.StringBuilder builder)
        {
            builder.Secret(nameof(RecoveryCodes), RecoveryCodes);
            return true;
        }
    }

    public sealed record InvalidCode : RegenerateOutcome;

    public sealed record Locked(int RetryAfterSeconds) : RegenerateOutcome;

    /// <summary>The token's session is revoked or expired, or the token outlived its account. Nothing changed.</summary>
    public sealed record SessionExpired : RegenerateOutcome;

    /// <summary>The reloaded account has MFA off (for example after a manual reset): 403 <c>mfa_required</c>, nothing counted.</summary>
    public sealed record MfaNotEnabled : RegenerateOutcome;
}

/// <summary>
/// <c>mfa/recovery-codes/regenerate</c> (ADR-0002 "Recovery codes", S7): a current TOTP code, verified inside an
/// <see cref="AccountAttemptScope"/> with the replay rule, replaces the whole recovery-code set in one commit. A
/// wrong code counts toward the shared account counter; success creates no session and does not reset it.
/// <para>
/// Like confirm, regenerate requires a <b>live session</b> for the token's <c>sid</c>, checked before the lock and
/// again under it: a revoked session's access token stays valid for up to 10 minutes (ADR-0001) and must not mint
/// a fresh set of recovery codes (for example after logout-all or a manual reset). A dead session is 401
/// <c>session_expired</c> with nothing changed and nothing counted.
/// </para>
/// </summary>
public sealed class RecoveryCodeRegeneration(
    AppDbContext db,
    AccountAttemptGuard attemptGuard,
    MfaCodeVerifier verifier,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    ILogger<RecoveryCodeRegeneration> logger)
{
    private const string Step = AuthSteps.Regenerate;
    private const int MaxRounds = 2;

    public async Task<RegenerateOutcome> RegenerateAsync(Guid userId, Guid sessionId, string code, CancellationToken cancellationToken)
    {
        // Live session (pre-check): no lock is taken and nothing is counted for a dead session.
        if (!await SessionLiveness.IsLiveAsync(db, userId, sessionId, timeProvider.GetUtcNow(), cancellationToken))
        {
            IdentityLog.MfaStepFailed(logger, Step, nameof(RegenerateOutcome.SessionExpired));
            return new RegenerateOutcome.SessionExpired();
        }

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return new RegenerateOutcome.SessionExpired();
        }

        try
        {
            for (var round = 1; round <= MaxRounds; round++)
            {
                await using var attempt = await attemptGuard.BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
                if (attempt is not null)
                {
                    return await DecideAsync(attempt, sessionId, code);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            db.ChangeTracker.Clear();
            var familyId = await MfaAudit.FamilyIdOfAsync(db, userId, CancellationToken.None);
            await auditLog.RecordAndSaveAsync(
                MfaAudit.ChallengeFailed(userId, Step, AuthAuditEvents.MfaFailedReasons.Contended, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp),
                CancellationToken.None);
            IdentityLog.MfaStepFailed(logger, Step, AuthAuditEvents.MfaFailedReasons.Contended);
            return new RegenerateOutcome.InvalidCode();
        }
    }

    private async Task<RegenerateOutcome> DecideAsync(AccountAttemptScope attempt, Guid sessionId, string code)
    {
        var none = CancellationToken.None;
        var user = attempt.User;

        // Re-check the session under the lock: a logout-all or reset that committed while this request queued
        // revoked it. Nothing is staged yet, so disposing the scope rolls back nothing.
        if (!await attempt.ExecuteAsync(() => SessionLiveness.IsLiveAsync(db, user.Id, sessionId, timeProvider.GetUtcNow(), none)))
        {
            IdentityLog.MfaStepFailed(logger, Step, nameof(RegenerateOutcome.SessionExpired));
            return new RegenerateOutcome.SessionExpired();
        }

        var familyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
        if (attempt.IsLockedOut)
        {
            auditLog.Record(MfaAudit.ChallengeFailed(user.Id, Step, AuthAuditEvents.MfaFailedReasons.Locked, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp));
            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, Step, AuthAuditEvents.MfaFailedReasons.Locked);
            return new RegenerateOutcome.Locked(attempt.RetryAfterSeconds);
        }

        // ADR-0002 "Recovery codes": MFA off on the reloaded user is 403 mfa_required, checked before the code, so
        // nothing is counted or audited as a failure. Nothing is staged yet; disposing the scope rolls back nothing.
        if (!user.TwoFactorEnabled)
        {
            IdentityLog.MfaStepFailed(logger, Step, nameof(RegenerateOutcome.MfaNotEnabled));
            return new RegenerateOutcome.MfaNotEnabled();
        }

        var now = timeProvider.GetUtcNow();
        if (!await verifier.VerifyActiveTotpAsync(attempt, code, now))
        {
            var failure = await attempt.RecordFailureAsync(none);
            auditLog.Record(MfaAudit.ChallengeFailed(user.Id, Step, AuthAuditEvents.MfaFailedReasons.BadCode, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp));
            if (failure.LockoutStarted)
            {
                auditLog.Record(MfaAudit.LockoutStarted(user.Id, Step, failure.RetryAfterSeconds, AuditActorType.Parent, familyId, sessionId));
                await attempt.CommitAsync(none);
                IdentityLog.LockoutStarted(logger, user.Id);
                return new RegenerateOutcome.Locked(failure.RetryAfterSeconds);
            }

            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, Step, AuthAuditEvents.MfaFailedReasons.BadCode);
            return new RegenerateOutcome.InvalidCode();
        }

        var codes = await RecoveryCodeStore.ReplaceAsync(attempt, db, user.Id, now);
        auditLog.Record(new AuditEntry(AuthAuditEvents.MfaRecoveryCodesRegenerated, AuditOutcome.Success)
        {
            Severity = AuditSeverity.Warning,
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = familyId,
            SessionId = sessionId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Step] = Step },
        });
        await attempt.CommitAsync(none);
        IdentityLog.RecoveryCodesRegenerated(logger, user.Id);
        return new RegenerateOutcome.Regenerated(codes);
    }
}
