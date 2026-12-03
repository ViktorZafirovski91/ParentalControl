using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Login;

public abstract record MfaLoginOutcome
{
    public sealed record Authenticated(IssuedSession Session) : MfaLoginOutcome;

    /// <summary>Malformed, unknown, expired, consumed, killed, or capped challenge. Nothing was counted.</summary>
    public sealed record ChallengeExpired : MfaLoginOutcome;

    public sealed record InvalidCode(int AttemptsRemaining) : MfaLoginOutcome;

    public sealed record Locked(int RetryAfterSeconds) : MfaLoginOutcome;
}

/// <summary>
/// The second step of login (ADR-0002 "Login with MFA", S7), in the normative order: parse the <c>mfaToken</c>
/// with <see cref="OpaqueToken.TryHash"/> and look up the challenge (no lock, nothing counted when it is not
/// live); open the <see cref="AccountAttemptScope"/> for its user and re-read the challenge under the lock; 423
/// when locked (no counter moves); a challenge of an account whose MFA is off is dead (nothing counted, no
/// session); verify the TOTP code (replay rule) or a recovery code (single use).
/// <para>
/// Failure: challenge <c>FailedAttempts</c> + 1 (dead at 5), account counter + 1, and the audit in one commit.
/// Success: challenge consumed, single-use marker, counter reset, MFA session, and audit in one commit.
/// Contention anywhere: rolled back, 401 <c>invalid_mfa_code</c> with <c>attemptsRemaining</c> unchanged, audit
/// <c>contended</c>. Everything after the lock runs with <see cref="CancellationToken.None"/>.
/// </para>
/// </summary>
public sealed class ParentMfaLogin(
    AppDbContext db,
    AccountAttemptGuard attemptGuard,
    MfaCodeVerifier verifier,
    SessionIssuer sessionIssuer,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    ILogger<ParentMfaLogin> logger)
{
    private const string Step = AuthSteps.LoginMfa;

    /// <summary>Lock rounds when the credential changes between the read and the lock (as in password login).</summary>
    private const int MaxRounds = 2;

    /// <param name="code">TOTP code, or null when <paramref name="recoveryCode"/> is used (exactly one is set; checked by the endpoint).</param>
    public async Task<MfaLoginOutcome> VerifyAsync(string? mfaToken, string? code, string? recoveryCode, CancellationToken cancellationToken)
    {
        // 1. Parse and look up. Malformed input is "no such challenge", never a 500.
        if (!OpaqueToken.TryHash(mfaToken, out var hash))
        {
            return Expired(null);
        }

        var challenge = await db.Set<MfaChallenge>().AsNoTracking().SingleOrDefaultAsync(c => c.TokenHash == hash, cancellationToken);
        if (challenge is null || !MfaChallenges.IsLive(challenge, timeProvider.GetUtcNow()))
        {
            return Expired(challenge?.Id);
        }

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == challenge.UserId, cancellationToken);
        if (user is null)
        {
            return Expired(challenge.Id);
        }

        var method = code is not null ? AuthAuditEvents.MfaMethods.Totp : AuthAuditEvents.MfaMethods.RecoveryCode;
        try
        {
            for (var round = 1; round <= MaxRounds; round++)
            {
                // 2. Lock and reload. From here on the attempt completes, so no cancellation.
                await using var attempt = await attemptGuard.BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
                if (attempt is not null)
                {
                    return await DecideAsync(attempt, challenge.Id, code, recoveryCode, method);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            // Rolled back: no challenge attempt consumed, no counter change. 401 with the pre-lock attempts left.
            db.ChangeTracker.Clear();
            var remaining = MfaChallenges.AttemptsRemaining(challenge.FailedAttempts);
            var familyId = await MfaAudit.FamilyIdOfAsync(db, user.Id, CancellationToken.None);
            await auditLog.RecordAndSaveAsync(
                MfaAudit.ChallengeFailed(user.Id, Step, AuthAuditEvents.MfaFailedReasons.Contended, AuditActorType.Anonymous, familyId, attemptsRemaining: remaining, method: method),
                CancellationToken.None);
            IdentityLog.MfaStepFailed(logger, Step, AuthAuditEvents.MfaFailedReasons.Contended);
            return new MfaLoginOutcome.InvalidCode(remaining);
        }
    }

    private async Task<MfaLoginOutcome> DecideAsync(AccountAttemptScope attempt, Guid challengeId, string? code, string? recoveryCode, string method)
    {
        var none = CancellationToken.None;
        var user = attempt.User;
        var now = timeProvider.GetUtcNow();

        // Re-read under the lock: a parallel request may have consumed or killed it while this one queued.
        var challenge = await attempt.ExecuteAsync(() =>
            db.Set<MfaChallenge>().AsNoTracking().SingleOrDefaultAsync(c => c.Id == challengeId, none));
        if (challenge is null || !MfaChallenges.IsLive(challenge, now))
        {
            return Expired(challengeId);
        }

        // 3. Locked: neither counter moves.
        var familyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
        if (attempt.IsLockedOut)
        {
            auditLog.Record(MfaAudit.ChallengeFailed(user.Id, Step, AuthAuditEvents.MfaFailedReasons.Locked, AuditActorType.Anonymous, familyId, method: method));
            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, Step, AuthAuditEvents.MfaFailedReasons.Locked);
            return new MfaLoginOutcome.Locked(attempt.RetryAfterSeconds);
        }

        // 4. No second factor on the reloaded account (for example a reset that left a stray recovery-code row or a
        // challenge behind): the challenge is dead. Nothing is counted and no session is minted, so leftover codes
        // can never authenticate with amr=["pwd","mfa"] (ADR-0002 "Login with MFA" step 4). The verifier refuses
        // the same case independently.
        if (!user.TwoFactorEnabled)
        {
            return Expired(challenge.Id);
        }

        // 5. Verify. A success stages its single-use marker in this transaction.
        var verified = code is not null
            ? await verifier.VerifyActiveTotpAsync(attempt, code, now)
            : await verifier.UseRecoveryCodeAsync(attempt, recoveryCode, now);
        if (!verified)
        {
            return await FailAsync(attempt, challenge, method, familyId);
        }

        // 7. Success: the challenge is consumed exactly once (conditional), then the first full authentication.
        var consumed = await attempt.ExecuteAsync(() => db.Set<MfaChallenge>()
            .Where(c => c.Id == challenge.Id && c.ConsumedAt == null && c.ExpiresAt > now && c.FailedAttempts < MfaChallenges.MaxFailedAttempts)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ConsumedAt, now), none));
        if (consumed != 1)
        {
            return Expired(challenge.Id); // disposing the scope rolls back the single-use marker
        }

        var membership = await attempt.ExecuteAsync(() =>
                db.Set<FamilyMembership>().AsNoTracking().SingleOrDefaultAsync(m => m.UserId == user.Id, none))
            ?? throw new InvalidOperationException("Parent account has no family membership.");

        await attempt.ResetFailuresAsync(none);
        var issued = sessionIssuer.CreateMfaSession(user.Id, membership.FamilyId, membership.Role);
        auditLog.Record(new AuditEntry(AuthAuditEvents.MfaChallengeSucceeded, AuditOutcome.Success)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = membership.FamilyId,
            SessionId = issued.Session.Id,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Step] = Step, [AuditDataKeys.Method] = method },
        });
        if (recoveryCode is not null)
        {
            auditLog.Record(new AuditEntry(AuthAuditEvents.MfaRecoveryCodeUsed, AuditOutcome.Success)
            {
                Severity = AuditSeverity.Warning,
                ActorType = AuditActorType.Parent,
                ActorUserId = user.Id,
                FamilyId = membership.FamilyId,
                SessionId = issued.Session.Id,
                Data = new Dictionary<string, object?> { [AuditDataKeys.Step] = Step },
            });
        }

        await attempt.CommitAsync(none);
        IdentityLog.MfaLoginSucceeded(logger, user.Id, issued.Session.Id, method);
        return new MfaLoginOutcome.Authenticated(issued);
    }

    /// <summary>
    /// 6. Challenge attempt, account counter, and audit in one commit; 423 if this failure started the lockout. The
    /// attempt that reaches the cap also kills the challenge (<c>ExpiresAt = CreatedAt</c>, ADR-0002).
    /// </summary>
    private async Task<MfaLoginOutcome> FailAsync(AccountAttemptScope attempt, MfaChallenge challenge, string method, Guid? familyId)
    {
        var none = CancellationToken.None;
        var user = attempt.User;
        await attempt.ExecuteAsync(() => db.Set<MfaChallenge>()
            .Where(c => c.Id == challenge.Id)
            .ExecuteUpdateAsync(s => s
                .SetProperty(c => c.FailedAttempts, c => c.FailedAttempts + 1)
                .SetProperty(c => c.ExpiresAt, c => c.FailedAttempts + 1 >= MfaChallenges.MaxFailedAttempts ? c.CreatedAt : c.ExpiresAt), none));
        var remaining = MfaChallenges.AttemptsRemaining(challenge.FailedAttempts + 1);
        var reason = method == AuthAuditEvents.MfaMethods.Totp
            ? AuthAuditEvents.MfaFailedReasons.BadCode
            : AuthAuditEvents.MfaFailedReasons.BadRecoveryCode;

        var failure = await attempt.RecordFailureAsync(none);
        auditLog.Record(MfaAudit.ChallengeFailed(user.Id, Step, reason, AuditActorType.Anonymous, familyId, attemptsRemaining: remaining, method: method));
        if (failure.LockoutStarted)
        {
            auditLog.Record(MfaAudit.LockoutStarted(user.Id, Step, failure.RetryAfterSeconds, AuditActorType.Anonymous, familyId));
            await attempt.CommitAsync(none);
            IdentityLog.LockoutStarted(logger, user.Id);
            return new MfaLoginOutcome.Locked(failure.RetryAfterSeconds);
        }

        await attempt.CommitAsync(none);
        IdentityLog.MfaStepFailed(logger, Step, reason);
        return new MfaLoginOutcome.InvalidCode(remaining);
    }

    private MfaLoginOutcome Expired(Guid? challengeId)
    {
        IdentityLog.MfaChallengeRejected(logger, challengeId);
        return new MfaLoginOutcome.ChallengeExpired();
    }
}
