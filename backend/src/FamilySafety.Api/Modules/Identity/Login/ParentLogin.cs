using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.Registration;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Login;

public abstract record LoginOutcome
{
    /// <summary>Full authentication (Phase 1: only a parent who has not enrolled TOTP yet).</summary>
    public sealed record Authenticated(IssuedSession Session, bool MfaEnrollmentRequired) : LoginOutcome;

    /// <summary>Password accepted; the second factor is pending (ADR-0002). No session exists yet.</summary>
    public sealed record MfaRequired(string MfaToken, DateTimeOffset ExpiresAt) : LoginOutcome
    {
        // The plaintext mfaToken is a bearer secret for the second step (security N-1): never printed.
        protected override bool PrintMembers(System.Text.StringBuilder builder)
        {
            builder.Secret(nameof(MfaToken), MfaToken).Plain(nameof(ExpiresAt), ExpiresAt);
            return true;
        }
    }

    /// <summary>Unknown email or wrong password; deliberately indistinguishable.</summary>
    public sealed record InvalidCredentials : LoginOutcome;

    public sealed record Locked(int RetryAfterSeconds) : LoginOutcome;
}

/// <summary>Verify-time cost equalizer: one hash made once, with the host's own hasher settings.</summary>
public sealed class DummyPasswordHash
{
    private string? _hash;

    public ParentUser User { get; } = new();

    public string Get(IPasswordHasher<ParentUser> hasher)
    {
        if (_hash is null)
        {
            Interlocked.CompareExchange(ref _hash, hasher.HashPassword(User, Guid.NewGuid().ToString("N")), null);
        }

        return _hash;
    }
}

/// <summary>
/// The password step of login on <see cref="UserManager{TUser}"/> data only, in the ADR-0001 H1 order. SignInManager
/// is deliberately not used: it calls a TwoFactorRememberMe cookie scheme this host does not have.
/// <para>
/// The password is verified first, with no transaction, lock, or open connection (PBKDF2 takes tens of
/// milliseconds; holding a pooled connection through it would let a guessing burst exhaust the pool). Only then
/// does <see cref="AccountAttemptGuard"/> take the per-user row lock for the few statements that decide the
/// outcome: credential unchanged, lockout check, count or reset, session or challenge, audit. A locked account
/// answers 423 whatever the verification said and is not counted further. After verification every write uses
/// <see cref="CancellationToken.None"/>, so a client abort cannot leave an attempt uncounted.
/// </para>
/// The access-failed count is reset only at full authentication, never when an MFA step is still pending.
/// </summary>
public sealed class ParentLogin(
    AppDbContext db,
    UserManager<ParentUser> userManager,
    IPasswordHasher<ParentUser> passwordHasher,
    DummyPasswordHash dummyHash,
    AccountAttemptGuard attemptGuard,
    SessionIssuer sessionIssuer,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    ILogger<ParentLogin> logger)
{
    public static readonly TimeSpan MfaChallengeLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Verify-then-lock rounds before failing closed when the credential keeps changing underneath.</summary>
    private const int MaxVerificationRounds = 2;

    /// <param name="rawEmail">As submitted; normalized here with the registration rules.</param>
    /// <param name="password">Non-empty (checked by the endpoint).</param>
    public async Task<LoginOutcome> LoginAsync(string? rawEmail, string password, CancellationToken cancellationToken)
    {
        // 1. Find the account. An address that fails the registration rules cannot belong to any account.
        var user = EmailAddressRules.TryNormalize(rawEmail, out var email, out _)
            ? await userManager.FindByEmailAsync(email)
            : null;

        // No account can have a password longer than the registration maximum: same cost, same answer, no count.
        if (user is null || password.Length > PasswordPolicy.MaxLength)
        {
            passwordHasher.VerifyHashedPassword(dummyHash.User, dummyHash.Get(passwordHasher), password);
            await RecordFailureAsync(user?.Id, password.Length > PasswordPolicy.MaxLength
                ? AuthAuditEvents.LoginFailedReasons.PasswordTooLong
                : AuthAuditEvents.LoginFailedReasons.UnknownAccount, CancellationToken.None);
            return new LoginOutcome.InvalidCredentials();
        }

        try
        {
            for (var round = 1; round <= MaxVerificationRounds; round++)
            {
                // 2. Verify outside any transaction (one hash verification per round).
                var snapshot = CredentialSnapshot.Of(user);
                var verification = Verify(user, password);

                // 3. Lock, re-read, decide. From here on the attempt must complete, so no cancellation.
                await using var attempt = await attemptGuard.BeginAsync(user, snapshot, CancellationToken.None);
                if (attempt is not null)
                {
                    return await DecideAsync(attempt, password, verification);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            // Fail closed: no session, no free attempt, no 500. 401 (not 423) keeps it enumeration-safe.
            db.ChangeTracker.Clear();
            await RecordFailureAsync(user.Id, AuthAuditEvents.LoginFailedReasons.Contended, CancellationToken.None);
            return new LoginOutcome.InvalidCredentials();
        }
    }

    private PasswordVerificationResult Verify(ParentUser user, string password)
    {
        if (user.PasswordHash is null)
        {
            passwordHasher.VerifyHashedPassword(dummyHash.User, dummyHash.Get(passwordHasher), password);
            return PasswordVerificationResult.Failed;
        }

        return passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
    }

    private async Task<LoginOutcome> DecideAsync(AccountAttemptScope attempt, string password, PasswordVerificationResult verification)
    {
        var none = CancellationToken.None;
        var user = attempt.User;

        // Lockout first: a locked account never confirms a correct password and is not counted further.
        if (attempt.IsLockedOut)
        {
            RecordLoginFailed(user.Id, AuthAuditEvents.LoginFailedReasons.Locked);
            await attempt.CommitAsync(none);
            return new LoginOutcome.Locked(attempt.RetryAfterSeconds);
        }

        if (verification == PasswordVerificationResult.Failed)
        {
            var failure = await attempt.RecordFailureAsync(none);
            if (failure.LockoutStarted)
            {
                // FamilyId from the membership, read under the lock (security N-3); same entry shape as the MFA steps.
                var familyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
                auditLog.Record(MfaAudit.LockoutStarted(user.Id, AuthSteps.Login, failure.RetryAfterSeconds, AuditActorType.Anonymous, familyId));
                await attempt.CommitAsync(none);
                IdentityLog.LockoutStarted(logger, user.Id);
                return new LoginOutcome.Locked(failure.RetryAfterSeconds);
            }

            RecordLoginFailed(user.Id, AuthAuditEvents.LoginFailedReasons.BadPassword);
            await attempt.CommitAsync(none);
            return new LoginOutcome.InvalidCredentials();
        }

        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
        {
            // Rare (hasher settings changed). One extra hash under the lock keeps the stored hash current.
            await attempt.UpdatePasswordHashAsync(passwordHasher.HashPassword(user, password), none);
        }

        // MFA enrolled: second factor pending. The access-failed count is NOT reset here (H1).
        if (user.TwoFactorEnabled)
        {
            // Outstanding-challenge cap (ADR-0002): the new challenge plus at most MaxOutstanding - 1 older live ones.
            // The kill and the new challenge commit together with this attempt.
            var now = timeProvider.GetUtcNow();
            var killed = await attempt.ExecuteAsync(() =>
                MfaChallenges.KillOldestLiveAsync(db, user.Id, MfaChallenges.MaxOutstandingPerUser - 1, now, none));
            var (token, challenge) = AddMfaChallenge(user, now);
            await attempt.CommitAsync(none);
            if (killed > 0)
            {
                IdentityLog.MfaChallengesSuperseded(logger, user.Id, killed);
            }

            IdentityLog.MfaChallengeIssued(logger, user.Id, challenge.Id);
            return new LoginOutcome.MfaRequired(token, challenge.ExpiresAt);
        }

        // Not enrolled yet (registration or abandoned enrollment): full authentication of a pre-enrollment
        // session (ADR-0002). Counter reset, session, and audit commit together, under the same lock.
        var membership = await attempt.ExecuteAsync(() => db.Set<FamilyMembership>().AsNoTracking()
            .SingleOrDefaultAsync(m => m.UserId == user.Id, none))
            ?? throw new InvalidOperationException("Parent account has no family membership.");

        await attempt.ResetFailuresAsync(none);
        var issued = sessionIssuer.CreatePreEnrollmentSession(user.Id, membership.FamilyId, membership.Role);
        auditLog.Record(new AuditEntry(AuthAuditEvents.LoginSucceeded, AuditOutcome.Success)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = membership.FamilyId,
            SessionId = issued.Session.Id,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Method] = AuthAuditEvents.LoginMethods.Password },
        });
        await attempt.CommitAsync(none);

        IdentityLog.LoginSucceeded(logger, user.Id, issued.Session.Id);
        return new LoginOutcome.Authenticated(issued, MfaEnrollmentRequired: true);
    }

    private (string Token, MfaChallenge Challenge) AddMfaChallenge(ParentUser user, DateTimeOffset now)
    {
        var token = OpaqueToken.Generate();
        var challenge = new MfaChallenge
        {
            Id = Guid.CreateVersion7(now),
            UserId = user.Id,
            TokenHash = token.Hash,
            CreatedAt = now,
            ExpiresAt = now + MfaChallengeLifetime,
        };
        db.Add(challenge);
        return (token.Value, challenge);
    }

    private void RecordLoginFailed(Guid userId, string reason)
    {
        auditLog.Record(LoginFailedEntry(userId, reason));
        IdentityLog.LoginFailed(logger, reason);
    }

    private async Task RecordFailureAsync(Guid? userId, string reason, CancellationToken cancellationToken)
    {
        await auditLog.RecordAndSaveAsync(LoginFailedEntry(userId, reason), cancellationToken);
        IdentityLog.LoginFailed(logger, reason);
    }

    /// <summary>
    /// Account-scoped (ADR-0004 note N-3): <c>ActorUserId</c> only, no <c>FamilyId</c> (the family is resolved at query
    /// time through the membership); <c>unknown_account</c> has no user at all.
    /// </summary>
    private static AuditEntry LoginFailedEntry(Guid? userId, string reason) =>
        new(AuthAuditEvents.LoginFailed, AuditOutcome.Failure)
        {
            ActorType = AuditActorType.Anonymous,
            ActorUserId = userId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason, [AuditDataKeys.Step] = AuthSteps.Login },
        };
}
