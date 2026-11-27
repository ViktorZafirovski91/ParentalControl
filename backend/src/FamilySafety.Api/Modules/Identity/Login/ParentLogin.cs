using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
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
    public sealed record MfaRequired(string MfaToken, DateTimeOffset ExpiresAt) : LoginOutcome;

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
/// The password step of login on <see cref="UserManager{TUser}"/> only, in the ADR-0001 H1 order. SignInManager
/// is deliberately not used: it calls a TwoFactorRememberMe cookie scheme this host does not have.
/// For a known account the lockout check, the password check, and the counter update run under the per-user row
/// lock of <see cref="AccountAttemptGuard"/>, so parallel guesses are all counted and never fail with 500.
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

    /// <summary>Audit reason when the per-user lock could not be taken; the attempt fails closed as 401.</summary>
    public const string ContendedReason = "contended";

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
            await RecordFailureAsync(user?.Id, user is null
                ? AuthAuditEvents.LoginFailedReasons.UnknownAccount
                : AuthAuditEvents.LoginFailedReasons.BadPassword, cancellationToken);
            return new LoginOutcome.InvalidCredentials();
        }

        try
        {
            return await AttemptAsync(user, password, cancellationToken);
        }
        catch (AccountAttemptContendedException)
        {
            // Fail closed: no session, no free attempt, no 500. 401 (not 423) keeps it enumeration-safe.
            db.ChangeTracker.Clear();
            await RecordFailureAsync(user.Id, ContendedReason, cancellationToken);
            return new LoginOutcome.InvalidCredentials();
        }
    }

    private async Task<LoginOutcome> AttemptAsync(ParentUser user, string password, CancellationToken cancellationToken)
    {
        await using var attempt = await attemptGuard.BeginAsync(user, cancellationToken);

        // 2. Lockout before the password, so a locked account never confirms a correct password or counts more.
        if (attempt.IsLockedOut)
        {
            RecordLoginFailed(user.Id, AuthAuditEvents.LoginFailedReasons.Locked);
            await attempt.CommitAsync(cancellationToken);
            return new LoginOutcome.Locked(attempt.RetryAfterSeconds);
        }

        // 3. Password (one hash verification).
        if (!await userManager.CheckPasswordAsync(user, password))
        {
            var failure = await attempt.RecordFailureAsync(cancellationToken);
            if (failure.LockoutStarted)
            {
                auditLog.Record(new AuditEntry(AuthAuditEvents.LockoutStarted, AuditOutcome.Failure)
                {
                    Severity = AuditSeverity.Warning,
                    ActorType = AuditActorType.Anonymous,
                    ActorUserId = user.Id,
                    Data = new Dictionary<string, object?> { [AuditDataKeys.RetryAfterSeconds] = failure.RetryAfterSeconds },
                });
                await attempt.CommitAsync(cancellationToken);
                IdentityLog.LockoutStarted(logger, user.Id);
                return new LoginOutcome.Locked(failure.RetryAfterSeconds);
            }

            RecordLoginFailed(user.Id, AuthAuditEvents.LoginFailedReasons.BadPassword);
            await attempt.CommitAsync(cancellationToken);
            return new LoginOutcome.InvalidCredentials();
        }

        // 4a. MFA enrolled: second factor pending. The access-failed count is NOT reset here (H1).
        if (user.TwoFactorEnabled)
        {
            var (token, challenge) = AddMfaChallenge(user);
            await attempt.CommitAsync(cancellationToken);
            IdentityLog.MfaChallengeIssued(logger, user.Id, challenge.Id);
            return new LoginOutcome.MfaRequired(token, challenge.ExpiresAt);
        }

        // 4b. Not enrolled yet (registration or abandoned enrollment): full authentication of a pre-enrollment
        //     session (ADR-0002). Counter reset, session, and audit commit together, under the same lock.
        var membership = await db.Set<FamilyMembership>().AsNoTracking()
            .SingleOrDefaultAsync(m => m.UserId == user.Id, cancellationToken)
            ?? throw new InvalidOperationException("Parent account has no family membership.");

        await attempt.ResetFailuresAsync(cancellationToken);
        var issued = sessionIssuer.CreatePreEnrollmentSession(user.Id, membership.FamilyId, membership.Role);
        auditLog.Record(new AuditEntry(AuthAuditEvents.LoginSucceeded, AuditOutcome.Success)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = membership.FamilyId,
            SessionId = issued.Session.Id,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Method] = "pwd" },
        });
        await attempt.CommitAsync(cancellationToken);

        IdentityLog.LoginSucceeded(logger, user.Id, issued.Session.Id);
        return new LoginOutcome.Authenticated(issued, MfaEnrollmentRequired: true);
    }

    private (string Token, MfaChallenge Challenge) AddMfaChallenge(ParentUser user)
    {
        var now = timeProvider.GetUtcNow();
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

    private static AuditEntry LoginFailedEntry(Guid? userId, string reason) =>
        new(AuthAuditEvents.LoginFailed, AuditOutcome.Failure)
        {
            ActorType = AuditActorType.Anonymous,
            ActorUserId = userId,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason },
        };
}
