using System.Security.Cryptography;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Login;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Modules.Identity.Tokens;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Mfa;

public abstract record TotpSetupOutcome
{
    /// <summary>The plaintext secret and URI go to the parent once (no-store) and are never logged.</summary>
    public sealed record Started(string Secret, string OtpAuthUri, DateTimeOffset ExpiresAt) : TotpSetupOutcome
    {
        protected override bool PrintMembers(System.Text.StringBuilder builder)
        {
            builder.Secret(nameof(Secret), Secret).Secret(nameof(OtpAuthUri), OtpAuthUri).Plain(nameof(ExpiresAt), ExpiresAt);
            return true;
        }
    }

    public sealed record InvalidCredentials : TotpSetupOutcome;

    public sealed record Locked(int RetryAfterSeconds) : TotpSetupOutcome;

    public sealed record AlreadyEnabled : TotpSetupOutcome;

    /// <summary>The token outlived its account.</summary>
    public sealed record SessionExpired : TotpSetupOutcome;
}

public abstract record TotpConfirmOutcome
{
    public sealed record Enrolled(IssuedSession Session, IReadOnlyList<string> RecoveryCodes) : TotpConfirmOutcome
    {
        protected override bool PrintMembers(System.Text.StringBuilder builder)
        {
            builder.Plain(nameof(Session), Session).Secret(nameof(RecoveryCodes), RecoveryCodes);
            return true;
        }
    }

    public sealed record SessionExpired : TotpConfirmOutcome;

    public sealed record AlreadyEnabled : TotpConfirmOutcome;

    public sealed record SetupNotStarted : TotpConfirmOutcome;

    public sealed record SetupExpired : TotpConfirmOutcome;

    public sealed record InvalidCode : TotpConfirmOutcome;

    public sealed record Locked(int RetryAfterSeconds) : TotpConfirmOutcome;
}

/// <summary>
/// TOTP enrollment (ADR-0002 "Enrollment flow", S6). Both steps verify a credential, so both run inside an
/// <see cref="AccountAttemptScope"/> and share the account's lockout counter.
/// <para>
/// <b>Setup</b> re-verifies the password (before the lock, with a <see cref="CredentialSnapshot"/>), then stores a
/// fresh pending secret for 15 minutes. It creates no session and never resets the counter.
/// </para>
/// <para>
/// <b>Confirm</b> requires the caller's session to be live, verifies a code from the pending secret, and then, in
/// the scope's single commit, enables MFA, stores recovery-code hashes, revokes <b>every</b> session of the user
/// including the current one (<c>mfa_enrolled</c>, ADR-0001 revocation rules), creates a new MFA session, resets
/// the counter, and audits. A session never changes its <c>amr</c> in place.
/// </para>
/// </summary>
public sealed class TotpEnrollment(
    AppDbContext db,
    IPasswordHasher<ParentUser> passwordHasher,
    DummyPasswordHash dummyHash,
    AccountAttemptGuard attemptGuard,
    TotpSecretProtector protector,
    MfaCodeVerifier verifier,
    SessionIssuer sessionIssuer,
    SessionRevocation revocation,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    IOptions<AuthOptions> authOptions,
    ILogger<TotpEnrollment> logger)
{
    public static readonly TimeSpan PendingSecretLifetime = TimeSpan.FromMinutes(15);

    private const string SetupStep = AuthSteps.Setup;
    private const string ConfirmStep = AuthSteps.Confirm;
    private const int MaxRounds = 2;

    // ----- setup -----

    public async Task<TotpSetupOutcome> SetupAsync(Guid userId, Guid sessionId, string currentPassword, CancellationToken cancellationToken)
    {
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return new TotpSetupOutcome.SessionExpired();
        }

        // Same rule as login: no account has a longer password; same cost, not counted.
        if (currentPassword.Length > PasswordPolicy.MaxLength)
        {
            passwordHasher.VerifyHashedPassword(dummyHash.User, dummyHash.Get(passwordHasher), currentPassword);
            await SaveSetupFailureAsync(user.Id, sessionId, AuthAuditEvents.LoginFailedReasons.PasswordTooLong);
            return new TotpSetupOutcome.InvalidCredentials();
        }

        try
        {
            for (var round = 1; round <= MaxRounds; round++)
            {
                // 1. Verify before the lock (no connection held during PBKDF2). 2. Lock with the snapshot.
                var snapshot = CredentialSnapshot.Of(user);
                var verification = VerifyPassword(user, currentPassword);
                await using var attempt = await attemptGuard.BeginAsync(user, snapshot, CancellationToken.None);
                if (attempt is not null)
                {
                    return await DecideSetupAsync(attempt, sessionId, currentPassword, verification);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            db.ChangeTracker.Clear();
            await SaveSetupFailureAsync(user.Id, sessionId, AuthAuditEvents.LoginFailedReasons.Contended);
            return new TotpSetupOutcome.InvalidCredentials();
        }
    }

    private async Task<TotpSetupOutcome> DecideSetupAsync(
        AccountAttemptScope attempt, Guid sessionId, string password, PasswordVerificationResult verification)
    {
        var none = CancellationToken.None;
        var user = attempt.User;

        // 3. Locked: a correct password is not confirmed and nothing is counted.
        if (attempt.IsLockedOut)
        {
            var lockedFamilyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
            auditLog.Record(MfaAudit.PasswordFailed(user.Id, AuthAuditEvents.LoginFailedReasons.Locked, sessionId, lockedFamilyId));
            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, SetupStep, AuthAuditEvents.LoginFailedReasons.Locked);
            return new TotpSetupOutcome.Locked(attempt.RetryAfterSeconds);
        }

        // 4. Wrong password counts toward the shared account counter.
        if (verification == PasswordVerificationResult.Failed)
        {
            var failure = await attempt.RecordFailureAsync(none);
            var familyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
            if (failure.LockoutStarted)
            {
                auditLog.Record(MfaAudit.LockoutStarted(user.Id, SetupStep, failure.RetryAfterSeconds, AuditActorType.Parent, familyId, sessionId));
                await attempt.CommitAsync(none);
                IdentityLog.LockoutStarted(logger, user.Id);
                return new TotpSetupOutcome.Locked(failure.RetryAfterSeconds);
            }

            auditLog.Record(MfaAudit.PasswordFailed(user.Id, AuthAuditEvents.LoginFailedReasons.BadPassword, sessionId, familyId));
            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, SetupStep, AuthAuditEvents.LoginFailedReasons.BadPassword);
            return new TotpSetupOutcome.InvalidCredentials();
        }

        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
        {
            await attempt.UpdatePasswordHashAsync(passwordHasher.HashPassword(user, password), none);
        }

        // 5. Already enabled (on the reloaded row).
        if (user.TwoFactorEnabled)
        {
            await attempt.CommitAsync(none); // keeps a rehash, changes nothing else
            return new TotpSetupOutcome.AlreadyEnabled();
        }

        // 6. A new pending secret replaces any earlier one. No counter reset (no session is created).
        var now = timeProvider.GetUtcNow();
        var expiresAt = now + PendingSecretLifetime;
        var secret = TotpCodes.NewSecret();
        try
        {
            var protectedSecret = protector.Protect(user.Id, secret);
            var stored = await attempt.ExecuteAsync(() => db.Users
                .Where(u => u.Id == user.Id && !u.TwoFactorEnabled)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(u => u.TotpPendingSecretProtected, protectedSecret)
                    .SetProperty(u => u.TotpPendingExpiresAt, expiresAt), none));
            if (stored != 1)
            {
                return new TotpSetupOutcome.AlreadyEnabled();
            }

            await attempt.CommitAsync(none);

            var base32 = TotpCodes.ToBase32(secret);
            IdentityLog.TotpSetupStarted(logger, user.Id);
            return new TotpSetupOutcome.Started(base32, TotpCodes.OtpAuthUri(authOptions.Value.Mfa.Issuer, user.Email!, base32), expiresAt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    // ----- confirm -----

    public async Task<TotpConfirmOutcome> ConfirmAsync(Guid userId, Guid sessionId, string code, CancellationToken cancellationToken)
    {
        // 1. Live session (a): a revoked session's access token must not mint a new full session.
        if (!await IsLiveSessionAsync(userId, sessionId, cancellationToken))
        {
            return Rejected(new TotpConfirmOutcome.SessionExpired());
        }

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return Rejected(new TotpConfirmOutcome.SessionExpired());
        }

        // 2. Already enabled (a).
        if (user.TwoFactorEnabled)
        {
            return Rejected(new TotpConfirmOutcome.AlreadyEnabled());
        }

        try
        {
            for (var round = 1; round <= MaxRounds; round++)
            {
                await using var attempt = await attemptGuard.BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
                if (attempt is not null)
                {
                    return await DecideConfirmAsync(attempt, sessionId, code);
                }
            }

            throw new AccountAttemptContendedException();
        }
        catch (AccountAttemptContendedException)
        {
            db.ChangeTracker.Clear();
            var familyId = await MfaAudit.FamilyIdOfAsync(db, userId, CancellationToken.None);
            await auditLog.RecordAndSaveAsync(
                MfaAudit.ChallengeFailed(userId, ConfirmStep, AuthAuditEvents.MfaFailedReasons.Contended, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp),
                CancellationToken.None);
            IdentityLog.MfaStepFailed(logger, ConfirmStep, AuthAuditEvents.MfaFailedReasons.Contended);
            return new TotpConfirmOutcome.InvalidCode();
        }
    }

    private async Task<TotpConfirmOutcome> DecideConfirmAsync(AccountAttemptScope attempt, Guid sessionId, string code)
    {
        var none = CancellationToken.None;
        var user = attempt.User;

        // 3. Re-check on the reloaded state: a parallel confirm that committed first enabled MFA and revoked this sid.
        if (user.TwoFactorEnabled)
        {
            return Rejected(new TotpConfirmOutcome.AlreadyEnabled());
        }

        if (!await attempt.ExecuteAsync(() => IsLiveSessionAsync(user.Id, sessionId, none)))
        {
            return Rejected(new TotpConfirmOutcome.SessionExpired());
        }

        // 4. Locked: no increment.
        var familyId = await attempt.ExecuteAsync(() => MfaAudit.FamilyIdOfAsync(db, user.Id, none));
        if (attempt.IsLockedOut)
        {
            auditLog.Record(MfaAudit.ChallengeFailed(user.Id, ConfirmStep, AuthAuditEvents.MfaFailedReasons.Locked, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp));
            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, ConfirmStep, AuthAuditEvents.MfaFailedReasons.Locked);
            return new TotpConfirmOutcome.Locked(attempt.RetryAfterSeconds);
        }

        // 5. Pending secret.
        var now = timeProvider.GetUtcNow();
        if (user.TotpPendingSecretProtected is not { } pending || user.TotpPendingExpiresAt is not { } pendingExpiresAt)
        {
            return Rejected(new TotpConfirmOutcome.SetupNotStarted());
        }

        if (now >= pendingExpiresAt)
        {
            return Rejected(new TotpConfirmOutcome.SetupExpired());
        }

        // 6. Verify (replay rule). A wrong code counts toward the shared account counter.
        if (!verifier.TryVerifyPendingTotp(user, code, now, out var step))
        {
            var failure = await attempt.RecordFailureAsync(none);
            auditLog.Record(MfaAudit.ChallengeFailed(user.Id, ConfirmStep, AuthAuditEvents.MfaFailedReasons.BadCode, AuditActorType.Parent, familyId, sessionId, method: AuthAuditEvents.MfaMethods.Totp));
            if (failure.LockoutStarted)
            {
                auditLog.Record(MfaAudit.LockoutStarted(user.Id, ConfirmStep, failure.RetryAfterSeconds, AuditActorType.Parent, familyId, sessionId));
                await attempt.CommitAsync(none);
                IdentityLog.LockoutStarted(logger, user.Id);
                return new TotpConfirmOutcome.Locked(failure.RetryAfterSeconds);
            }

            await attempt.CommitAsync(none);
            IdentityLog.MfaStepFailed(logger, ConfirmStep, AuthAuditEvents.MfaFailedReasons.BadCode);
            return new TotpConfirmOutcome.InvalidCode();
        }

        // 7. One commit: enable, recovery codes, revoke-all (current session included), new MFA session, reset, audit.
        var membership = await attempt.ExecuteAsync(() =>
                db.Set<FamilyMembership>().AsNoTracking().SingleOrDefaultAsync(m => m.UserId == user.Id, none))
            ?? throw new InvalidOperationException("Parent account has no family membership.");

        await attempt.ResetFailuresAsync(none);

        // Conditional on the state read under the lock (the ConcurrencyStamp backstop): the loser of any race that
        // got past the lock would match 0 rows and answer 409.
        var stamp = user.ConcurrencyStamp;
        var enabled = await attempt.ExecuteAsync(() => db.Users
            .Where(u => u.Id == user.Id && !u.TwoFactorEnabled && u.ConcurrencyStamp == stamp && u.TotpPendingSecretProtected == pending)
            .ExecuteUpdateAsync(s => s
                .SetProperty(u => u.TotpSecretProtected, pending)
                .SetProperty(u => u.TotpPendingSecretProtected, (string?)null)
                .SetProperty(u => u.TotpPendingExpiresAt, (DateTimeOffset?)null)
                .SetProperty(u => u.TwoFactorEnabled, true)
                .SetProperty(u => u.TotpEnabledAt, now)
                .SetProperty(u => u.TotpLastUsedStep, step)
                .SetProperty(u => u.ConcurrencyStamp, Guid.NewGuid().ToString()), none));
        if (enabled != 1)
        {
            return Rejected(new TotpConfirmOutcome.AlreadyEnabled());
        }

        var codes = await RecoveryCodeStore.ReplaceAsync(attempt, db, user.Id, now);
        var revoked = await attempt.ExecuteAsync(() =>
            revocation.RevokeAllSessionsAsync(user.Id, SessionRevokedReasons.MfaEnrolled, AuditActorType.Parent, none, credentialChange: true));
        var issued = sessionIssuer.CreateMfaSession(user.Id, membership.FamilyId, membership.Role);
        auditLog.Record(new AuditEntry(AuthAuditEvents.MfaTotpEnrolled, AuditOutcome.Success)
        {
            Severity = AuditSeverity.Warning,
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = membership.FamilyId,
            SessionId = issued.Session.Id,
            Data = new Dictionary<string, object?> { [AuditDataKeys.Step] = ConfirmStep },
        });
        await attempt.CommitAsync(none);

        // Log lines only for what committed (ADR-0001: revocation logs after the commit).
        IdentityLog.SessionsRevokedAll(logger, user.Id, revoked, SessionRevokedReasons.MfaEnrolled);
        IdentityLog.TotpEnrolled(logger, user.Id, issued.Session.Id);
        return new TotpConfirmOutcome.Enrolled(issued, codes);
    }

    private Task<bool> IsLiveSessionAsync(Guid userId, Guid sessionId, CancellationToken cancellationToken) =>
        SessionLiveness.IsLiveAsync(db, userId, sessionId, timeProvider.GetUtcNow(), cancellationToken);

    private PasswordVerificationResult VerifyPassword(ParentUser user, string password)
    {
        if (user.PasswordHash is null)
        {
            passwordHasher.VerifyHashedPassword(dummyHash.User, dummyHash.Get(passwordHasher), password);
            return PasswordVerificationResult.Failed;
        }

        return passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
    }

    /// <summary>
    /// A setup failure decided outside any attempt scope (password_too_long before the lock, contended after the
    /// rollback and <c>ChangeTracker.Clear</c>): the membership is read here, with no lock held.
    /// </summary>
    private async Task SaveSetupFailureAsync(Guid userId, Guid sessionId, string reason)
    {
        var familyId = await MfaAudit.FamilyIdOfAsync(db, userId, CancellationToken.None);
        await auditLog.RecordAndSaveAsync(MfaAudit.PasswordFailed(userId, reason, sessionId, familyId), CancellationToken.None);
        IdentityLog.MfaStepFailed(logger, SetupStep, reason);
    }

    private TotpConfirmOutcome Rejected(TotpConfirmOutcome outcome)
    {
        IdentityLog.MfaStepFailed(logger, ConfirmStep, outcome.GetType().Name);
        return outcome;
    }
}
