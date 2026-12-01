using System.Security.Cryptography;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Second-factor checks that run under an open <see cref="AccountAttemptScope"/> (ADR-0002 guard rule). Every DB
/// statement goes through <see cref="AccountAttemptScope.ExecuteAsync{T}(Func{Task{T}})"/>, so a lock timeout is
/// reported as contention. Successful checks also write their single-use marker (TOTP step or recovery code
/// <c>UsedAt</c>) with a conditional UPDATE, staged in the scope's transaction; the caller's commit or rollback
/// decides whether it sticks. Secrets are zeroed after use and never logged.
/// </summary>
public sealed class MfaCodeVerifier(AppDbContext db, TotpSecretProtector protector, ILogger<MfaCodeVerifier> logger)
{
    /// <summary>Verifies against the active secret and marks the matched step used. False for a wrong or replayed code.</summary>
    public async Task<bool> VerifyActiveTotpAsync(AccountAttemptScope attempt, string? code, DateTimeOffset now)
    {
        var user = attempt.User;
        if (!user.TwoFactorEnabled || !TryVerify(user.Id, user.TotpSecretProtected, code, now, user.TotpLastUsedStep, out var step))
        {
            return false;
        }

        // Defence in depth for the replay rule: the row lock already serializes attempts on this account, and
        // this UPDATE still refuses a step that is not newer than the stored one.
        var updated = await attempt.ExecuteAsync(() => db.Users
            .Where(u => u.Id == user.Id && (u.TotpLastUsedStep == null || u.TotpLastUsedStep < step))
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.TotpLastUsedStep, step), CancellationToken.None));
        return updated == 1;
    }

    /// <summary>Verifies against the pending (setup) secret. The caller stores the matched step with the enrollment.</summary>
    public bool TryVerifyPendingTotp(ParentUser user, string? code, DateTimeOffset now, out long step) =>
        TryVerify(user.Id, user.TotpPendingSecretProtected, code, now, user.TotpLastUsedStep, out step);

    /// <summary>
    /// Consumes one unused recovery code (normalized input, single use). False if none matched, and always false
    /// when MFA is off on the reloaded account: recovery codes are a second factor only while TOTP is enrolled, so a
    /// leftover code row must never authenticate (mirrors <see cref="VerifyActiveTotpAsync"/>).
    /// </summary>
    public async Task<bool> UseRecoveryCodeAsync(AccountAttemptScope attempt, string? input, DateTimeOffset now)
    {
        if (!attempt.User.TwoFactorEnabled || !RecoveryCodes.TryNormalize(input, out var normalized))
        {
            return false;
        }

        var userId = attempt.User.Id;
        var hash = RecoveryCodes.Hash(normalized);
        var used = await attempt.ExecuteAsync(() => db.Set<RecoveryCode>()
            .Where(c => c.UserId == userId && c.CodeHash == hash && c.UsedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedAt, now), CancellationToken.None));
        return used == 1;
    }

    private bool TryVerify(Guid userId, string? protectedSecret, string? code, DateTimeOffset now, long? lastUsedStep, out long step)
    {
        step = 0;
        if (!protector.TryUnprotect(userId, protectedSecret, out var secret))
        {
            if (protectedSecret is not null)
            {
                IdentityLog.TotpSecretUnreadable(logger, userId);
            }

            return false;
        }

        try
        {
            return TotpCodes.TryVerify(secret, code, now, lastUsedStep, out step);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }
}
