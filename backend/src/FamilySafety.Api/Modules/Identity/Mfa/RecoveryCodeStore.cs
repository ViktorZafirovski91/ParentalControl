using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>Writes a user's recovery-code set inside an open attempt scope (enrollment, regeneration).</summary>
internal static class RecoveryCodeStore
{
    /// <summary>
    /// Deletes the old set (used or not) and stages the hashes of a new one in the scope's unit of work. Returns the
    /// display codes, which go to the parent exactly once and are never stored or logged in clear.
    /// </summary>
    public static async Task<IReadOnlyList<string>> ReplaceAsync(AccountAttemptScope attempt, AppDbContext db, Guid userId, DateTimeOffset now)
    {
        await attempt.ExecuteAsync(() => db.Set<RecoveryCode>().Where(c => c.UserId == userId).ExecuteDeleteAsync(CancellationToken.None));

        var codes = RecoveryCodes.Generate();
        foreach (var code in codes)
        {
            RecoveryCodes.TryNormalize(code, out var normalized);
            db.Add(new RecoveryCode
            {
                Id = Guid.CreateVersion7(now),
                UserId = userId,
                CodeHash = RecoveryCodes.Hash(normalized),
                CreatedAt = now,
            });
        }

        return codes;
    }
}
