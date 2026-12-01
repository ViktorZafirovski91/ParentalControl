using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// MFA challenge lifecycle rules (ADR-0002 "Login with MFA"). A challenge is live while it is unconsumed,
/// unexpired, and under the attempt cap. Every kill (5-attempt cap, outstanding cap, manual reset) sets
/// <see cref="MfaChallenge.ExpiresAt"/> to the challenge's own <see cref="MfaChallenge.CreatedAt"/>: a fixed value
/// in the past, independent of the clock that does the kill, so a lagging or skewed clock elsewhere can never see
/// a killed challenge as live. It then answers <c>mfa_challenge_expired</c>. No schema change is needed.
/// </summary>
public static class MfaChallenges
{
    public const int MaxFailedAttempts = 5;
    public const int MaxOutstandingPerUser = 3;

    public static bool IsLive(MfaChallenge challenge, DateTimeOffset now) =>
        challenge.ConsumedAt is null && now < challenge.ExpiresAt && challenge.FailedAttempts < MaxFailedAttempts;

    public static int AttemptsRemaining(int failedAttempts) => Math.Max(0, MaxFailedAttempts - failedAttempts);

    /// <summary>
    /// Kills the oldest live challenges of a user so that at most <paramref name="keep"/> stay live. Must run inside
    /// the caller's <c>AccountAttemptScope</c> (through <c>ExecuteAsync</c>), so it commits with the login attempt.
    /// Returns the number killed.
    /// </summary>
    public static async Task<int> KillOldestLiveAsync(AppDbContext db, Guid userId, int keep, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var excess = await db.Set<MfaChallenge>().AsNoTracking()
            .Where(c => c.UserId == userId && c.ConsumedAt == null && c.ExpiresAt > now && c.FailedAttempts < MaxFailedAttempts)
            .OrderByDescending(c => c.CreatedAt).ThenByDescending(c => c.Id)
            .Skip(keep)
            .Select(c => c.Id)
            .ToListAsync(cancellationToken);
        if (excess.Count == 0)
        {
            return 0;
        }

        return await db.Set<MfaChallenge>()
            .Where(c => excess.Contains(c.Id))
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ExpiresAt, c => c.CreatedAt), cancellationToken);
    }
}
