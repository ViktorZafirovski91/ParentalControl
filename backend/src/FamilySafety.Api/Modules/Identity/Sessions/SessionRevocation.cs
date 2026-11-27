using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>
/// Revokes sessions (ADR-0001 "Refresh tokens and sessions", H2). Shared by refresh (reuse, H2 re-read), logout,
/// logout-all, and later by MFA enrollment (S6), manual MFA reset (S7), and password change/reset.
/// <para>
/// Transaction contract: if the <see cref="AppDbContext"/> already has a transaction, the revocation joins it:
/// the UPDATE runs in that transaction and the audit event is only added to the unit of work, so the
/// <b>caller's</b> SaveChanges/commit persists both atomically with its own change. A nested transaction is never
/// started. Inside an <c>AccountAttemptScope</c> (S6/S7) call it through <c>AccountAttemptScope.ExecuteAsync</c>,
/// which maps a lock timeout on a session row (the scope's <c>lock_timeout</c> applies) to
/// <c>AccountAttemptContendedException</c>. Without an ambient transaction the method opens, saves, and commits
/// its own, and logs only after the commit.
/// </para>
/// Revocation is idempotent: already-revoked sessions are untouched and produce no audit event.
/// </summary>
public sealed class SessionRevocation(AppDbContext db, IAuditLog auditLog, TimeProvider timeProvider, ILogger<SessionRevocation> logger)
{
    /// <summary>Revokes one live session. Returns false if it was already revoked or does not exist.</summary>
    public async Task<bool> RevokeSessionAsync(Guid sessionId, string reason, AuditActorType actor, CancellationToken cancellationToken)
    {
        var (revoked, ambient) = await InTransactionAsync(async () =>
        {
            var now = timeProvider.GetUtcNow();
            var session = await db.Set<AuthSession>().AsNoTracking()
                .Where(s => s.Id == sessionId)
                .Select(s => new { s.UserId, s.FamilyId })
                .SingleOrDefaultAsync(cancellationToken);
            if (session is null)
            {
                return false;
            }

            var updated = await db.Set<AuthSession>()
                .Where(s => s.Id == sessionId && s.RevokedAt == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.RevokedAt, now)
                    .SetProperty(x => x.RevokedReason, reason), cancellationToken);
            if (updated == 0)
            {
                return false;
            }

            auditLog.Record(new AuditEntry(AuthAuditEvents.SessionRevoked, AuditOutcome.Success)
            {
                ActorType = actor,
                // The session's owner (the subject), also when the actor is the system.
                ActorUserId = session.UserId,
                FamilyId = session.FamilyId,
                SessionId = sessionId,
                Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = reason },
            });
            return true;
        }, cancellationToken);

        if (revoked)
        {
            if (ambient)
            {
                IdentityLog.SessionRevocationStaged(logger, sessionId, reason);
            }
            else
            {
                IdentityLog.SessionRevoked(logger, sessionId, reason);
            }
        }

        return revoked;
    }

    /// <summary>
    /// Revokes every live session of <paramref name="userId"/> (H2: credential changes, logout-all, enrollment).
    /// Writes <c>auth.sessions.revoked_all</c> with the count only when at least one session was revoked (the
    /// triggering operation, for example an MFA reset, writes its own event). Returns the number revoked.
    /// </summary>
    public async Task<int> RevokeAllSessionsAsync(Guid userId, string reason, AuditActorType actor, CancellationToken cancellationToken)
    {
        var (revoked, ambient) = await InTransactionAsync(async () =>
        {
            var now = timeProvider.GetUtcNow();
            var count = await db.Set<AuthSession>()
                .Where(s => s.UserId == userId && s.RevokedAt == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.RevokedAt, now)
                    .SetProperty(x => x.RevokedReason, reason), cancellationToken);
            if (count == 0)
            {
                return 0;
            }

            var familyId = await db.Set<FamilyMembership>().AsNoTracking()
                .Where(m => m.UserId == userId).Select(m => (Guid?)m.FamilyId).SingleOrDefaultAsync(cancellationToken);
            auditLog.Record(new AuditEntry(AuthAuditEvents.SessionsRevokedAll, AuditOutcome.Success)
            {
                ActorType = actor,
                ActorUserId = userId,
                FamilyId = familyId,
                Data = new Dictionary<string, object?>
                {
                    [AuditDataKeys.Reason] = reason,
                    [AuditDataKeys.SessionsRevoked] = count,
                },
            });
            return count;
        }, cancellationToken);

        if (revoked > 0)
        {
            if (ambient)
            {
                IdentityLog.SessionsRevocationStaged(logger, userId, revoked, reason);
            }
            else
            {
                IdentityLog.SessionsRevokedAll(logger, userId, revoked, reason);
            }
        }

        return revoked;
    }

    /// <summary>Runs <paramref name="work"/> in the ambient transaction, or in an own one that it commits.</summary>
    private async Task<(T Result, bool Ambient)> InTransactionAsync<T>(Func<Task<T>> work, CancellationToken cancellationToken)
    {
        if (db.Database.CurrentTransaction is not null)
        {
            return (await work(), true); // the caller saves and commits (see the class remarks)
        }

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        var result = await work();
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return (result, false);
    }
}
