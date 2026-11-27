using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Tokens;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Sessions;

public abstract record RefreshOutcome
{
    public sealed record Refreshed(IssuedSession Session, bool MfaEnrollmentRequired) : RefreshOutcome;

    /// <summary>Cookie missing, malformed, or unknown. Clear the cookie.</summary>
    public sealed record InvalidToken : RefreshOutcome;

    /// <summary>Session revoked or expired, or the H2 re-read failed. Clear the cookie.</summary>
    public sealed record SessionExpired : RefreshOutcome;

    /// <summary>Consumed within the grace window (M3). No token, no Set-Cookie, session stays active.</summary>
    public sealed record Superseded : RefreshOutcome;

    /// <summary>Consumed before the grace window: the session is revoked. Clear the cookie.</summary>
    public sealed record Reused : RefreshOutcome;
}

/// <summary>
/// Refresh-token rotation in the ADR-0001 normative order (CSRF is the endpoint filter, step 1):
/// look up token and session; session revoked/expired; consumed (superseded within the grace window, otherwise
/// reuse: revoke); H2 re-read of user, membership, and MFA state (revoke on mismatch); atomic conditional consume;
/// new token in the same session with the idle expiry slid but capped at the absolute expiry; new access token
/// with the session's amr and the current membership's fid and family_role.
/// Refresh never applies account lockout and never takes the user row lock (X2).
/// Routine successful refreshes are not audited (volume).
/// </summary>
public sealed class SessionRefresh(
    AppDbContext db,
    SessionRevocation revocation,
    AccessTokenIssuer accessTokens,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    IOptions<AuthOptions> authOptions,
    ILogger<SessionRefresh> logger)
{
    public async Task<RefreshOutcome> RefreshAsync(string? cookieValue, CancellationToken cancellationToken)
    {
        // 2. Look up the token with its session.
        if (!OpaqueToken.TryHash(cookieValue, out var hash))
        {
            return Rejected(new RefreshOutcome.InvalidToken(), null);
        }

        // One query (join), so a concurrent cascade delete (user or session removed) is simply "not found".
        var found = await (
                from t in db.Set<RefreshToken>().AsNoTracking()
                join s in db.Set<AuthSession>().AsNoTracking() on t.SessionId equals s.Id
                where t.TokenHash == hash
                select new { Token = t, Session = s })
            .SingleOrDefaultAsync(cancellationToken);
        if (found is null)
        {
            return Rejected(new RefreshOutcome.InvalidToken(), null);
        }

        var (token, session) = (found.Token, found.Session);
        var now = timeProvider.GetUtcNow();

        // 3. Session revoked or expired (idle or absolute).
        if (session.RevokedAt is not null || now >= session.IdleExpiresAt || now >= session.AbsoluteExpiresAt)
        {
            return Rejected(new RefreshOutcome.SessionExpired(), session.Id);
        }

        // 4. Already consumed: superseded within the grace window, otherwise reuse.
        if (token.ConsumedAt is { } consumedAt)
        {
            return await ConsumedAsync(session, consumedAt, cancellationToken);
        }

        if (now >= token.ExpiresAt)
        {
            return Rejected(new RefreshOutcome.SessionExpired(), session.Id);
        }

        // 5. H2: re-read user, membership, and MFA state from the database on every refresh. No lockout check (X2).
        var user = await db.Users.AsNoTracking()
            .Where(u => u.Id == session.UserId)
            .Select(u => new { u.TwoFactorEnabled })
            .SingleOrDefaultAsync(cancellationToken);
        if (user is null)
        {
            return await RevokeAsync(session.Id, SessionRevokedReasons.UserInvalid);
        }

        var membership = await db.Set<FamilyMembership>().AsNoTracking()
            .SingleOrDefaultAsync(m => m.UserId == session.UserId, cancellationToken);
        if (membership is null || membership.FamilyId != session.FamilyId)
        {
            return await RevokeAsync(session.Id, SessionRevokedReasons.MembershipChanged);
        }

        if (user.TwoFactorEnabled != (session.MfaSatisfiedAt is not null))
        {
            return await RevokeAsync(session.Id, SessionRevokedReasons.MfaStateChanged);
        }

        // 6-7. Atomic consume, rotation, and idle slide in one transaction.
        var lifetimes = authOptions.Value.Session;
        var idleExpiresAt = Min(now + lifetimes.IdleTimeout, session.AbsoluteExpiresAt);
        var next = OpaqueToken.Generate();
        var nextId = Guid.CreateVersion7(now);

        await using (var transaction = await db.Database.BeginTransactionAsync(cancellationToken))
        {
            var consumed = await db.Set<RefreshToken>()
                .Where(t => t.Id == token.Id && t.ConsumedAt == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(t => t.ConsumedAt, now)
                    .SetProperty(t => t.ReplacedById, nextId), cancellationToken);
            if (consumed != 1)
            {
                // The token was unconsumed when read and the conditional UPDATE matched nothing, so a concurrent
                // refresh consumed it while this one waited on its row lock: provably a parallel request, not a
                // replay. Always superseded (M3), whatever the elapsed time, so even RotationGracePeriod = 0
                // cannot log a user out on a tab race. (0 rows because the row was cascade-deleted: InvalidToken.)
                await transaction.RollbackAsync(CancellationToken.None);
                var stillExists = await db.Set<RefreshToken>().AsNoTracking().AnyAsync(t => t.Id == token.Id, CancellationToken.None);
                return stillExists
                    ? await SupersededAsync(session, CancellationToken.None)
                    : Rejected(new RefreshOutcome.InvalidToken(), session.Id);
            }

            var slid = await db.Set<AuthSession>()
                .Where(s => s.Id == session.Id && s.RevokedAt == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.LastRefreshedAt, now)
                    .SetProperty(x => x.IdleExpiresAt, idleExpiresAt), cancellationToken);
            if (slid != 1)
            {
                // Revoked (for example by logout) between the read and the consume.
                await transaction.RollbackAsync(cancellationToken);
                return Rejected(new RefreshOutcome.SessionExpired(), session.Id);
            }

            db.Add(new RefreshToken
            {
                Id = nextId,
                SessionId = session.Id,
                TokenHash = next.Hash,
                CreatedAt = now,
                ExpiresAt = idleExpiresAt,
            });
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }

        session.IdleExpiresAt = idleExpiresAt;
        session.LastRefreshedAt = now;
        var issued = new IssuedSession(session, next.Value, accessTokens.Issue(session, membership.Role), now);
        IdentityLog.SessionRefreshed(logger, session.UserId, session.Id);
        return new RefreshOutcome.Refreshed(issued, MfaEnrollmentRequired: !user.TwoFactorEnabled);
    }

    private async Task<RefreshOutcome> ConsumedAsync(AuthSession session, DateTimeOffset consumedAt, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        if (now - consumedAt <= authOptions.Value.Session.RotationGracePeriod)
        {
            return await SupersededAsync(session, cancellationToken);
        }

        // Reuse after the grace window: the token family is compromised. The decision is made, so the revocation
        // and its audit complete even if the client goes away (no cancellation).
        var none = CancellationToken.None;
        db.ChangeTracker.Clear();
        await using var transaction = await db.Database.BeginTransactionAsync(none);
        await revocation.RevokeSessionAsync(session.Id, SessionRevokedReasons.ReuseDetected, AuditActorType.System, none);
        auditLog.Record(new AuditEntry(AuthAuditEvents.RefreshReuseDetected, AuditOutcome.Failure)
        {
            Severity = AuditSeverity.Warning,
            ActorType = AuditActorType.Anonymous,
            // ActorUserId is the session's owner (the subject), not the actor: whoever replayed the token is unknown.
            ActorUserId = session.UserId,
            FamilyId = session.FamilyId,
            SessionId = session.Id,
        });
        await db.SaveChangesAsync(none);
        await transaction.CommitAsync(none);
        return Rejected(new RefreshOutcome.Reused(), session.Id);
    }

    /// <summary>M3: a parallel tab or a retried request. Do not revoke, issue nothing, leave the cookie alone.</summary>
    private async Task<RefreshOutcome> SupersededAsync(AuthSession session, CancellationToken cancellationToken)
    {
        db.ChangeTracker.Clear();
        await auditLog.RecordAndSaveAsync(new AuditEntry(AuthAuditEvents.RefreshSuperseded, AuditOutcome.Failure)
        {
            Severity = AuditSeverity.Info,
            ActorType = AuditActorType.Parent,
            // ActorUserId is the session's owner (the subject), not a proven actor (most likely their other tab).
            ActorUserId = session.UserId,
            FamilyId = session.FamilyId,
            SessionId = session.Id,
        }, cancellationToken);
        return Rejected(new RefreshOutcome.Superseded(), session.Id);
    }

    /// <summary>H2 failure: the decision is made, so the revocation completes even if the client goes away.</summary>
    private async Task<RefreshOutcome> RevokeAsync(Guid sessionId, string reason)
    {
        await revocation.RevokeSessionAsync(sessionId, reason, AuditActorType.System, CancellationToken.None);
        return Rejected(new RefreshOutcome.SessionExpired(), sessionId);
    }

    private RefreshOutcome Rejected(RefreshOutcome outcome, Guid? sessionId)
    {
        IdentityLog.RefreshRejected(logger, outcome.GetType().Name, sessionId);
        return outcome;
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a <= b ? a : b;
}
