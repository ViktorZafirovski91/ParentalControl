using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>
/// Live-session check for bearer-authenticated steps that must not run on a revoked session's access token
/// (ADR-0002: confirm and regenerate). Access tokens outlive their session by up to 10 minutes (ADR-0001,
/// accepted), so these steps load the session for the token's <c>sid</c>: it must exist, belong to the user, be
/// unrevoked, and be inside both its idle and absolute expiry.
/// </summary>
internal static class SessionLiveness
{
    public static Task<bool> IsLiveAsync(AppDbContext db, Guid userId, Guid sessionId, DateTimeOffset now, CancellationToken cancellationToken) =>
        db.Set<AuthSession>().AsNoTracking().AnyAsync(
            s => s.Id == sessionId && s.UserId == userId && s.RevokedAt == null && s.IdleExpiresAt > now && s.AbsoluteExpiresAt > now,
            cancellationToken);
}
