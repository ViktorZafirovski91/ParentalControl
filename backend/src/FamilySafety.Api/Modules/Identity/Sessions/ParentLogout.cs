using System.Security.Claims;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>
/// Logout (ADR-0001): revokes the session identified by the refresh cookie and, when it belongs to the same user
/// (or there is no usable cookie), the session named by the <c>sid</c> of a valid bearer token whose <c>sub</c>
/// owns it. Each revocation is authorized by its own credential. Mixed users (cookie of A, bearer of B) revoke
/// only the cookie's session: the cookie is the logout credential of this browser, and a stray bearer of another
/// account must not end that account's session (pinned by the S5 QA probes). Idempotent: the endpoint always
/// answers 204 and clears the cookie, whether or not anything was revoked. Logout never applies lockout (X2).
/// </summary>
public sealed class ParentLogout(AppDbContext db, SessionRevocation revocation)
{
    public async Task LogoutAsync(string? cookieValue, ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var fromCookie = await SessionFromCookieAsync(cookieValue, cancellationToken);
        var fromBearer = await SessionFromBearerAsync(user, cancellationToken);

        var targets = new List<Guid>(2);
        if (fromCookie is { } cookieSession)
        {
            targets.Add(cookieSession.SessionId);
        }

        if (fromBearer is { } bearerSession && (fromCookie is null || fromCookie.Value.UserId == bearerSession.UserId))
        {
            targets.Add(bearerSession.SessionId);
        }

        foreach (var id in targets.Distinct())
        {
            // The decision is made: finish the revocation even if the client disconnects.
            await revocation.RevokeSessionAsync(id, SessionRevokedReasons.Logout, AuditActorType.Parent, CancellationToken.None);
        }
    }

    /// <summary>
    /// Hygiene after a successful login/registration (security L-e): the browser's new cookie overwrites the old
    /// one, so the old cookie's session can never be refreshed from here again. Revoke it instead of leaving it to
    /// idle out. Authorized by the presented cookie itself; garbage or unknown cookies are ignored.
    /// </summary>
    public async Task RevokeReplacedCookieSessionAsync(string? cookieValue, Guid newSessionId)
    {
        if (await SessionFromCookieAsync(cookieValue, CancellationToken.None) is { } old && old.SessionId != newSessionId)
        {
            await revocation.RevokeSessionAsync(old.SessionId, SessionRevokedReasons.Logout, AuditActorType.Parent, CancellationToken.None);
        }
    }

    private async Task<(Guid SessionId, Guid UserId)?> SessionFromCookieAsync(string? cookieValue, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(cookieValue, out var hash))
        {
            return null;
        }

        var found = await (
                from t in db.Set<RefreshToken>().AsNoTracking()
                join s in db.Set<AuthSession>().AsNoTracking() on t.SessionId equals s.Id
                where t.TokenHash == hash
                select new { s.Id, s.UserId })
            .SingleOrDefaultAsync(cancellationToken);
        return found is null ? null : (found.Id, found.UserId);
    }

    /// <summary>Only a validated token reaches here (JwtBearer ran); its sid must belong to its sub.</summary>
    private async Task<(Guid SessionId, Guid UserId)?> SessionFromBearerAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        if (user.Identity?.IsAuthenticated != true
            || !Guid.TryParseExact(user.FindFirst(AuthClaims.SessionId)?.Value, "D", out var sessionId)
            || !Guid.TryParseExact(user.FindFirst(AuthClaims.Subject)?.Value, "D", out var userId))
        {
            return null;
        }

        var owned = await db.Set<AuthSession>().AsNoTracking().AnyAsync(s => s.Id == sessionId && s.UserId == userId, cancellationToken);
        return owned ? (sessionId, userId) : null;
    }
}
