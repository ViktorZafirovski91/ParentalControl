using System.Text;
using FamilySafety.Api.Infrastructure.Network;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Tokens;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>A session just created in the unit of work, with the secrets that go to the client exactly once.</summary>
public sealed record IssuedSession(AuthSession Session, string RefreshToken, IssuedAccessToken AccessToken, DateTimeOffset IssuedAt)
{
    public bool MfaSatisfied => Session.MfaSatisfiedAt is not null;

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Plain("SessionId", Session.Id).Secret(nameof(RefreshToken), RefreshToken).Plain(nameof(AccessToken), AccessToken)
            .Plain(nameof(IssuedAt), IssuedAt).Plain(nameof(MfaSatisfied), MfaSatisfied);
        return true;
    }
}

/// <summary>
/// Creates an <see cref="AuthSession"/> with its first <see cref="RefreshToken"/> and the matching access token.
/// Rows are only added to the caller's <see cref="AppDbContext"/>; the caller saves them in its transaction
/// together with its audit event, so a failed save never leaves a usable session behind.
/// </summary>
public sealed class SessionIssuer(
    AppDbContext db,
    AccessTokenIssuer accessTokens,
    TimeProvider timeProvider,
    IOptions<AuthOptions> authOptions,
    IOptions<AuditOptions> auditOptions,
    IHttpContextAccessor httpContextAccessor)
{
    /// <summary>
    /// Session for a parent without TOTP (ADR-0002): <c>amr=["pwd"]</c>, absolute expiry
    /// <c>PreEnrollmentLifetime</c> after creation, so an abandoned enrollment dies within that window.
    /// </summary>
    public IssuedSession CreatePreEnrollmentSession(Guid userId, Guid familyId, FamilyRole role) =>
        Create(userId, familyId, role, authOptions.Value.Session.PreEnrollmentLifetime, mfaSatisfied: false);

    /// <summary>
    /// Fully authenticated session after the second factor (TOTP confirm or <c>login/mfa</c>, ADR-0002):
    /// <c>MfaSatisfiedAt</c> set, so the access token carries <c>amr=["pwd","mfa"]</c>; normal idle/absolute lifetimes.
    /// </summary>
    public IssuedSession CreateMfaSession(Guid userId, Guid familyId, FamilyRole role) =>
        Create(userId, familyId, role, authOptions.Value.Session.AbsoluteLifetime, mfaSatisfied: true);

    private IssuedSession Create(Guid userId, Guid familyId, FamilyRole role, TimeSpan absoluteLifetime, bool mfaSatisfied)
    {
        var lifetimes = authOptions.Value.Session;
        var now = timeProvider.GetUtcNow();
        var absoluteExpiresAt = now + absoluteLifetime;
        var idleExpiresAt = Min(now + lifetimes.IdleTimeout, absoluteExpiresAt);

        // Client info follows the same switch as audit rows (ADR-0004): off by default until the legal review.
        var http = auditOptions.Value.RecordClientInfo ? httpContextAccessor.HttpContext : null;
        var userAgent = http?.Request.Headers.UserAgent.ToString();

        var session = new AuthSession
        {
            Id = Guid.CreateVersion7(now),
            UserId = userId,
            FamilyId = familyId,
            CreatedAt = now,
            AuthenticatedAt = now,
            MfaSatisfiedAt = mfaSatisfied ? now : null,
            LastRefreshedAt = now,
            IdleExpiresAt = idleExpiresAt,
            AbsoluteExpiresAt = absoluteExpiresAt,
            UserAgent = string.IsNullOrEmpty(userAgent) ? null : Truncate(userAgent, AuthSession.UserAgentMaxLength),
            IpAddress = http is null ? null : ClientAddress.Resolve(http),
        };

        var refresh = OpaqueToken.Generate();
        db.Add(session);
        db.Add(new RefreshToken
        {
            Id = Guid.CreateVersion7(now),
            SessionId = session.Id,
            TokenHash = refresh.Hash,
            CreatedAt = now,
            ExpiresAt = idleExpiresAt,
        });

        return new IssuedSession(session, refresh.Value, accessTokens.Issue(session, role), now);
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a <= b ? a : b;

    private static string Truncate(string value, int maxLength) => value.Length <= maxLength ? value : value[..maxLength];
}
