using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FamilySafety.Api.Modules.Identity.Tokens;

public sealed record IssuedAccessToken(string Token, DateTimeOffset ExpiresAt, TimeSpan Lifetime)
{
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Secret(nameof(Token), Token).Plain(nameof(ExpiresAt), ExpiresAt).Plain(nameof(Lifetime), Lifetime);
        return true;
    }
}

/// <summary>
/// Mints HS256 access tokens signed with the active key (header carries <c>kid</c>). Claims per ADR-0001:
/// sub, sid, fid, family_role, amr, auth_time, jti, iat, exp, iss, aud. No email or other personal data.
/// </summary>
public sealed class AccessTokenIssuer(IOptions<AuthOptions> options, SigningKeyRing keys, TimeProvider timeProvider)
{
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    public IssuedAccessToken Issue(AuthSession session, FamilyRole role)
    {
        var jwt = options.Value.Jwt;

        // JWT times have second precision; truncating keeps exp and the response's expiry identical.
        var now = DateTimeOffset.FromUnixTimeSeconds(timeProvider.GetUtcNow().ToUnixTimeSeconds());
        var expiresAt = now + jwt.AccessTokenLifetime;
        string[] methods = session.MfaSatisfiedAt is null
            ? [AuthClaims.Methods.Password]
            : [AuthClaims.Methods.Password, AuthClaims.Methods.Mfa];

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            SigningCredentials = new SigningCredentials(keys.Active, SecurityAlgorithms.HmacSha256),
            Claims = new Dictionary<string, object>
            {
                [AuthClaims.Subject] = session.UserId.ToString(),
                [AuthClaims.SessionId] = session.Id.ToString(),
                [AuthClaims.FamilyId] = session.FamilyId.ToString(),
                [AuthClaims.FamilyRole] = FamilyRoleClaim.ToClaimValue(role),
                [AuthClaims.AuthenticationMethods] = methods,
                [AuthClaims.AuthTime] = session.AuthenticatedAt.ToUnixTimeSeconds(),
                [AuthClaims.TokenId] = Guid.NewGuid().ToString(),
            },
        };

        return new IssuedAccessToken(Handler.CreateToken(descriptor), expiresAt, jwt.AccessTokenLifetime);
    }
}
