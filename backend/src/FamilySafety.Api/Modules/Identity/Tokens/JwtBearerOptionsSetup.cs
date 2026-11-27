using FamilySafety.Api.Modules.Identity.Authorization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>
/// Pinned access-token validation (ADR-0001 H3): HS256 only, signed tokens only, issuer/audience/lifetime
/// required, key chosen strictly by <c>kid</c>, claim names not remapped, 30 s clock skew.
/// Lifetime validation runs on the system clock: <c>TokenValidationParameters.TimeProvider</c> is internal in
/// Microsoft.IdentityModel 8.x and JwtBearer does not pass the host's <see cref="TimeProvider"/> to it (pinned by
/// <c>JwtValidationTests</c>). Per ADR-0001/0003 the expiry tests therefore use pre-dated tokens.
/// </summary>
internal sealed class JwtBearerOptionsSetup(IOptions<AuthOptions> options, SigningKeyRing keys)
    : IConfigureNamedOptions<JwtBearerOptions>
{
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    public void Configure(string? name, JwtBearerOptions bearer)
    {
        if (name != JwtBearerDefaults.AuthenticationScheme)
        {
            return;
        }

        var jwt = options.Value.Jwt;
        bearer.MapInboundClaims = false;
        bearer.IncludeErrorDetails = false; // bare "WWW-Authenticate: Bearer", no reason text for an attacker
        bearer.RequireHttpsMetadata = true;
        bearer.TokenValidationParameters = new TokenValidationParameters
        {
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeyResolver = (_, _, kid, _) => keys.Resolve(kid),
            TryAllIssuerSigningKeys = false,
            ClockSkew = ClockSkew,
            NameClaimType = AuthClaims.Subject,
            RoleClaimType = AuthClaims.FamilyRole,
        };
        bearer.Events = new JwtBearerEvents
        {
            // ADR-0001 "family_role mapping": a token whose family_role is missing, repeated, or not exactly a
            // known claim value is an invalid token (401), never a default role.
            OnTokenValidated = context =>
            {
                var roles = context.Principal?.FindAll(AuthClaims.FamilyRole).Take(2).ToArray() ?? [];
                if (roles.Length != 1 || !FamilyRoleClaim.TryParse(roles[0].Value, out _))
                {
                    context.Fail("The token's family_role claim is missing or unknown.");
                }

                return Task.CompletedTask;
            },
            // ADR-0001 error model: a bearer rejection is a bare 401 with WWW-Authenticate and no body, so the
            // status-code-pages problem writer is switched off for this response.
            OnChallenge = context =>
            {
                var statusCodePages = context.HttpContext.Features.Get<IStatusCodePagesFeature>();
                if (statusCodePages is not null)
                {
                    statusCodePages.Enabled = false;
                }

                return Task.CompletedTask;
            },
        };
    }

    public void Configure(JwtBearerOptions bearer) => Configure(Options.DefaultName, bearer);
}
