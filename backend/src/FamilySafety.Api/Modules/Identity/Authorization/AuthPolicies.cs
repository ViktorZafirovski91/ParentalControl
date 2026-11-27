using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace FamilySafety.Api.Modules.Identity.Authorization;

/// <summary>
/// Public authorization contract for every module (ADR-0001). <see cref="ParentMfa"/> is both the default and
/// the fallback policy, so an endpoint without explicit metadata, or with a bare <c>RequireAuthorization()</c>,
/// requires MFA. <see cref="Parent"/> is reserved for the ADR-0002 pre-enrollment allow-list.
/// </summary>
public static class AuthPolicies
{
    public const string Parent = "Parent";
    public const string ParentMfa = "ParentMfa";

    public static AuthorizationPolicy BuildParent() =>
        new AuthorizationPolicyBuilder(JwtBearerDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .RequireClaim(AuthClaims.Subject)
            .RequireClaim(AuthClaims.SessionId)
            .RequireClaim(AuthClaims.FamilyId)
            .RequireClaim(AuthClaims.FamilyRole, FamilyRoleClaim.AllValues)
            .Build();

    public static AuthorizationPolicy BuildParentMfa() =>
        new AuthorizationPolicyBuilder()
            .Combine(BuildParent())
            .AddRequirements(new MfaSatisfiedRequirement())
            .Build();

    public static void Configure(AuthorizationOptions options)
    {
        var parentMfa = BuildParentMfa();
        options.AddPolicy(Parent, BuildParent());
        options.AddPolicy(ParentMfa, parentMfa);
        options.DefaultPolicy = parentMfa;
        options.FallbackPolicy = parentMfa;
    }
}

/// <summary>Satisfied when the token's <c>amr</c> contains <c>mfa</c>. Self-handling requirement.</summary>
public sealed class MfaSatisfiedRequirement : AuthorizationHandler<MfaSatisfiedRequirement>, IAuthorizationRequirement
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, MfaSatisfiedRequirement requirement)
    {
        if (context.User.HasClaim(AuthClaims.AuthenticationMethods, AuthClaims.Methods.Mfa))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
