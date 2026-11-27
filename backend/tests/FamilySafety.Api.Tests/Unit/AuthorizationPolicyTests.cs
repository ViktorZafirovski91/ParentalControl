using FamilySafety.Api.Modules.Identity.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>C1: both the default and the fallback policy carry the ParentMfa requirements.</summary>
public class AuthorizationPolicyTests
{
    private static readonly AuthorizationOptions Options = Configured();

    private static AuthorizationOptions Configured()
    {
        var options = new AuthorizationOptions();
        AuthPolicies.Configure(options);
        return options;
    }

    public static bool RequiresMfa(AuthorizationPolicy? policy) =>
        policy is not null && policy.Requirements.OfType<MfaSatisfiedRequirement>().Any();

    public static bool HasParentRequirements(AuthorizationPolicy? policy)
    {
        if (policy is null || !policy.Requirements.OfType<DenyAnonymousAuthorizationRequirement>().Any())
        {
            return false;
        }

        var claims = policy.Requirements.OfType<ClaimsAuthorizationRequirement>().ToList();
        return new[] { "sub", "sid", "fid" }.All(type => claims.Any(c => c.ClaimType == type))
            && claims.Any(c => c.ClaimType == "family_role"
                && c.AllowedValues is not null
                && c.AllowedValues.Order().SequenceEqual(new[] { "co_parent", "owner" }));
    }

    [Fact]
    public void Default_and_fallback_policies_are_parent_mfa()
    {
        Assert.True(RequiresMfa(Options.DefaultPolicy));
        Assert.True(RequiresMfa(Options.FallbackPolicy));
        Assert.True(HasParentRequirements(Options.DefaultPolicy));
        Assert.True(HasParentRequirements(Options.FallbackPolicy));
    }

    [Fact]
    public void Parent_policy_has_no_mfa_requirement_and_parent_mfa_has_it()
    {
        Assert.True(HasParentRequirements(Options.GetPolicy(AuthPolicies.Parent)));
        Assert.False(RequiresMfa(Options.GetPolicy(AuthPolicies.Parent)));
        Assert.True(RequiresMfa(Options.GetPolicy(AuthPolicies.ParentMfa)));
    }

    [Fact]
    public async Task A_bare_authorize_resolves_to_parent_mfa()
    {
        // What a bare [Authorize] or RequireAuthorization() contributes: IAuthorizeData without a policy name.
        var provider = new DefaultAuthorizationPolicyProvider(Microsoft.Extensions.Options.Options.Create(Options));

        var policy = await AuthorizationPolicy.CombineAsync(provider, [new AuthorizeAttribute()], []);

        Assert.True(RequiresMfa(policy));
    }

    [Fact]
    public async Task Authorize_with_only_a_scheme_resolves_to_parent_mfa()
    {
        var provider = new DefaultAuthorizationPolicyProvider(Microsoft.Extensions.Options.Options.Create(Options));

        var policy = await AuthorizationPolicy.CombineAsync(provider, [new AuthorizeAttribute { AuthenticationSchemes = "Bearer" }], []);

        Assert.True(RequiresMfa(policy));
    }
}
