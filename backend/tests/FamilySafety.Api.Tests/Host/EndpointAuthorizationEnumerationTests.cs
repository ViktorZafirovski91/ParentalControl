using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;
using FamilySafety.Api.Tests.Unit;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// ADR-0001 "Authorization policies" / ADR-0002 (C1): computes the EFFECTIVE policy of every endpoint in the
/// host's EndpointDataSource (Minimal API and MapControllers alike) the way the authorization middleware does,
/// and checks requirements rather than policy names. Runs in every later slice: a new endpoint that is not
/// MFA-protected and not on an allow-list fails the build.
/// </summary>
public sealed class EndpointAuthorizationEnumerationTests(NoDatabaseApiFactory factory, ITestOutputHelper output)
    : IClassFixture<NoDatabaseApiFactory>
{
    private static readonly HashSet<string> AllowAnonymous = new(StringComparer.Ordinal)
    {
        "POST /api/auth/register",
        "POST /api/auth/login",
        "POST /api/auth/login/mfa",
        "POST /api/auth/token/refresh",
        "POST /api/auth/logout",
        "GET /health",
    };

    private static readonly HashSet<string> ParentAllowList = new(StringComparer.Ordinal)
    {
        "GET /api/me",
        "POST /api/auth/mfa/totp/setup",
        "POST /api/auth/mfa/totp/confirm",
        "POST /api/auth/logout-all",
    };

    private static readonly HashSet<string> CsrfProtected = new(StringComparer.Ordinal)
    {
        "POST /api/auth/register",
        "POST /api/auth/login",
        "POST /api/auth/login/mfa",
        "POST /api/auth/mfa/totp/confirm",
        "POST /api/auth/token/refresh",
        "POST /api/auth/logout",
    };

    private sealed record EndpointPolicy(string Key, bool Anonymous, AuthorizationPolicy? Policy, bool Csrf);

    private async Task<List<EndpointPolicy>> EffectivePoliciesAsync()
    {
        _ = factory.CreateClient(); // starts the host
        var services = factory.Services;
        var provider = services.GetRequiredService<IAuthorizationPolicyProvider>();
        var fallback = await provider.GetFallbackPolicyAsync();
        var result = new List<EndpointPolicy>();

        foreach (var endpoint in services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>())
        {
            var pattern = "/" + endpoint.RoutePattern.RawText!.TrimStart('/');
            if (pattern.StartsWith(MfaProbeStartupFilter.Route, StringComparison.Ordinal))
            {
                continue;
            }

            var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? ["*"];
            var anonymous = endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null;
            var policy = anonymous
                ? null
                : await AuthorizationPolicy.CombineAsync(
                      provider,
                      endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(),
                      endpoint.Metadata.GetOrderedMetadata<AuthorizationPolicy>()) ?? fallback;
            var csrf = endpoint.Metadata.GetMetadata<CsrfHeaderRequiredMetadata>() is not null;

            foreach (var method in methods)
            {
                result.Add(new EndpointPolicy($"{method} {pattern}", anonymous, policy, csrf));
            }
        }

        foreach (var e in result)
        {
            output.WriteLine($"{e.Key}: {(e.Anonymous ? "anonymous" : AuthorizationPolicyTests.RequiresMfa(e.Policy) ? "ParentMfa" : "Parent")}{(e.Csrf ? " +csrf" : "")}");
        }

        return result;
    }

    [Fact]
    public async Task Anonymous_endpoints_are_only_the_allow_listed_auth_endpoints_and_health()
    {
        var endpoints = await EffectivePoliciesAsync();

        Assert.All(endpoints.Where(e => e.Anonymous), e => Assert.Contains(e.Key, AllowAnonymous));
    }

    [Fact]
    public async Task Every_non_anonymous_endpoint_without_mfa_is_on_the_parent_allow_list()
    {
        var endpoints = await EffectivePoliciesAsync();

        Assert.All(
            endpoints.Where(e => !e.Anonymous && !AuthorizationPolicyTests.RequiresMfa(e.Policy)),
            e => Assert.Contains(e.Key, ParentAllowList));
    }

    [Fact]
    public async Task Every_non_anonymous_endpoint_has_all_parent_requirements()
    {
        var endpoints = await EffectivePoliciesAsync();

        Assert.All(endpoints.Where(e => !e.Anonymous), e => Assert.True(AuthorizationPolicyTests.HasParentRequirements(e.Policy), e.Key));
    }

    [Fact]
    public async Task Parent_allow_listed_endpoints_that_exist_are_not_anonymous()
    {
        var endpoints = await EffectivePoliciesAsync();

        Assert.All(endpoints.Where(e => ParentAllowList.Contains(e.Key)), e => Assert.False(e.Anonymous, e.Key));
    }

    [Fact]
    public async Task S4_endpoints_exist_with_the_expected_effective_policy()
    {
        var endpoints = (await EffectivePoliciesAsync()).ToDictionary(e => e.Key);

        Assert.True(endpoints["POST /api/auth/register"].Anonymous);
        Assert.True(endpoints["POST /api/auth/login"].Anonymous);
        Assert.True(endpoints["GET /health"].Anonymous);
        var me = endpoints["GET /api/me"];
        Assert.False(me.Anonymous);
        Assert.True(AuthorizationPolicyTests.HasParentRequirements(me.Policy));
        Assert.False(AuthorizationPolicyTests.RequiresMfa(me.Policy));
    }

    [Fact]
    public async Task S5_endpoints_exist_with_the_expected_effective_policy_and_csrf()
    {
        var endpoints = (await EffectivePoliciesAsync()).ToDictionary(e => e.Key);

        Assert.True(endpoints["POST /api/auth/token/refresh"].Anonymous);
        Assert.True(endpoints["POST /api/auth/token/refresh"].Csrf);
        Assert.True(endpoints["POST /api/auth/logout"].Anonymous);
        Assert.True(endpoints["POST /api/auth/logout"].Csrf);
        var logoutAll = endpoints["POST /api/auth/logout-all"];
        Assert.False(logoutAll.Anonymous);
        Assert.False(logoutAll.Csrf);
        Assert.True(AuthorizationPolicyTests.HasParentRequirements(logoutAll.Policy));
        Assert.False(AuthorizationPolicyTests.RequiresMfa(logoutAll.Policy));
    }

    [Fact]
    public async Task S6_S7_endpoints_exist_with_the_expected_effective_policy_and_csrf()
    {
        var endpoints = (await EffectivePoliciesAsync()).ToDictionary(e => e.Key);

        var loginMfa = endpoints["POST /api/auth/login/mfa"];
        Assert.True(loginMfa.Anonymous);
        Assert.True(loginMfa.Csrf);

        foreach (var key in new[] { "POST /api/auth/mfa/totp/setup", "POST /api/auth/mfa/totp/confirm" })
        {
            var e = endpoints[key];
            Assert.False(e.Anonymous, key);
            Assert.True(AuthorizationPolicyTests.HasParentRequirements(e.Policy), key);
            Assert.False(AuthorizationPolicyTests.RequiresMfa(e.Policy), key); // pre-enrollment allow-list
        }

        Assert.False(endpoints["POST /api/auth/mfa/totp/setup"].Csrf);
        Assert.True(endpoints["POST /api/auth/mfa/totp/confirm"].Csrf);

        var regenerate = endpoints["POST /api/auth/mfa/recovery-codes/regenerate"];
        Assert.False(regenerate.Anonymous);
        Assert.False(regenerate.Csrf);
        Assert.True(AuthorizationPolicyTests.HasParentRequirements(regenerate.Policy));
        Assert.True(AuthorizationPolicyTests.RequiresMfa(regenerate.Policy));
    }

    [Fact]
    public async Task Every_allow_listed_endpoint_is_now_mapped()
    {
        var keys = (await EffectivePoliciesAsync()).Select(e => e.Key).ToHashSet(StringComparer.Ordinal);

        Assert.All(AllowAnonymous.Concat(ParentAllowList).Concat(CsrfProtected), key => Assert.Contains(key, keys));
    }

    [Fact]
    public async Task Cookie_endpoints_that_exist_carry_the_csrf_filter_and_no_other_endpoint_claims_it()
    {
        var endpoints = await EffectivePoliciesAsync();

        Assert.All(endpoints.Where(e => CsrfProtected.Contains(e.Key)), e => Assert.True(e.Csrf, e.Key));
        Assert.All(endpoints.Where(e => e.Csrf), e => Assert.Contains(e.Key, CsrfProtected));
        Assert.Contains(endpoints, e => e.Key == "POST /api/auth/register" && e.Csrf);
        Assert.Contains(endpoints, e => e.Key == "POST /api/auth/login" && e.Csrf);
    }
}
