using System.Net;
using System.Text;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>ADR-0001 M4 (CORS allowlist, CSRF precedence) at host level; no database needed.</summary>
public sealed class CorsAndCsrfHostTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private static HttpRequestMessage Preflight(string origin, string route = "/api/auth/login")
    {
        var request = new HttpRequestMessage(HttpMethod.Options, route);
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", "content-type,x-requested-with");
        return request;
    }

    [Theory]
    [InlineData("/api/auth/login")]
    [InlineData("/api/auth/register")]
    [InlineData("/api/me")]
    public async Task Preflight_from_the_allowed_origin_succeeds_with_credentials_and_that_exact_origin(string route)
    {
        var response = await factory.CreateClientWithoutCsrfHeader().SendAsync(Preflight(ApiFactory.AllowedOrigin, route));

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(ApiFactory.AllowedOrigin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("true", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Credentials")));
        var allowedHeaders = string.Join(",", response.Headers.GetValues("Access-Control-Allow-Headers")).ToLowerInvariant();
        Assert.Contains("x-requested-with", allowedHeaders, StringComparison.Ordinal);
        Assert.Contains("content-type", allowedHeaders, StringComparison.Ordinal);
        Assert.Equal("600", Assert.Single(response.Headers.GetValues("Access-Control-Max-Age")));
    }

    [Theory]
    [InlineData("https://evil.test")]
    [InlineData("https://dashboard.test.evil.test")]
    [InlineData("http://dashboard.test")]
    [InlineData("https://dashboard.test:8443")]
    [InlineData("null")]
    public async Task Preflight_from_any_other_origin_gets_no_allow_origin(string origin)
    {
        var response = await factory.CreateClientWithoutCsrfHeader().SendAsync(Preflight(origin));

        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
    }

    [Fact]
    public async Task Actual_request_from_another_origin_is_not_given_an_allow_origin_header()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/health");
        request.Headers.Add("Origin", "https://evil.test");

        var response = await factory.CreateApiClient().SendAsync(request);

        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Oversized_body_without_csrf_header_is_413_not_403()
    {
        // ADR-0001 precedence (C2): rate limit, then body cap, then CSRF.
        var body = "{\"email\":\"a@b.test\",\"password\":\"" + new string('p', AuthEndpoints.MaxRequestBodyBytes) + "\"}";

        var response = await factory.CreateClientWithoutCsrfHeader()
            .PostAsync(TestData.LoginRoute, new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(ProblemCodes.PayloadTooLarge, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Login_rate_limit_rejects_after_the_permit_limit_before_csrf()
    {
        await using var limited = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Login:PermitLimit"] = "10",
            ["Auth:RateLimits:Login:Window"] = "00:01:00",
            ["Auth:RateLimits:Login:SegmentsPerWindow"] = "6",
        });
        var client = limited.CreateApiClient();

        // Invalid bodies are answered by the endpoint (400) without a database, but still consume the budget.
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await client.LoginAsync("", "")).StatusCode);
        }

        var rejected = await limited.CreateClientWithoutCsrfHeader().LoginAsync("", "");

        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.Equal(TimeSpan.FromMinutes(1), rejected.Headers.RetryAfter?.Delta); // full window, conservative
        Assert.True(rejected.Headers.CacheControl?.NoStore);
        Assert.Equal(ProblemCodes.RateLimited, (await rejected.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Refresh_and_logout_share_the_auth_refresh_limit()
    {
        await using var limited = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Refresh:PermitLimit"] = "3",
            ["Auth:RateLimits:Refresh:Window"] = "00:01:00",
        });
        var client = limited.CreateManualCookieClient();

        // No cookie: answered without a database (401 invalid_refresh_token / 204 logout), but counted.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, null)).StatusCode);
        var rejected = await client.RefreshAsync(null);

        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.NotNull(rejected.Headers.RetryAfter);
        Assert.Equal(ProblemCodes.RateLimited, (await rejected.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Login_validation_failures_are_400_with_codes_and_no_store()
    {
        var response = await factory.CreateApiClient().LoginAsync(null, "");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var errors = (await response.ReadJsonAsync()).GetProperty("errors");
        Assert.Equal("EmailRequired", errors.GetProperty("email")[0].GetString());
        Assert.Equal("PasswordRequired", errors.GetProperty("password")[0].GetString());
    }
}
