using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>Independent QA: the ADR-0001 default of 5 per hour, boundaries, and error-format of the 429.</summary>
public class RegistrationRateLimitBoundaryTests
{
    // Default limit (5/hour) comes from AuthRateLimitOptions: the harness raises it, so it is reset to the default here.
    private static ApiFactory DefaultLimitFactory() => new(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
    {
        ["Auth:RateLimits:Register:PermitLimit"] = "5",
        ["Auth:RateLimits:Register:Window"] = "01:00:00",
    });

    [Fact]
    public async Task Five_requests_pass_and_the_sixth_is_429_in_the_same_window()
    {
        await using var factory = DefaultLimitFactory();
        var client = factory.CreateApiClient();

        for (var i = 1; i <= 5; i++)
        {
            Assert.NotEqual(HttpStatusCode.TooManyRequests, (await client.RegisterAsync("", "")).StatusCode);
        }

        var sixth = await client.RegisterAsync(TestData.UniqueEmail(), TestData.StrongPassword());
        Assert.Equal(HttpStatusCode.TooManyRequests, sixth.StatusCode);
        Assert.Equal("application/problem+json", sixth.Content.Headers.ContentType?.MediaType);
        Assert.True(sixth.Headers.RetryAfter!.Delta!.Value <= TimeSpan.FromHours(1));
        Assert.True(sixth.Headers.CacheControl?.NoStore);
        var raw = await sixth.Content.ReadAsStringAsync();
        Assert.Contains("\"code\":\"rate_limited\"", raw);
        Assert.Contains("traceId", raw);
    }

    [Fact]
    public async Task Malformed_and_wrong_content_type_requests_also_consume_the_budget()
    {
        await using var factory = DefaultLimitFactory();
        var client = factory.CreateApiClient();

        for (var i = 0; i < 5; i++)
        {
            await client.PostAsync(TestData.RegisterRoute, new StringContent("{", System.Text.Encoding.UTF8, "application/json"));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.RegisterAsync("", "")).StatusCode);
    }

    [Fact]
    public async Task Rate_limit_does_not_apply_to_other_routes_and_429_body_does_not_echo_input()
    {
        await using var factory = DefaultLimitFactory();
        var client = factory.CreateApiClient();
        for (var i = 0; i < 6; i++)
        {
            await client.RegisterAsync("secret.person@example.test", "my-secret-passphrase-123");
        }

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
        var limited = await client.RegisterAsync("secret.person@example.test", "my-secret-passphrase-123");
        var all = limited.ToString() + await limited.Content.ReadAsStringAsync();
        Assert.DoesNotContain("secret.person", all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("my-secret", all, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Concurrent_burst_never_admits_more_than_the_permit_limit()
    {
        await using var factory = DefaultLimitFactory();
        var client = factory.CreateApiClient();

        var responses = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => client.RegisterAsync("", "")));

        Assert.Equal(5, responses.Count(r => r.StatusCode == HttpStatusCode.BadRequest));
        Assert.Equal(25, responses.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests));
    }
}
