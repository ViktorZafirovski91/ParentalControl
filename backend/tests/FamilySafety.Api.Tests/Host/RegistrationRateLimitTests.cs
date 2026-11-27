using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// Limiter state is per host, so this uses its own host with a low limit (ADR-0003). Requests are invalid on
/// purpose: the limiter runs before the endpoint, so no database is needed.
/// </summary>
public class RegistrationRateLimitTests
{
    [Fact]
    public async Task Register_is_rate_limited_with_problem_and_retry_after()
    {
        await using var factory = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Register:PermitLimit"] = "2",
            ["Auth:RateLimits:Register:Window"] = "01:00:00",
        });
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterAsync("", "")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterAsync("", "")).StatusCode);
        var limited = await client.RegisterAsync("", "");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.NotNull(limited.Headers.RetryAfter?.Delta);
        Assert.True(limited.Headers.RetryAfter!.Delta > TimeSpan.Zero);
        Assert.True(limited.Headers.CacheControl?.NoStore);
        var problem = await limited.ReadJsonAsync();
        Assert.Equal(ProblemCodes.RateLimited, problem.GetProperty("code").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
    }
}
