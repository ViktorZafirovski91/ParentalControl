using System.Net;
using System.Net.Http.Json;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// ADR-0001 M1, observed through the per-client register rate limit (1 per hour; invalid bodies, no database).
/// The socket peer is set with <see cref="TestRemoteIpStartupFilter"/>, which runs before UseForwardedHeaders.
/// Two requests share a bucket when the second is 429.
/// </summary>
public class ForwardedHeadersTests
{
    private const string Proxy = "10.0.0.5";

    private static ApiFactory Host(bool trustProxy)
    {
        var config = new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Register:PermitLimit"] = "1",
            ["Auth:RateLimits:Register:Window"] = "01:00:00",
            ["Network:ForwardedHeaders:Mode"] = trustProxy ? "TrustedProxies" : "Direct",
        };
        if (trustProxy)
        {
            config["Network:ForwardedHeaders:KnownProxies:0"] = Proxy;
        }

        return new ApiFactory(ApiFactory.UnreachableDatabase, config);
    }

    private static Task<HttpResponseMessage> RegisterAsync(HttpClient client, string remoteIp, string? forwardedFor)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, TestData.RegisterRoute)
        {
            Content = JsonContent.Create(new { email = "", password = "" }),
        };
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, remoteIp);
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        return client.SendAsync(request);
    }

    [Fact]
    public async Task Direct_mode_ignores_forwarded_for_entirely()
    {
        await using var factory = Host(trustProxy: false);
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, "203.0.113.10", "198.51.100.1")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await RegisterAsync(client, "203.0.113.10", "198.51.100.2")).StatusCode);
    }

    [Fact]
    public async Task Spoofed_forwarded_for_from_an_unlisted_peer_is_ignored()
    {
        await using var factory = Host(trustProxy: true);
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, "203.0.113.20", "198.51.100.1")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await RegisterAsync(client, "203.0.113.20", "198.51.100.2")).StatusCode);
    }

    [Fact]
    public async Task Forwarded_for_from_a_listed_proxy_is_honoured()
    {
        await using var factory = Host(trustProxy: true);
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, Proxy, "198.51.100.1")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, Proxy, "198.51.100.2")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await RegisterAsync(client, Proxy, "198.51.100.2")).StatusCode);
    }

    [Fact]
    public async Task With_two_hops_only_the_last_entry_is_used()
    {
        await using var factory = Host(trustProxy: true);
        var client = factory.CreateApiClient();

        // The client-supplied first hop differs; the hop our proxy appended is the same, so it is one client.
        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, Proxy, "192.0.2.1, 198.51.100.7")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await RegisterAsync(client, Proxy, "192.0.2.2, 198.51.100.7")).StatusCode);
    }

    [Fact]
    public async Task Requests_from_the_proxy_without_forwarded_for_share_the_proxy_bucket()
    {
        await using var factory = Host(trustProxy: true);
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await RegisterAsync(client, Proxy, null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await RegisterAsync(client, Proxy, null)).StatusCode);
    }
}
