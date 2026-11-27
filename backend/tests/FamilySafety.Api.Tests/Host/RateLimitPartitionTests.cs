using System.Net;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// Per-client buckets on POST /api/auth/register, with the client address set through
/// <see cref="TestRemoteIpStartupFilter"/>. Limit 1 per hour, so the second request from a bucket is 429.
/// Requests are invalid on purpose (400), so no database is needed.
/// </summary>
public class RateLimitPartitionTests
{
    private static ApiFactory OnePerHourFactory() => new(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
    {
        ["Auth:RateLimits:Register:PermitLimit"] = "1",
        ["Auth:RateLimits:Register:Window"] = "01:00:00",
    });

    [Fact]
    public async Task A_limited_client_does_not_limit_another_client()
    {
        await using var factory = OnePerHourFactory();
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("203.0.113.10", "", "")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.RegisterFromAsync("203.0.113.10", "", "")).StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("203.0.113.20", "", "")).StatusCode);
    }

    [Fact]
    public async Task Ipv6_addresses_in_the_same_64_share_a_bucket()
    {
        await using var factory = OnePerHourFactory();
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("2001:db8:aa:1::1", "", "")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.RegisterFromAsync("2001:db8:aa:1:ffff:1234:5678:9abc", "", "")).StatusCode);
    }

    [Fact]
    public async Task Ipv6_addresses_in_different_64s_have_separate_buckets()
    {
        await using var factory = OnePerHourFactory();
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("2001:db8:aa:1::1", "", "")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("2001:db8:aa:2::1", "", "")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.RegisterFromAsync("2001:db8:aa:2::2", "", "")).StatusCode);
    }

    [Fact]
    public async Task Ipv4_mapped_ipv6_shares_the_bucket_of_the_ipv4_address()
    {
        await using var factory = OnePerHourFactory();
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterFromAsync("198.51.100.5", "", "")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.RegisterFromAsync("::ffff:198.51.100.5", "", "")).StatusCode);
    }
}
