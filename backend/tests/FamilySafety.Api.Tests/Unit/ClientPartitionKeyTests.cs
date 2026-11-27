using System.Net;
using FamilySafety.Api.Infrastructure.Http;

namespace FamilySafety.Api.Tests.Unit;

public class ClientPartitionKeyTests
{
    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")] // IPv4-mapped IPv6 (dual-stack socket)
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:3::1", "2001:db8:1:3::/64")]
    [InlineData("fe80::1%3", "fe80::/64")] // scope id dropped
    [InlineData("::1", "::/64")]
    public void Keys_ipv4_by_address_and_ipv6_by_64_prefix(string address, string expected)
    {
        Assert.Equal(expected, RateLimitingSetup.ClientPartitionKey(IPAddress.Parse(address)));
    }

    [Fact]
    public void Missing_address_uses_the_shared_unknown_bucket()
    {
        Assert.Equal(RateLimitingSetup.UnknownClientKey, RateLimitingSetup.ClientPartitionKey((IPAddress?)null));
    }
}
