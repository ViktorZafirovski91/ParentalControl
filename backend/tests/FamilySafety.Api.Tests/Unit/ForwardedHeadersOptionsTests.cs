using System.Net;
using FamilySafety.Api.Infrastructure.Network;
using Microsoft.AspNetCore.HttpOverrides;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>Pins the forwarded-headers options built for TrustedProxies mode (ADR-0001 M1; ADR-0005 M13).</summary>
public class ForwardedHeadersOptionsTests
{
    [Fact]
    public void Options_trust_only_for_and_proto_one_hop_and_only_the_configured_entries()
    {
        var settings = new ForwardedHeadersSettings
        {
            Mode = ForwardedHeadersMode.TrustedProxies,
            KnownProxies = ["10.0.0.5", "2001:db8::1"],
            KnownNetworks = ["192.168.10.0/24"],
        };

        var options = ForwardedHeadersSetup.BuildOptions(settings);

        Assert.Equal(ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto, options.ForwardedHeaders);
        Assert.Equal(1, options.ForwardLimit);
        Assert.Equal([IPAddress.Parse("10.0.0.5"), IPAddress.Parse("2001:db8::1")], options.KnownProxies);
        Assert.Equal([System.Net.IPNetwork.Parse("192.168.10.0/24")], options.KnownIPNetworks);
    }

    [Fact]
    public void The_framework_default_loopback_trust_is_cleared_when_nothing_is_configured()
    {
        var options = ForwardedHeadersSetup.BuildOptions(new ForwardedHeadersSettings { Mode = ForwardedHeadersMode.TrustedProxies });

        Assert.Empty(options.KnownProxies);
        Assert.Empty(options.KnownIPNetworks);
    }
}
