using FamilySafety.Api.Infrastructure.Network;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>ADR-0001 M1 deployment gate for <c>Network:ForwardedHeaders</c>.</summary>
public class ForwardedHeadersSettingsValidatorTests
{
    private static Microsoft.Extensions.Options.ValidateOptionsResult Validate(ForwardedHeadersSettings settings, string environment) =>
        new ForwardedHeadersSettingsValidator(new Env(environment)).Validate(null, settings);

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void Unset_mode_fails_outside_development_and_testing(string environment)
    {
        var result = Validate(new ForwardedHeadersSettings(), environment);

        Assert.True(result.Failed);
        Assert.Contains(ForwardedHeadersSettingsValidator.ModeMissingMessage, result.FailureMessage, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Testing")]
    public void Unset_mode_defaults_to_direct_in_development_and_testing(string environment)
    {
        var settings = new ForwardedHeadersSettings();

        Assert.True(Validate(settings, environment).Succeeded);
        Assert.Equal(ForwardedHeadersMode.Direct, settings.EffectiveMode);
    }

    [Fact]
    public void Explicit_direct_mode_passes_in_production()
    {
        Assert.True(Validate(new ForwardedHeadersSettings { Mode = ForwardedHeadersMode.Direct }, "Production").Succeeded);
    }

    [Fact]
    public void Trusted_proxies_without_entries_fails()
    {
        var result = Validate(new ForwardedHeadersSettings { Mode = ForwardedHeadersMode.TrustedProxies }, "Production");

        Assert.Contains(ForwardedHeadersSettingsValidator.NoTrustedProxiesMessage, result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Trusted_proxies_with_valid_entries_passes()
    {
        var settings = new ForwardedHeadersSettings
        {
            Mode = ForwardedHeadersMode.TrustedProxies,
            KnownProxies = ["10.0.0.1", "2001:db8::1"],
            KnownNetworks = ["10.1.0.0/16"],
        };

        Assert.True(Validate(settings, "Production").Succeeded);
    }

    [Fact]
    public void Invalid_entries_fail_without_echoing_them()
    {
        var settings = new ForwardedHeadersSettings
        {
            Mode = ForwardedHeadersMode.TrustedProxies,
            KnownProxies = ["proxy-zz9.internal"],
            KnownNetworks = ["10.0.0.0/99"],
        };

        var result = Validate(settings, "Production");

        Assert.Contains("KnownProxies:0", result.FailureMessage, StringComparison.Ordinal);
        Assert.Contains("KnownNetworks:0", result.FailureMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("zz9", result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Entries_with_direct_mode_fail_as_contradictory()
    {
        var settings = new ForwardedHeadersSettings { Mode = ForwardedHeadersMode.Direct, KnownProxies = ["10.0.0.1"] };

        Assert.Contains(ForwardedHeadersSettingsValidator.EntriesWithDirectMessage, Validate(settings, "Production").FailureMessage, StringComparison.Ordinal);
    }

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;

        public string ApplicationName { get; set; } = "FamilySafety.Api";

        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;

        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
