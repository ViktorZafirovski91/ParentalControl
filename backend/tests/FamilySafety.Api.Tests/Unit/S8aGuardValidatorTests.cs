using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Infrastructure.Http;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>Unit boundaries of the S8a guards (ADR-0005 decisions 2 and 8); the host tests prove the wiring.</summary>
public class S8aGuardValidatorTests
{
    private static HostingEnvironment Env(string name) => new() { EnvironmentName = name };

    // ---- EnvironmentGuard ----------------------------------------------------------------------------------

    [Theory]
    [InlineData("Testing")]
    [InlineData("testing")]
    public void Testing_without_a_marker_fails(string environment)
    {
        var result = new EnvironmentGuard(Env(environment), []).Validate(null, new EnvironmentGuardOptions());

        Assert.True(result.Failed);
        Assert.Equal(EnvironmentGuard.ReservedEnvironmentMessage, result.FailureMessage);
    }

    [Fact]
    public void Testing_with_a_marker_passes()
    {
        Assert.True(new EnvironmentGuard(Env("Testing"), [new TestHostMarker()]).Validate(null, new EnvironmentGuardOptions()).Succeeded);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Development")]
    [InlineData("Testing2")]
    public void Other_environments_pass_with_or_without_a_marker(string environment)
    {
        Assert.True(new EnvironmentGuard(Env(environment), []).Validate(null, new EnvironmentGuardOptions()).Succeeded);
        Assert.True(new EnvironmentGuard(Env(environment), [new TestHostMarker()]).Validate(null, new EnvironmentGuardOptions()).Succeeded);
    }

    // ---- HstsSettingsValidator -----------------------------------------------------------------------------

    [Fact]
    public void Hsts_defaults_are_365_days_without_subdomains_or_preload_and_valid()
    {
        var settings = new HstsSettings();

        Assert.Equal(TimeSpan.FromDays(365), settings.MaxAge);
        Assert.False(settings.IncludeSubDomains);
        Assert.False(settings.Preload);
        Assert.True(new HstsSettingsValidator().Validate(null, settings).Succeeded);
    }

    [Fact]
    public void Hsts_max_age_boundary_is_one_day()
    {
        var validator = new HstsSettingsValidator();

        Assert.True(validator.Validate(null, new HstsSettings { MaxAge = TimeSpan.FromDays(1) }).Succeeded);
        var below = validator.Validate(null, new HstsSettings { MaxAge = TimeSpan.FromDays(1) - TimeSpan.FromTicks(1) });
        Assert.True(below.Failed);
        Assert.Equal(HstsSettingsValidator.MaxAgeTooShortMessage, below.FailureMessage);
        Assert.True(validator.Validate(null, new HstsSettings { MaxAge = TimeSpan.FromDays(-1) }).Failed);
    }

    [Theory]
    [InlineData(365, true, true)]
    [InlineData(730, true, true)]
    [InlineData(364, true, false)]
    [InlineData(365, false, false)]
    public void Hsts_preload_needs_subdomains_and_a_year(int days, bool includeSubDomains, bool valid)
    {
        var result = new HstsSettingsValidator().Validate(null, new HstsSettings
        {
            MaxAge = TimeSpan.FromDays(days),
            IncludeSubDomains = includeSubDomains,
            Preload = true,
        });

        Assert.Equal(valid, result.Succeeded);
    }

    // ---- AllowedHostsValidator -----------------------------------------------------------------------------

    private static HostFilteringOptions Hosts(params string[] hosts) => new() { AllowedHosts = hosts };

    [Theory]
    [InlineData("Development")]
    [InlineData("Testing")]
    public void Allowed_hosts_wildcard_is_accepted_in_development_and_testing(string environment)
    {
        Assert.True(new AllowedHostsValidator(Env(environment)).Validate(null, Hosts("*")).Succeeded);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("UAT")]
    public void Allowed_hosts_wildcard_or_empty_fails_elsewhere(string environment)
    {
        var validator = new AllowedHostsValidator(Env(environment));

        Assert.Equal(AllowedHostsValidator.WildcardMessage, validator.Validate(null, Hosts("*")).FailureMessage);
        Assert.Equal(AllowedHostsValidator.WildcardMessage, validator.Validate(null, Hosts(" * ")).FailureMessage);
        Assert.Equal(AllowedHostsValidator.WildcardMessage, validator.Validate(null, Hosts()).FailureMessage);
        Assert.Contains(AllowedHostsValidator.WildcardMessage, validator.Validate(null, Hosts(" ")).Failures!); // also flagged as whitespace by index
    }

    [Fact]
    public void Allowed_hosts_wildcard_entries_fail_by_index_without_echo()
    {
        var result = new AllowedHostsValidator(Env(Environments.Production))
            .Validate(null, Hosts("api.familysafety.test", "*.familysafety.test", "x*y.test"));

        Assert.True(result.Failed);
        Assert.Equal(
            ["AllowedHosts entry 1 contains a wildcard; list exact host names outside Development/Testing.",
             "AllowedHosts entry 2 contains a wildcard; list exact host names outside Development/Testing."],
            result.Failures);
        Assert.DoesNotContain("familysafety", result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Allowed_hosts_null_entries_fail_by_index_without_throwing()
    {
        var options = new HostFilteringOptions { AllowedHosts = ["api.familysafety.test", null!] };

        var result = new AllowedHostsValidator(Env(Environments.Production)).Validate(null, options);

        Assert.Equal(["AllowedHosts entry 1 is null."], result.Failures);
    }

    [Fact]
    public void Allowed_hosts_with_only_null_entries_fail_as_empty()
    {
        var options = new HostFilteringOptions { AllowedHosts = [null!] };

        var result = new AllowedHostsValidator(Env(Environments.Production)).Validate(null, options);

        Assert.Contains(AllowedHostsValidator.WildcardMessage, result.Failures!);
    }

    [Theory]
    [InlineData(" api.familysafety.test")]
    [InlineData("api.familysafety.test ")]
    [InlineData("\tapi.familysafety.test")]
    public void Allowed_hosts_with_surrounding_whitespace_fail_by_index_without_echo(string badEntry)
    {
        var result = new AllowedHostsValidator(Env(Environments.Production))
            .Validate(null, Hosts("admin.familysafety.test", badEntry));

        Assert.Equal(["AllowedHosts entry 1 has leading or trailing whitespace; list exact host names."], result.Failures);
        Assert.DoesNotContain("familysafety", result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Exact_allowed_hosts_pass_in_production()
    {
        Assert.True(new AllowedHostsValidator(Env(Environments.Production))
            .Validate(null, Hosts("api.familysafety.test", "admin.familysafety.test", "[::1]")).Succeeded);
    }
}
