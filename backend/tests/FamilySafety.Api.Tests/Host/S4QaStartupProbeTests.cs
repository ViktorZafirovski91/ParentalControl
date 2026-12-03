using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace FamilySafety.Api.Tests.Host;

/// <summary>QA probes: startup guards must hold in every non-Development environment, not only "Production".</summary>
public class S4QaStartupProbeTests
{
    private sealed class EnvFactory(string environment, Dictionary<string, string?> configuration) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment(environment);
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(configuration));
        }
    }

    // Default key generated at runtime: both committed test keys are refused outside Testing (review item L-b).
    private static Dictionary<string, string?> Valid(string? secret = null) => new()
    {
        ["ConnectionStrings:Default"] = ApiFactory.UnreachableDatabase,
        ["Auth:Jwt:SigningKeys:0:KeyId"] = "prod-1",
        ["Auth:Jwt:SigningKeys:0:Secret"] = secret ?? Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(48)),
        ["Auth:Jwt:SigningKeys:0:Active"] = "true",
        ["Network:ForwardedHeaders:Mode"] = "Direct",
        ["AllowedHosts"] = "api.familysafety.test",
    };

    private static string Failure(string environment, Dictionary<string, string?> config)
    {
        using var factory = new EnvFactory(environment, config);
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        var text = string.Join("\n", Chain(ex).Select(e => e.Message));
        Assert.DoesNotContain(TestSigningKeys.PrimarySecret, text, StringComparison.Ordinal);
        Assert.DoesNotContain(TestSigningKeys.OtherSecret, text, StringComparison.Ordinal);
        return text;
    }

    private static IEnumerable<Exception> Chain(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            yield return e;
        }
    }

    [Theory]
    [InlineData("Staging")]
    [InlineData("Production")]
    [InlineData("UAT")]
    public void Public_test_key_is_refused_outside_development_and_testing(string environment)
    {
        var config = Valid(TestSigningKeys.PrimarySecret);
        Assert.Contains("publicly known", Failure(environment, config), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Staging")]
    [InlineData("UAT")]
    public void Missing_forwarded_headers_mode_is_refused_in_every_non_development_environment(string environment)
    {
        var config = Valid();
        config.Remove("Network:ForwardedHeaders:Mode");
        Assert.Contains("ForwardedHeaders", Failure(environment, config), StringComparison.Ordinal);
    }

    [Fact]
    public void Two_active_keys_and_zero_active_keys_are_refused()
    {
        var two = Valid();
        two["Auth:Jwt:SigningKeys:1:KeyId"] = "prod-2";
        two["Auth:Jwt:SigningKeys:1:Secret"] = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(48));
        two["Auth:Jwt:SigningKeys:1:Active"] = "true";
        Assert.Contains("exactly one Active", Failure("Production", two), StringComparison.Ordinal);

        var zero = Valid();
        zero["Auth:Jwt:SigningKeys:0:Active"] = "false";
        Assert.Contains("exactly one Active", Failure("Production", zero), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // 32 identical bytes
    [InlineData("c2hvcnQ=")]                                      // 5 bytes
    [InlineData("not base64 !!")]
    public void Weak_or_malformed_secret_is_refused_without_echoing_it(string secret)
    {
        var failure = Failure("Production", Valid(secret));
        Assert.DoesNotContain(secret, failure, StringComparison.Ordinal);
    }

    [Fact]
    public void Non_https_cors_origin_is_refused_outside_development()
    {
        var config = Valid();
        config["Auth:Cors:AllowedOrigins:0"] = "http://dashboard.example";
        Assert.Contains("https", Failure("Staging", config), StringComparison.Ordinal);
    }
}
