using FamilySafety.Api.Infrastructure.Network;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using FamilySafety.Api.Modules.Identity.Domain;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// ADR-0003 startup-guard tests: the host is built in <c>Production</c> with deliberately incomplete
/// configuration and must fail with an options-validation error whose message contains no secret.
/// </summary>
public class ProductionStartupGuardTests
{
    // Generated per run: no committed key may be accepted in Production.
    private static readonly string ProductionSecret = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(48));

    /// <summary>A complete, valid production configuration; each test removes or breaks one item.</summary>
    private static Dictionary<string, string?> ValidProductionConfig() => new()
    {
        ["ConnectionStrings:Default"] = ApiFactory.UnreachableDatabase,
        ["Auth:Jwt:SigningKeys:0:KeyId"] = "prod-1",
        ["Auth:Jwt:SigningKeys:0:Secret"] = ProductionSecret,
        ["Auth:Jwt:SigningKeys:0:Active"] = "true",
        ["Network:ForwardedHeaders:Mode"] = "Direct",
        ["Auth:DataProtection:KeysPath"] = TestDataProtectionKeys.Directory,
        ["AllowedHosts"] = "api.familysafety.test",
    };

    private sealed class ProductionFactory(Dictionary<string, string?> configuration) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Production");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(configuration));
        }
    }

    private static string StartupFailure(Dictionary<string, string?> configuration)
    {
        using var factory = new ProductionFactory(configuration);
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        return AllMessages(ex);
    }

    [Fact]
    public void Complete_production_configuration_starts_control_case()
    {
        using var factory = new ProductionFactory(ValidProductionConfig());

        _ = factory.CreateClient();
    }

    [Fact]
    public void Missing_signing_keys_fail_startup()
    {
        var config = ValidProductionConfig();
        config.Remove("Auth:Jwt:SigningKeys:0:KeyId");
        config.Remove("Auth:Jwt:SigningKeys:0:Secret");
        config.Remove("Auth:Jwt:SigningKeys:0:Active");

        Assert.Contains("Auth:Jwt:SigningKeys must contain at least one signing key.", StartupFailure(config), StringComparison.Ordinal);
    }

    [Fact]
    public void Test_factory_key_fails_startup_in_production_without_revealing_it()
    {
        var config = ValidProductionConfig();
        config["Auth:Jwt:SigningKeys:0:Secret"] = TestSigningKeys.PrimarySecret;

        var messages = StartupFailure(config);

        Assert.Contains("publicly known test key", messages, StringComparison.Ordinal);
        Assert.DoesNotContain(TestSigningKeys.PrimarySecret, messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Other_committed_test_key_fails_startup_in_production()
    {
        var config = ValidProductionConfig();
        config["Auth:Jwt:SigningKeys:0:Secret"] = TestSigningKeys.OtherSecret;

        var messages = StartupFailure(config);

        Assert.Contains("publicly known test key", messages, StringComparison.Ordinal);
        Assert.DoesNotContain(TestSigningKeys.OtherSecret, messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Weak_key_fails_startup_without_revealing_it()
    {
        var config = ValidProductionConfig();
        config["Auth:Jwt:SigningKeys:0:Secret"] = Convert.ToBase64String(new byte[20]);

        var messages = StartupFailure(config);

        Assert.Contains("at least 32 bytes", messages, StringComparison.Ordinal);
        Assert.DoesNotContain(config["Auth:Jwt:SigningKeys:0:Secret"]!, messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_forwarded_headers_mode_fails_startup()
    {
        var config = ValidProductionConfig();
        config.Remove("Network:ForwardedHeaders:Mode");

        Assert.Contains(ForwardedHeadersSettingsValidator.ModeMissingMessage, StartupFailure(config), StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_data_protection_key_ring_path_fails_startup()
    {
        // ADR-0002: an ephemeral key ring would make every stored TOTP secret undecryptable after a restart.
        var config = ValidProductionConfig();
        config.Remove("Auth:DataProtection:KeysPath");

        Assert.Contains(FamilySafety.Api.Modules.Identity.Tokens.AuthOptionsValidator.KeysPathMissingMessage, StartupFailure(config), StringComparison.Ordinal);
    }

    [Fact]
    public void Trusted_proxies_mode_without_entries_fails_startup()
    {
        var config = ValidProductionConfig();
        config["Network:ForwardedHeaders:Mode"] = "TrustedProxies";

        Assert.Contains(ForwardedHeadersSettingsValidator.NoTrustedProxiesMessage, StartupFailure(config), StringComparison.Ordinal);
    }

    [Fact]
    public void Wildcard_cors_origin_fails_startup()
    {
        var config = ValidProductionConfig();
        config["Auth:Cors:AllowedOrigins:0"] = "*";

        Assert.Contains("Auth:Cors:AllowedOrigins:0", StartupFailure(config), StringComparison.Ordinal);
    }

    [Fact]
    public void Sign_in_manager_is_not_resolvable()
    {
        // ADR-0001 H1: SignInManager would call a TwoFactorRememberMe cookie scheme this host does not have.
        using var factory = new ProductionFactory(ValidProductionConfig());
        _ = factory.CreateClient();
        using var scope = factory.Services.CreateScope();

        Assert.Null(scope.ServiceProvider.GetService<SignInManager<ParentUser>>());
    }

    private static string AllMessages(Exception ex)
    {
        var messages = new List<string>();
        for (var current = ex; current is not null; current = current.InnerException)
        {
            messages.Add(current.Message);
            if (current is AggregateException aggregate)
            {
                messages.AddRange(aggregate.InnerExceptions.Select(AllMessages));
            }
        }

        return string.Join(" | ", messages);
    }
}
