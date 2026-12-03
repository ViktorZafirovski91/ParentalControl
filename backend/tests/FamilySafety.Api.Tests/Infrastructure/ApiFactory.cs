using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Modules.Identity.Endpoints;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Test host for the API (ADR-0003). Runs in the "Testing" environment, so appsettings.Development.json and
/// the developer database are never used, and exception details are hidden exactly as in production.
/// All log output is captured for the logging-safety assertions. Every client sends the CSRF header by default.
/// </summary>
public class ApiFactory(string connectionString, IReadOnlyDictionary<string, string?>? configuration = null)
    : WebApplicationFactory<Program>
{
    /// <summary>Connection string for host tests that must never reach a database (port 1 refuses connections).</summary>
    public const string UnreachableDatabase = "Host=127.0.0.1;Port=1;Database=unused;Username=unused;Password=unused;Timeout=1";

    public const string AllowedOrigin = "https://dashboard.test";

    public CapturingLoggerProvider Logs { get; } = new();

    public HttpClient CreateApiClient() => CreateClient(new WebApplicationFactoryClientOptions
    {
        // https so Secure cookies round-trip through the client's cookie handling (ADR-0003).
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
    });

    /// <summary>A client that does not send <c>X-Requested-With</c> (CSRF tests) and keeps no cookies.</summary>
    public HttpClient CreateClientWithoutCsrfHeader()
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });
        client.DefaultRequestHeaders.Remove(CsrfProtection.HeaderName);
        return client;
    }

    /// <summary>Base configuration every test host shares. Tests overlay their own values on top.</summary>
    public static Dictionary<string, string?> TestConfiguration(string connectionString) => new()
    {
        ["ConnectionStrings:Default"] = connectionString,
        ["Auth:Jwt:SigningKeys:0:KeyId"] = TestSigningKeys.PrimaryKeyId,
        ["Auth:Jwt:SigningKeys:0:Secret"] = TestSigningKeys.PrimarySecret,
        ["Auth:Jwt:SigningKeys:0:Active"] = "true",
        ["Auth:Cors:AllowedOrigins:0"] = AllowedOrigin,
        // Generous by default; the rate-limit tests use their own host with low limits.
        ["Auth:RateLimits:Register:PermitLimit"] = "100000",
        ["Auth:RateLimits:Register:Window"] = "01:00:00",
        ["Auth:RateLimits:Login:PermitLimit"] = "100000",
        ["Auth:RateLimits:Login:Window"] = "00:01:00",
        ["Auth:RateLimits:Login:SegmentsPerWindow"] = "6",
        ["Auth:RateLimits:Refresh:PermitLimit"] = "100000",
        ["Auth:RateLimits:Refresh:Window"] = "00:01:00",
        ["Auth:RateLimits:Mfa:PermitLimit"] = "100000",
        ["Auth:RateLimits:Mfa:Window"] = "00:01:00",
        ["Auth:DataProtection:KeysPath"] = TestDataProtectionKeys.Directory,
        ["Logging:LogLevel:Default"] = "Debug",
        ["Logging:LogLevel:Microsoft"] = "Debug",
        ["Logging:LogLevel:Microsoft.AspNetCore"] = "Debug",
    };

    protected override void ConfigureClient(HttpClient client)
    {
        base.ConfigureClient(client);
        client.DefaultRequestHeaders.Add(CsrfProtection.HeaderName, CsrfProtection.HeaderValue);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(TestConfiguration(connectionString));
            if (configuration is not null)
            {
                config.AddInMemoryCollection(configuration);
            }
        });
        builder.ConfigureLogging(logging => logging.AddProvider(Logs));
        builder.ConfigureServices(services =>
        {
            services.AddTransient<IStartupFilter, TestRemoteIpStartupFilter>();
            services.AddTransient<IStartupFilter, MfaProbeStartupFilter>();
        });

        // G-testing-env (ADR-0005): without this marker the API refuses to start in the Testing environment.
        builder.ConfigureTestServices(services => services.AddSingleton(new TestHostMarker()));
    }
}

/// <summary>Parameterless host for class fixtures whose tests must never reach a database.</summary>
public sealed class NoDatabaseApiFactory() : ApiFactory(UnreachableDatabase);
