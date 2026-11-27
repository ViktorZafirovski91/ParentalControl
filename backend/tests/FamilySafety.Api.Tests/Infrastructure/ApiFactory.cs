using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Test host for the API (ADR-0003). Runs in the "Testing" environment, so appsettings.Development.json and
/// the developer database are never used, and exception details are hidden exactly as in production.
/// All log output is captured for the logging-safety assertions.
/// </summary>
public class ApiFactory(string connectionString, IReadOnlyDictionary<string, string?>? configuration = null)
    : WebApplicationFactory<Program>
{
    /// <summary>Connection string for host tests that must never reach a database (port 1 refuses connections).</summary>
    public const string UnreachableDatabase = "Host=127.0.0.1;Port=1;Database=unused;Username=unused;Password=unused;Timeout=1";

    public CapturingLoggerProvider Logs { get; } = new();

    public HttpClient CreateApiClient() => CreateClient(new WebApplicationFactoryClientOptions
    {
        // https so Secure cookies round-trip once refresh cookies exist (ADR-0003).
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
    });

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = connectionString,
                // Generous by default; the rate-limit tests use their own host with low limits.
                ["Auth:RateLimits:Register:PermitLimit"] = "100000",
                ["Auth:RateLimits:Register:Window"] = "01:00:00",
                ["Logging:LogLevel:Default"] = "Debug",
                ["Logging:LogLevel:Microsoft"] = "Debug",
                ["Logging:LogLevel:Microsoft.AspNetCore"] = "Debug",
            });
            if (configuration is not null)
            {
                config.AddInMemoryCollection(configuration);
            }
        });
        builder.ConfigureLogging(logging => logging.AddProvider(Logs));
        builder.ConfigureServices(services => services.AddTransient<IStartupFilter, TestRemoteIpStartupFilter>());
    }
}

/// <summary>Parameterless host for class fixtures whose tests must never reach a database.</summary>
public sealed class NoDatabaseApiFactory() : ApiFactory(UnreachableDatabase);
