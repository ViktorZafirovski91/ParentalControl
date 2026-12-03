using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Infrastructure.Options;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.AspNetCore.HttpsPolicy;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Infrastructure.Http;

/// <summary>Bound from <c>Http:Hsts</c> (ADR-0005 decision 8, L4). Applied outside Development and Testing only.</summary>
public sealed class HstsSettings
{
    public const string SectionPath = "Http:Hsts";

    public static readonly TimeSpan MinimumMaxAge = TimeSpan.FromDays(1);

    /// <summary>Below this the header still goes out, but a warning is logged at startup.</summary>
    public static readonly TimeSpan RecommendedMinimumMaxAge = TimeSpan.FromDays(180);

    /// <summary>The browser preload list requires at least one year.</summary>
    public static readonly TimeSpan PreloadMinimumMaxAge = TimeSpan.FromDays(365);

    public TimeSpan MaxAge { get; set; } = TimeSpan.FromDays(365);

    /// <summary>Off by default: the production host topology is not settled (ADR-0005 open question 2).</summary>
    public bool IncludeSubDomains { get; set; }

    public bool Preload { get; set; }
}

public sealed class HstsSettingsValidator : IValidateOptions<HstsSettings>
{
    public const string MaxAgeTooShortMessage = "Http:Hsts:MaxAge must be at least 1 day.";

    public const string PreloadRequirementsMessage =
        "Http:Hsts:Preload requires Http:Hsts:IncludeSubDomains=true and Http:Hsts:MaxAge of at least 365 days.";

    public ValidateOptionsResult Validate(string? name, HstsSettings settings)
    {
        var failures = new List<string>();
        if (settings.MaxAge < HstsSettings.MinimumMaxAge)
        {
            failures.Add(MaxAgeTooShortMessage);
        }

        // Preloading is effectively irreversible for months; refuse a header the preload list would reject anyway.
        if (settings.Preload && (!settings.IncludeSubDomains || settings.MaxAge < HstsSettings.PreloadMinimumMaxAge))
        {
            failures.Add(PreloadRequirementsMessage);
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

/// <summary>
/// L4 (ADR-0005 decision 8): outside Development and Testing the host filter must list exact host names. The
/// framework falls back to <c>*</c> when <c>AllowedHosts</c> is empty, so an empty value fails here too. Messages
/// name entries by index and never echo host names.
/// </summary>
public sealed class AllowedHostsValidator(IHostEnvironment environment) : IValidateOptions<HostFilteringOptions>
{
    public const string WildcardMessage =
        "AllowedHosts must list exact host names outside Development/Testing; it is empty or '*'.";

    public ValidateOptionsResult Validate(string? name, HostFilteringOptions options)
    {
        if (environment.IsDevelopmentOrTesting())
        {
            return ValidateOptionsResult.Success;
        }

        var hosts = options.AllowedHosts ?? [];
        var failures = new List<string>();
        if (hosts.Count == 0 || hosts.All(string.IsNullOrWhiteSpace) || hosts.Any(h => h?.Trim() == "*"))
        {
            failures.Add(WildcardMessage);
        }

        for (var i = 0; i < hosts.Count; i++)
        {
            var host = hosts[i];
            if (host is null)
            {
                failures.Add($"AllowedHosts entry {i} is null.");
                continue;
            }

            if (host.Trim() == "*")
            {
                continue; // already reported by the wildcard message above
            }

            if (host.Length > 0 && host.Trim().Length != host.Length)
            {
                failures.Add($"AllowedHosts entry {i} has leading or trailing whitespace; list exact host names.");
            }

            if (host.Trim() != "*" && host.Contains('*', StringComparison.Ordinal))
            {
                failures.Add($"AllowedHosts entry {i} contains a wildcard; list exact host names outside Development/Testing.");
            }
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

public static partial class TransportSecuritySetup
{
    public static IServiceCollection AddTransportSecurity(this IServiceCollection services)
    {
        services.AddValidatedOptions<HstsSettings, HstsSettingsValidator>(HstsSettings.SectionPath);
        services.AddOptions<HstsOptions>()
            .Configure<IOptions<HstsSettings>>((hsts, settings) =>
            {
                hsts.MaxAge = settings.Value.MaxAge;
                hsts.IncludeSubDomains = settings.Value.IncludeSubDomains;
                hsts.Preload = settings.Value.Preload;
            });

        // The framework binds AllowedHosts itself (WebHost defaults); we only validate the effective value and,
        // outside Development/Testing, refuse requests with no Host header so the list cannot be bypassed.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<HostFilteringOptions>, AllowedHostsValidator>());
        services.AddOptions<HostFilteringOptions>()
            .PostConfigure<IHostEnvironment>((filtering, environment) =>
            {
                if (!environment.IsDevelopmentOrTesting())
                {
                    filtering.AllowEmptyHosts = false;
                }
            })
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// HSTS outside Development and Testing. Register after the forwarded-headers middleware (so a TLS-terminating
    /// proxy's <c>X-Forwarded-Proto</c> counts) and before HTTPS redirection. The framework never sends the header
    /// over plain HTTP or to localhost/loopback hosts.
    /// </summary>
    public static IApplicationBuilder UseConfiguredHsts(this WebApplication app)
    {
        if (app.Environment.IsDevelopmentOrTesting())
        {
            return app;
        }

        var settings = app.Services.GetRequiredService<IOptions<HstsSettings>>().Value;
        if (settings.MaxAge < HstsSettings.RecommendedMinimumMaxAge)
        {
            HstsMaxAgeShort(app.Logger, (int)settings.MaxAge.TotalDays);
        }

        return app.UseHsts();
    }

    // Infrastructure EventId range: 1–999.
    [LoggerMessage(EventId = 100, EventName = "HstsMaxAgeShort", Level = LogLevel.Warning,
        Message = "Http:Hsts:MaxAge is {MaxAgeDays} days; at least 180 days is recommended for production.")]
    private static partial void HstsMaxAgeShort(ILogger logger, int maxAgeDays);
}
