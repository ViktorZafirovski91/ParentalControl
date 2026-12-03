using System.Net;
using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Infrastructure.Options;
using Microsoft.AspNetCore.HttpOverrides;
using IPNetwork = System.Net.IPNetwork;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Infrastructure.Network;

public enum ForwardedHeadersMode
{
    /// <summary>No proxy: every forwarded header is ignored and the socket peer is the client.</summary>
    Direct,

    /// <summary>Behind listed proxies: X-Forwarded-For/-Proto are honoured only from those addresses.</summary>
    TrustedProxies,
}

/// <summary>Bound from <c>Network:ForwardedHeaders</c> (ADR-0001 M1).</summary>
public sealed class ForwardedHeadersSettings
{
    public const string SectionPath = "Network:ForwardedHeaders";

    /// <summary>Must be set explicitly outside Development/Testing; there it defaults to <see cref="ForwardedHeadersMode.Direct"/>.</summary>
    public ForwardedHeadersMode? Mode { get; set; }

    /// <summary>Proxy IP addresses whose forwarded headers are trusted.</summary>
    public List<string> KnownProxies { get; set; } = [];

    /// <summary>Proxy networks in CIDR notation whose forwarded headers are trusted.</summary>
    public List<string> KnownNetworks { get; set; } = [];

    public ForwardedHeadersMode EffectiveMode => Mode ?? ForwardedHeadersMode.Direct;
}

/// <summary>
/// Hard deployment gate: no environment except Development/Testing starts without an explicit mode, and
/// <c>TrustedProxies</c> needs at least one valid entry. Messages name entries by index and never echo addresses.
/// </summary>
public sealed class ForwardedHeadersSettingsValidator(IHostEnvironment environment) : IValidateOptions<ForwardedHeadersSettings>
{
    public const string ModeMissingMessage =
        "Network:ForwardedHeaders:Mode must be set explicitly (Direct or TrustedProxies) outside Development/Testing.";

    public const string NoTrustedProxiesMessage =
        "Network:ForwardedHeaders:Mode is TrustedProxies but no KnownProxies or KnownNetworks are configured.";

    public const string EntriesWithDirectMessage =
        "Network:ForwardedHeaders:KnownProxies/KnownNetworks are set but Mode is Direct; set Mode to TrustedProxies or remove them.";

    public ValidateOptionsResult Validate(string? name, ForwardedHeadersSettings settings)
    {
        var failures = new List<string>();
        if (settings.Mode is null && !environment.IsDevelopmentOrTesting())
        {
            failures.Add(ModeMissingMessage);
        }

        for (var i = 0; i < settings.KnownProxies.Count; i++)
        {
            if (!IPAddress.TryParse(settings.KnownProxies[i], out _))
            {
                failures.Add($"{ForwardedHeadersSettings.SectionPath}:KnownProxies:{i} is not a valid IP address.");
            }
        }

        for (var i = 0; i < settings.KnownNetworks.Count; i++)
        {
            if (!IPNetwork.TryParse(settings.KnownNetworks[i], out _))
            {
                failures.Add($"{ForwardedHeadersSettings.SectionPath}:KnownNetworks:{i} is not a valid CIDR network.");
            }
        }

        var hasEntries = settings.KnownProxies.Count + settings.KnownNetworks.Count > 0;
        if (settings.EffectiveMode == ForwardedHeadersMode.TrustedProxies && !hasEntries)
        {
            failures.Add(NoTrustedProxiesMessage);
        }

        if (settings.EffectiveMode == ForwardedHeadersMode.Direct && hasEntries)
        {
            failures.Add(EntriesWithDirectMessage);
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

public static class ForwardedHeadersSetup
{
    public static IServiceCollection AddForwardedHeadersSettings(this IServiceCollection services)
    {
        services.AddValidatedOptions<ForwardedHeadersSettings, ForwardedHeadersSettingsValidator>(ForwardedHeadersSettings.SectionPath);
        return services;
    }

    /// <summary>
    /// Must be the first middleware. In <c>TrustedProxies</c> mode: X-Forwarded-For and X-Forwarded-Proto, one
    /// hop (<c>ForwardLimit = 1</c>, so only the right-most entry, written by our proxy, is used), and the
    /// framework's default loopback trust is cleared so only configured entries are trusted.
    /// </summary>
    public static IApplicationBuilder UseConfiguredForwardedHeaders(this IApplicationBuilder app)
    {
        var settings = app.ApplicationServices.GetRequiredService<IOptions<ForwardedHeadersSettings>>().Value;
        if (settings.EffectiveMode == ForwardedHeadersMode.Direct)
        {
            return app;
        }

        return app.UseForwardedHeaders(BuildOptions(settings));
    }

    /// <summary>
    /// X-Forwarded-Host must stay untrusted: the host filter runs on the original Host, and trusting the header
    /// would let the proxy-supplied value drive HSTS and URL generation. If it is ever needed,
    /// <see cref="ForwardedHeadersOptions.AllowedHosts"/> must be set to the same exact list as AllowedHosts.
    /// </summary>
    internal static ForwardedHeadersOptions BuildOptions(ForwardedHeadersSettings settings)
    {
        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = 1,
        };
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();
        foreach (var proxy in settings.KnownProxies)
        {
            options.KnownProxies.Add(IPAddress.Parse(proxy));
        }

        foreach (var network in settings.KnownNetworks)
        {
            options.KnownIPNetworks.Add(IPNetwork.Parse(network));
        }

        return options;
    }
}
