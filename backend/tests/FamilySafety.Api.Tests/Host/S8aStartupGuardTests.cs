using System.Net;
using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// S8a startup guards (ADR-0005 decisions 2 and 8): the Testing environment needs the test-host marker (G-testing-env),
/// <c>Include Error Detail</c> is refused in real hosts (L1), and outside Development/Testing the API sends HSTS
/// and accepts only exact <c>AllowedHosts</c> (L4). Every host here runs without a database.
/// </summary>
public class S8aStartupGuardTests
{
    private const string AllowedHost = "api.familysafety.test";

    private sealed class EnvFactory(
        string environment, Dictionary<string, string?> configuration, bool registerMarker = false, bool settableRemoteIp = false, bool throwingEndpoint = false)
        : WebApplicationFactory<Program>
    {
        public CapturingLoggerProvider Logs { get; } = new();

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment(environment);
            builder.ConfigureAppConfiguration((_, config) =>
            {
                // Development loads the developer's user-secrets; drop them so the test is hermetic.
                foreach (var source in config.Sources.OfType<JsonConfigurationSource>()
                             .Where(s => string.Equals(s.Path, "secrets.json", StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    config.Sources.Remove(source);
                }

                config.AddInMemoryCollection(configuration);
            });
            builder.ConfigureLogging(logging => logging.AddProvider(Logs));
            if (registerMarker)
            {
                builder.ConfigureTestServices(services => services.AddSingleton(new TestHostMarker()));
            }

            if (throwingEndpoint)
            {
                builder.ConfigureTestServices(services =>
                    services.AddSingleton<IAuthorizationMiddlewareResultHandler, ThrowingAuthorizationResultHandler>());
            }

            if (settableRemoteIp)
            {
                // Lets a request claim a socket peer (the trusted proxy) without registering the marker.
                builder.ConfigureServices(services => services.AddTransient<IStartupFilter, TestRemoteIpStartupFilter>());
            }
        }

        public HttpClient ClientFor(string host, string scheme = "https") => CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri($"{scheme}://{host}"),
            AllowAutoRedirect = false,
        });
    }

    /// <summary>Throws from inside the authorization middleware, so the exception handler and HSTS are both upstream.</summary>
    private sealed class ThrowingAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
    {
        public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult) =>
            context.Request.Path == "/boom" ? throw new InvalidOperationException("forced") : next(context);
    }

    /// <summary>A complete configuration for a real (non-test) host; each test overrides one item.</summary>
    private static Dictionary<string, string?> RealHostConfig() => new()
    {
        ["ConnectionStrings:Default"] = ApiFactory.UnreachableDatabase,
        ["Auth:Jwt:SigningKeys:0:KeyId"] = "prod-1",
        ["Auth:Jwt:SigningKeys:0:Secret"] = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(48)),
        ["Auth:Jwt:SigningKeys:0:Active"] = "true",
        ["Network:ForwardedHeaders:Mode"] = "Direct",
        ["Auth:DataProtection:KeysPath"] = TestDataProtectionKeys.Directory,
        ["AllowedHosts"] = AllowedHost,
    };

    private const string TrustedProxy = "10.0.0.5";

    /// <summary>Behind one TLS-terminating proxy at <see cref="TrustedProxy"/>, with a settable socket peer.</summary>
    private static EnvFactory BehindTrustedProxy()
    {
        var config = With(RealHostConfig(), "Network:ForwardedHeaders:Mode", "TrustedProxies");
        config["Network:ForwardedHeaders:KnownProxies:0"] = TrustedProxy;
        return new EnvFactory("Production", config, settableRemoteIp: true);
    }

    private static async Task<HttpResponseMessage> GetHealthOverHttpAsync(
        EnvFactory factory, string host, string remoteIp, params (string Name, string Value)[] headers)
    {
        using var client = factory.ClientFor(host, "http");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/health");
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, remoteIp);
        foreach (var (name, value) in headers)
        {
            request.Headers.Add(name, value);
        }

        return await client.SendAsync(request);
    }

    private static Dictionary<string, string?> With(Dictionary<string, string?> config, string key, string? value)
    {
        config[key] = value;
        return config;
    }

    private static string StartupFailure(EnvFactory factory)
    {
        using (factory)
        {
            var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
            return AllMessages(ex);
        }
    }

    private static async Task<HttpResponseMessage> GetAsync(EnvFactory factory, string path)
    {
        using var client = factory.ClientFor(AllowedHost);
        return await client.GetAsync(path);
    }

    private static async Task<HttpResponseMessage> GetHealthAsync(EnvFactory factory, string host = AllowedHost)
    {
        using var client = factory.ClientFor(host);
        return await client.GetAsync("/health");
    }

    // ---- G-testing-env -------------------------------------------------------------------------------------

    [Theory]
    [InlineData("Testing")]
    [InlineData("testing")]
    [InlineData("TESTING")]
    public void Testing_environment_without_the_marker_refuses_to_start(string environment)
    {
        // The test factory's own configuration (public test keys, no proxy mode): exactly what a misconfigured
        // production host started with ASPNETCORE_ENVIRONMENT=Testing would look like.
        var messages = StartupFailure(new EnvFactory(environment, ApiFactory.TestConfiguration(ApiFactory.UnreachableDatabase)));

        Assert.Contains(EnvironmentGuard.ReservedEnvironmentMessage, messages, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Testing_environment_with_the_marker_starts_control_case()
    {
        await using var factory = new EnvFactory("Testing", ApiFactory.TestConfiguration(ApiFactory.UnreachableDatabase), registerMarker: true);

        using var response = await GetHealthAsync(factory, "localhost");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Api_factory_starts_in_the_testing_environment()
    {
        await using var factory = new NoDatabaseApiFactory();
        using var client = factory.CreateApiClient();

        using var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Development")]
    public async Task Other_environments_start_without_the_marker(string environment)
    {
        await using var factory = new EnvFactory(environment, RealHostConfig());

        using var response = await GetHealthAsync(factory);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---- L1 ------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void Include_error_detail_with_spaces_fails_startup_in_real_hosts_without_echoing_the_connection_string(string environment)
    {
        var config = With(RealHostConfig(), "ConnectionStrings:Default", ApiFactory.UnreachableDatabase + ";Include Error Detail=true");

        var messages = StartupFailure(new EnvFactory(environment, config));

        Assert.Contains(DatabaseOptionsValidator.IncludeErrorDetailMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain("Password=unused", messages, StringComparison.OrdinalIgnoreCase);
    }

    // ---- S8b security gate L-2: Support:OperatorIds only in Development/Testing ------------------------------

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void Support_operator_ids_fail_startup_in_real_hosts_without_echoing_the_id(string environment)
    {
        var config = With(RealHostConfig(), "Support:OperatorIds:0", "op_prodguard01");

        var messages = StartupFailure(new EnvFactory(environment, config));

        Assert.Contains(SupportEnvironmentGuard.OperatorIdsOutsideDevelopmentMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain("op_prodguard01", messages, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Support_operator_ids_are_allowed_in_development_control_case()
    {
        await using var factory = new EnvFactory("Development", With(RealHostConfig(), "Support:OperatorIds:0", "op_prodguard01"));

        using var response = await GetHealthAsync(factory);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---- L4: HSTS ------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public async Task Hsts_header_uses_the_defaults_outside_development_and_testing(string environment)
    {
        await using var factory = new EnvFactory(environment, RealHostConfig());

        using var response = await GetHealthAsync(factory);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.TryGetValues(HeaderNames.StrictTransportSecurity, out var values));
        Assert.Equal("max-age=31536000", Assert.Single(values)); // 365 days, no includeSubDomains, no preload
        Assert.DoesNotContain(factory.Logs.Records, r => r.EventId.Id == 100);
    }

    [Fact]
    public async Task Hsts_header_is_absent_for_a_plain_http_request_in_production()
    {
        await using var factory = new EnvFactory("Production", RealHostConfig());
        using var client = factory.ClientFor(AllowedHost, "http");

        using var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.StrictTransportSecurity));
    }

    [Fact]
    public async Task Hsts_header_is_sent_for_https_forwarded_by_the_trusted_proxy_and_not_for_a_spoofing_client()
    {
        await using var factory = BehindTrustedProxy();

        using var viaProxy = await GetHealthOverHttpAsync(factory, AllowedHost, TrustedProxy, ("X-Forwarded-Proto", "https"));
        using var spoofed = await GetHealthOverHttpAsync(factory, AllowedHost, "203.0.113.10", ("X-Forwarded-Proto", "https"));

        Assert.Equal(HttpStatusCode.OK, viaProxy.StatusCode);
        Assert.Equal("max-age=31536000", Assert.Single(viaProxy.Headers.GetValues(HeaderNames.StrictTransportSecurity)));
        Assert.Equal(HttpStatusCode.OK, spoofed.StatusCode);
        Assert.False(spoofed.Headers.Contains(HeaderNames.StrictTransportSecurity));
    }

    [Fact]
    public async Task Forwarded_host_is_not_trusted_so_it_cannot_turn_hsts_off_with_a_loopback_name()
    {
        // M13: if X-Forwarded-Host were honoured, the framework would see "localhost" and skip HSTS.
        await using var factory = BehindTrustedProxy();

        using var response = await GetHealthOverHttpAsync(
            factory, AllowedHost, TrustedProxy, ("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "localhost"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("max-age=31536000", Assert.Single(response.Headers.GetValues(HeaderNames.StrictTransportSecurity)));
    }

    [Fact]
    public async Task A_forced_500_over_https_in_production_carries_no_hsts_header_which_is_accepted()
    {
        // Actual behaviour, accepted: the exception handler clears response headers, so the error response has no
        // HSTS. Browsers keep the policy learnt from earlier successful responses.
        await using var factory = new EnvFactory("Production", RealHostConfig(), throwingEndpoint: true);

        using var response = await GetAsync(factory, "/boom");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.StrictTransportSecurity));
    }

    [Fact]
    public async Task Hsts_header_is_absent_in_development()
    {
        await using var factory = new EnvFactory("Development", RealHostConfig());

        using var response = await GetHealthAsync(factory);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.StrictTransportSecurity));
    }

    [Fact]
    public async Task Hsts_header_is_absent_in_the_testing_host_for_a_non_loopback_host()
    {
        await using var factory = new NoDatabaseApiFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri($"https://{AllowedHost}") });

        using var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains(HeaderNames.StrictTransportSecurity));
    }

    [Fact]
    public async Task Configured_hsts_values_are_applied_and_a_short_max_age_logs_a_warning()
    {
        var config = RealHostConfig();
        config["Http:Hsts:MaxAge"] = "30.00:00:00";
        config["Http:Hsts:IncludeSubDomains"] = "true";
        await using var factory = new EnvFactory("Production", config);

        using var response = await GetHealthAsync(factory);

        Assert.Equal("max-age=2592000; includeSubDomains", Assert.Single(response.Headers.GetValues(HeaderNames.StrictTransportSecurity)));
        var warning = Assert.Single(factory.Logs.Records, r => r.EventId.Id == 100);
        Assert.Equal(LogLevel.Warning, warning.Level);
    }

    [Theory]
    [InlineData("23:59:59", null, null, HstsSettingsValidator.MaxAgeTooShortMessage)]
    [InlineData("00:00:00", null, null, HstsSettingsValidator.MaxAgeTooShortMessage)]
    [InlineData("365.00:00:00", "false", "true", HstsSettingsValidator.PreloadRequirementsMessage)]
    [InlineData("180.00:00:00", "true", "true", HstsSettingsValidator.PreloadRequirementsMessage)]
    public void Invalid_hsts_settings_fail_startup(string maxAge, string? includeSubDomains, string? preload, string expected)
    {
        var config = RealHostConfig();
        config["Http:Hsts:MaxAge"] = maxAge;
        config["Http:Hsts:IncludeSubDomains"] = includeSubDomains;
        config["Http:Hsts:Preload"] = preload;

        Assert.Contains(expected, StartupFailure(new EnvFactory("Production", config)), StringComparison.Ordinal);
    }

    // ---- L4: AllowedHosts ----------------------------------------------------------------------------------

    [Theory]
    [InlineData("Production", "*")]
    [InlineData("Staging", "*")]
    [InlineData("Production", "")]   // the framework falls back to "*" for an empty value
    [InlineData("Production", ";")]
    [InlineData("Production", "api.familysafety.test;*")]
    public void Wildcard_or_empty_allowed_hosts_fail_startup(string environment, string allowedHosts)
    {
        var messages = StartupFailure(new EnvFactory(environment, With(RealHostConfig(), "AllowedHosts", allowedHosts)));

        Assert.Contains(AllowedHostsValidator.WildcardMessage, messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_allowed_hosts_falls_back_to_the_committed_wildcard_and_fails_startup()
    {
        var config = RealHostConfig();
        config.Remove("AllowedHosts"); // only appsettings.Development.json carries "*"

        Assert.Contains(AllowedHostsValidator.WildcardMessage, StartupFailure(new EnvFactory("Production", config)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("*.familysafety.test", 0)]
    [InlineData("api.familysafety.test;*.evil-host.test", 1)]
    public void Wildcard_entries_fail_startup_by_index_without_echoing_host_names(string allowedHosts, int index)
    {
        var messages = StartupFailure(new EnvFactory("Production", With(RealHostConfig(), "AllowedHosts", allowedHosts)));

        Assert.Contains($"AllowedHosts entry {index} contains a wildcard", messages, StringComparison.Ordinal);
        Assert.DoesNotContain("familysafety.test", messages, StringComparison.Ordinal);
        Assert.DoesNotContain("evil-host", messages, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unlisted_host_gets_400_and_listed_host_gets_200()
    {
        await using var factory = new EnvFactory("Production", With(RealHostConfig(), "AllowedHosts", $"{AllowedHost};admin.familysafety.test"));

        using var unlisted = await GetHealthAsync(factory, "attacker.example.test");
        using var listed = await GetHealthAsync(factory, AllowedHost);
        using var second = await GetHealthAsync(factory, "admin.familysafety.test");

        Assert.Equal(HttpStatusCode.BadRequest, unlisted.StatusCode);
        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
    }

    [Fact]
    public async Task Forwarded_host_from_the_trusted_proxy_cannot_get_an_unlisted_host_past_allowed_hosts()
    {
        // X-Forwarded-Host is deliberately not in ForwardedHeaders, and host filtering runs before them anyway.
        await using var factory = BehindTrustedProxy();

        using var forged = await GetHealthOverHttpAsync(
            factory, "attacker.example.test", TrustedProxy, ("X-Forwarded-Host", AllowedHost), ("X-Forwarded-Proto", "https"));
        using var control = await GetHealthOverHttpAsync(
            factory, AllowedHost, TrustedProxy, ("X-Forwarded-Host", AllowedHost), ("X-Forwarded-Proto", "https"));

        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(HttpStatusCode.OK, control.StatusCode);
    }

    [Theory]
    [InlineData("Production", StatusCodes.Status400BadRequest)]
    [InlineData("Development", StatusCodes.Status200OK)] // control: the framework default admits an empty Host
    public async Task Requests_without_a_host_header_are_refused_outside_development_and_testing(string environment, int expected)
    {
        await using var factory = new EnvFactory(environment, RealHostConfig());
        _ = factory.CreateClient(); // start the host

        var context = await factory.Server.SendAsync(c =>
        {
            c.Request.Method = HttpMethods.Get;
            c.Request.Scheme = "https";
            c.Request.Path = "/health";
            c.Request.Host = new HostString(string.Empty);
        });

        Assert.Equal(expected, context.Response.StatusCode);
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
