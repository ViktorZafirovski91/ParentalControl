using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Infrastructure.Hosting;

public static class HostEnvironments
{
    /// <summary>Reserved for the test host: admits the public test signing keys and relaxed startup guards.</summary>
    public const string Testing = "Testing";

    /// <summary>Development and Testing are the only environments where production-only guards are relaxed.</summary>
    public static bool IsDevelopmentOrTesting(this IHostEnvironment environment) =>
        environment.IsDevelopment() || environment.IsEnvironment(Testing);
}

/// <summary>Carries no settings; it exists so the guard runs through the same <c>ValidateOnStart</c> path as every other startup guard.</summary>
public sealed class EnvironmentGuardOptions;

/// <summary>
/// G-testing-env (ADR-0005 decision 2): the <c>Testing</c> environment relaxes key and proxy checks, so a host
/// started with <c>ASPNETCORE_ENVIRONMENT=Testing</c> outside the test factory would accept forged tokens. The
/// environment is honoured only when the test factory has registered a <see cref="TestHostMarker"/>. Other
/// environments ignore the marker.
/// </summary>
internal sealed class EnvironmentGuard(IHostEnvironment environment, IEnumerable<TestHostMarker> markers)
    : IValidateOptions<EnvironmentGuardOptions>
{
    public const string ReservedEnvironmentMessage =
        "The 'Testing' environment is reserved for the test host and cannot be used to run the API.";

    public ValidateOptionsResult Validate(string? name, EnvironmentGuardOptions options) =>
        environment.IsEnvironment(HostEnvironments.Testing) && !markers.Any()
            ? ValidateOptionsResult.Fail(ReservedEnvironmentMessage)
            : ValidateOptionsResult.Success;
}

public static class EnvironmentGuardSetup
{
    public static IServiceCollection AddEnvironmentGuard(this IServiceCollection services)
    {
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<EnvironmentGuardOptions>, EnvironmentGuard>());
        services.AddOptions<EnvironmentGuardOptions>().ValidateOnStart();
        return services;
    }
}
