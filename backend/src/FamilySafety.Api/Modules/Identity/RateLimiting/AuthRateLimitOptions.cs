using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.RateLimiting;

/// <summary>Rate-limit policy names used by auth endpoints (ADR-0001 "Rate limiting").</summary>
public static class AuthRateLimitPolicies
{
    public const string Register = "auth-register";
}

public sealed class FixedWindowLimit
{
    public int PermitLimit { get; set; }

    public TimeSpan Window { get; set; }
}

/// <summary>Bound from <c>Auth:RateLimits</c>. Defaults follow ADR-0001; tests lower or raise them.</summary>
public sealed class AuthRateLimitOptions
{
    public const string SectionPath = "Auth:RateLimits";

    public FixedWindowLimit Register { get; set; } = new() { PermitLimit = 5, Window = TimeSpan.FromHours(1) };
}

/// <summary>Validates nested limits, which data annotations would not reach.</summary>
internal sealed class AuthRateLimitOptionsValidator : IValidateOptions<AuthRateLimitOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthRateLimitOptions options)
    {
        var failures = new List<string>();
        Check(nameof(options.Register), options.Register, failures);
        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private static void Check(string policy, FixedWindowLimit? limit, List<string> failures)
    {
        if (limit is null)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy} is required.");
            return;
        }

        if (limit.PermitLimit < 1)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy}:PermitLimit must be at least 1.");
        }

        if (limit.Window <= TimeSpan.Zero)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy}:Window must be positive.");
        }
    }
}
