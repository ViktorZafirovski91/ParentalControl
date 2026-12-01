using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.RateLimiting;

/// <summary>Rate-limit policy names used by auth endpoints (ADR-0001 "Rate limiting").</summary>
public static class AuthRateLimitPolicies
{
    public const string Register = "auth-register";
    public const string Login = "auth-login";
    public const string Refresh = "auth-refresh";

    /// <summary><c>login/mfa</c>, <c>mfa/totp/setup</c>, <c>mfa/totp/confirm</c>, <c>mfa/recovery-codes/regenerate</c>.</summary>
    public const string Mfa = "auth-mfa";
}

public sealed class FixedWindowLimit
{
    public int PermitLimit { get; set; }

    public TimeSpan Window { get; set; }
}

public sealed class SlidingWindowLimit
{
    public int PermitLimit { get; set; }

    public TimeSpan Window { get; set; }

    public int SegmentsPerWindow { get; set; }
}

/// <summary>Bound from <c>Auth:RateLimits</c>. Defaults follow ADR-0001; tests lower or raise them.</summary>
public sealed class AuthRateLimitOptions
{
    public const string SectionPath = "Auth:RateLimits";

    public FixedWindowLimit Register { get; set; } = new() { PermitLimit = 5, Window = TimeSpan.FromHours(1) };

    public SlidingWindowLimit Login { get; set; } = new() { PermitLimit = 10, Window = TimeSpan.FromMinutes(1), SegmentsPerWindow = 6 };

    /// <summary>Shared by <c>token/refresh</c> and <c>logout</c> (ADR-0001: 30 / minute / partition).</summary>
    public FixedWindowLimit Refresh { get; set; } = new() { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) };

    /// <summary>ADR-0001: 10 / minute / partition; the per-challenge cap (5) and the account lockout sit behind it.</summary>
    public FixedWindowLimit Mfa { get; set; } = new() { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) };
}

/// <summary>Validates nested limits, which data annotations would not reach.</summary>
internal sealed class AuthRateLimitOptionsValidator : IValidateOptions<AuthRateLimitOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthRateLimitOptions options)
    {
        var failures = new List<string>();
        Check(nameof(options.Register), options.Register, failures);
        Check(nameof(options.Login), options.Login, failures);
        Check(nameof(options.Refresh), options.Refresh, failures);
        Check(nameof(options.Mfa), options.Mfa, failures);
        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private static void Check(string policy, FixedWindowLimit? limit, List<string> failures)
    {
        if (limit is null)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy} is required.");
            return;
        }

        CheckCommon(policy, limit.PermitLimit, limit.Window, failures);
    }

    private static void Check(string policy, SlidingWindowLimit? limit, List<string> failures)
    {
        if (limit is null)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy} is required.");
            return;
        }

        CheckCommon(policy, limit.PermitLimit, limit.Window, failures);
        if (limit.SegmentsPerWindow < 1)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy}:SegmentsPerWindow must be at least 1.");
        }
    }

    private static void CheckCommon(string policy, int permitLimit, TimeSpan window, List<string> failures)
    {
        if (permitLimit < 1)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy}:PermitLimit must be at least 1.");
        }

        if (window <= TimeSpan.Zero)
        {
            failures.Add($"{AuthRateLimitOptions.SectionPath}:{policy}:Window must be positive.");
        }
    }
}
