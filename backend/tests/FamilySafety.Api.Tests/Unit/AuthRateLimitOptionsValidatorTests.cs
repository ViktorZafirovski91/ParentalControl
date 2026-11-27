using FamilySafety.Api.Modules.Identity.RateLimiting;

namespace FamilySafety.Api.Tests.Unit;

public class AuthRateLimitOptionsValidatorTests
{
    private readonly AuthRateLimitOptionsValidator _validator = new();

    [Fact]
    public void Defaults_follow_ADR_0001_and_are_valid()
    {
        var options = new AuthRateLimitOptions();

        Assert.Equal(5, options.Register.PermitLimit);
        Assert.Equal(TimeSpan.FromHours(1), options.Register.Window);
        Assert.True(_validator.Validate(null, options).Succeeded);
    }

    [Fact]
    public void Login_defaults_are_10_per_minute_sliding()
    {
        var options = new AuthRateLimitOptions();

        Assert.Equal(10, options.Login.PermitLimit);
        Assert.Equal(TimeSpan.FromMinutes(1), options.Login.Window);
        Assert.True(options.Login.SegmentsPerWindow >= 1);
    }

    [Theory]
    [InlineData(0, 60, 6)]
    [InlineData(10, 0, 6)]
    [InlineData(10, 60, 0)]
    public void Rejects_invalid_login_limits(int permitLimit, int windowSeconds, int segments)
    {
        var options = new AuthRateLimitOptions
        {
            Login = new SlidingWindowLimit { PermitLimit = permitLimit, Window = TimeSpan.FromSeconds(windowSeconds), SegmentsPerWindow = segments },
        };

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains("Auth:RateLimits:Login", result.FailureMessage, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, 60)]
    [InlineData(5, 0)]
    [InlineData(-1, -1)]
    public void Rejects_non_positive_limits(int permitLimit, int windowSeconds)
    {
        var options = new AuthRateLimitOptions
        {
            Register = new FixedWindowLimit { PermitLimit = permitLimit, Window = TimeSpan.FromSeconds(windowSeconds) },
        };

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains("Auth:RateLimits:Register", result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_missing_policy()
    {
        var result = _validator.Validate(null, new AuthRateLimitOptions { Register = null! });

        Assert.True(result.Failed);
    }
}
