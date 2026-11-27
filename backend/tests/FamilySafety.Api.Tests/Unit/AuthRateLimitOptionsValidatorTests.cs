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
