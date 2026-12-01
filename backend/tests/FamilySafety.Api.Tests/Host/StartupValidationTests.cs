using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Host;

/// <summary>Options are validated at startup (ValidateOnStart), so bad configuration never reaches a request.</summary>
public class StartupValidationTests
{
    [Fact]
    public void Missing_connection_string_fails_startup()
    {
        using var factory = new ApiFactory(connectionString: "");

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains("ConnectionStrings:Default is not configured.", AllMessages(ex), StringComparison.Ordinal);
    }

    [Fact]
    public void Include_error_detail_in_the_connection_string_fails_startup_outside_development()
    {
        using var factory = new ApiFactory(ApiFactory.UnreachableDatabase + ";Include Error Detail=true");

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        var messages = AllMessages(ex);
        Assert.Contains(DatabaseOptionsValidator.IncludeErrorDetailMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain("Password=unused", messages, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Invalid_rate_limit_configuration_fails_startup()
    {
        using var factory = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Register:PermitLimit"] = "0",
        });

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains("Auth:RateLimits:Register:PermitLimit must be at least 1.", AllMessages(ex), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31_000)]
    public void Row_lock_timeout_outside_1_ms_to_30_s_fails_startup(int milliseconds)
    {
        using var host = new ApiFactory(ApiFactory.UnreachableDatabase);
        using var factory = host.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromMilliseconds(milliseconds))));

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains(AccountAttemptOptions.InvalidTimeoutMessage, AllMessages(ex), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("15")] // binds as 15 days
    [InlineData("00:01:01")]
    [InlineData("-00:00:01")]
    public void Rotation_grace_period_outside_0_to_60_seconds_fails_startup(string value)
    {
        using var factory = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:Session:RotationGracePeriod"] = value,
        });

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains("Auth:Session:RotationGracePeriod must be between 00:00:00 and 00:01:00", AllMessages(ex), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("00:01:00")]
    public void Rotation_grace_period_bounds_start(string value)
    {
        using var factory = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Auth:Session:RotationGracePeriod"] = value,
        });

        using var client = factory.CreateClient();

        Assert.NotNull(client);
    }

    [Fact]
    public void Row_lock_timeout_default_is_two_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(2), new AccountAttemptOptions().RowLockTimeout);
    }

    internal static string AllMessages(Exception ex)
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
