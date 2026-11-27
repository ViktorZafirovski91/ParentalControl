using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Tests.Infrastructure;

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
