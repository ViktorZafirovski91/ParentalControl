using FamilySafety.Api.Infrastructure.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;

namespace FamilySafety.Api.Tests.Unit;

public class DatabaseOptionsValidatorTests
{
    private const string Base = "Host=db.example.test;Database=app;Username=app;Password=Secret-Pw-zz9";

    private static DatabaseOptionsValidator For(string environmentName) =>
        new(new HostingEnvironment { EnvironmentName = environmentName });

    [Theory]
    [InlineData("Include Error Detail=true")]
    [InlineData("IncludeErrorDetail=true")]
    [InlineData("include error detail=True")]
    [InlineData("INCLUDEERRORDETAIL=TRUE")]
    public void Include_error_detail_fails_outside_development(string setting)
    {
        foreach (var environment in new[] { Environments.Production, Environments.Staging, "Testing" })
        {
            var result = For(environment).Validate(null, new DatabaseOptions { Default = $"{Base};{setting}" });

            Assert.True(result.Failed, environment);
            Assert.Equal(DatabaseOptionsValidator.IncludeErrorDetailMessage, result.FailureMessage);
            Assert.DoesNotContain("Secret-Pw", result.FailureMessage, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Include_error_detail_is_allowed_in_development()
    {
        var result = For(Environments.Development).Validate(null, new DatabaseOptions { Default = $"{Base};Include Error Detail=true" });

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(Base)]
    [InlineData(Base + ";Include Error Detail=false")]
    public void Connection_strings_without_error_detail_pass(string connectionString)
    {
        Assert.True(For(Environments.Production).Validate(null, new DatabaseOptions { Default = connectionString }).Succeeded);
    }

    [Theory]
    [InlineData(Base + ";Include Error Detail=maybe")]
    [InlineData(Base + ";NoSuchKeyword=1")]
    public void Unparseable_connection_strings_fail_without_echoing_them(string connectionString)
    {
        var result = For(Environments.Production).Validate(null, new DatabaseOptions { Default = connectionString });

        Assert.True(result.Failed);
        Assert.Equal(DatabaseOptionsValidator.InvalidMessage, result.FailureMessage);
    }

    [Fact]
    public void Missing_value_is_left_to_the_required_annotation()
    {
        Assert.True(For(Environments.Production).Validate(null, new DatabaseOptions { Default = "" }).Succeeded);
    }
}
