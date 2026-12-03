using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>S8b: <c>Support:OperatorIds</c> (ADR-0005 decision 4): opaque ids only, unique, at most 50; empty is valid.</summary>
public class SupportOptionsValidatorTests
{
    private static ValidateOptionsResult Validate(params string[] ids) =>
        new SupportOptionsValidator().Validate(null, new SupportOptions { OperatorIds = [.. ids] });

    [Fact]
    public void Empty_list_is_valid_and_the_default()
    {
        Assert.Empty(new SupportOptions().OperatorIds);
        Assert.True(Validate().Succeeded);
    }

    [Fact]
    public void Opaque_ids_are_valid()
    {
        Assert.True(Validate("op_abcdef", "op_" + new string('9', 32)).Succeeded);
    }

    [Theory]
    [InlineData("support.lead@example.test")]
    [InlineData("op_abcdef\n")]
    [InlineData(" op_abcdef")]
    [InlineData("op_ABCDEF")]
    [InlineData("op_abc")]
    [InlineData("")]
    public void Malformed_ids_fail_without_echoing_the_value(string id)
    {
        var result = Validate("op_abcdef", id);

        Assert.True(result.Failed);
        Assert.Contains("Support:OperatorIds:1", result.FailureMessage, StringComparison.Ordinal);
        if (id.Trim().Length > 0)
        {
            Assert.DoesNotContain(id.Trim(), result.FailureMessage, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Duplicates_fail()
    {
        var result = Validate("op_abcdef", "op_abcdef");

        Assert.True(result.Failed);
        Assert.Contains("duplicate", result.FailureMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void More_than_50_ids_fail()
    {
        var ids = Enumerable.Range(0, 51).Select(i => $"op_operator{i:00}").ToArray();

        Assert.True(Validate(ids[..50]).Succeeded);
        Assert.True(Validate(ids).Failed);
    }

    [Fact]
    public void A_malformed_configured_id_fails_startup_without_echo()
    {
        using var factory = new ApiFactory(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
        {
            ["Support:OperatorIds:0"] = "support.lead@example.test",
        });

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        Assert.Contains("Support:OperatorIds:0 is not an opaque operator id", ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("support.lead@example.test", ex.ToString(), StringComparison.Ordinal);
    }

    // ----- S8b security gate L-2: no operator ids outside Development/Testing -----

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Testing2")]
    public void Operator_ids_outside_development_and_testing_fail(string environment)
    {
        var result = new SupportEnvironmentGuard(new HostingEnvironment { EnvironmentName = environment })
            .Validate(null, new SupportOptions { OperatorIds = ["op_abcdef"] });

        Assert.True(result.Failed);
        Assert.Equal(SupportEnvironmentGuard.OperatorIdsOutsideDevelopmentMessage, result.FailureMessage);
        Assert.DoesNotContain("op_abcdef", result.FailureMessage, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Testing")]
    public void Operator_ids_in_development_and_testing_pass(string environment)
    {
        Assert.True(new SupportEnvironmentGuard(new HostingEnvironment { EnvironmentName = environment })
            .Validate(null, new SupportOptions { OperatorIds = ["op_abcdef"] }).Succeeded);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public void An_empty_list_passes_everywhere(string environment)
    {
        Assert.True(new SupportEnvironmentGuard(new HostingEnvironment { EnvironmentName = environment })
            .Validate(null, new SupportOptions()).Succeeded);
    }
}
