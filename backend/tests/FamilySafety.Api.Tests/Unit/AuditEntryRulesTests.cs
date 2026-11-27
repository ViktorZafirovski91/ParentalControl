using FamilySafety.Api.Modules.Audit;

namespace FamilySafety.Api.Tests.Unit;

public class AuditEntryRulesTests
{
    [Fact]
    public void Accepts_dotted_event_types_with_allow_listed_primitive_data()
    {
        var entry = new AuditEntry("auth.login.failed", AuditOutcome.Failure)
        {
            Data = new Dictionary<string, object?>
            {
                [AuditDataKeys.Reason] = "bad_password",
                [AuditDataKeys.AttemptsRemaining] = 3,
                [AuditDataKeys.SessionsRevoked] = 2L,
                [AuditDataKeys.Method] = null,
            },
        };

        AuditEntryRules.Validate(entry);
    }

    [Theory]
    [InlineData("registered")]
    [InlineData("Auth.Registered")]
    [InlineData("auth..registered")]
    [InlineData("auth.registered.")]
    [InlineData("auth registered")]
    [InlineData("")]
    public void Rejects_malformed_event_types(string eventType)
    {
        Assert.Throws<ArgumentException>(() => AuditEntryRules.Validate(new AuditEntry(eventType, AuditOutcome.Success)));
    }

    [Fact]
    public void Rejects_overlong_event_types()
    {
        var eventType = "auth." + new string('a', AuditEntryRules.EventTypeMaxLength);
        Assert.Throws<ArgumentException>(() => AuditEntryRules.Validate(new AuditEntry(eventType, AuditOutcome.Success)));
    }

    [Theory]
    [InlineData("email")]
    [InlineData("password")]
    [InlineData("ip")]
    public void Rejects_data_keys_that_are_not_allow_listed(string key)
    {
        var entry = new AuditEntry("auth.registered", AuditOutcome.Success)
        {
            Data = new Dictionary<string, object?> { [key] = "x" },
        };

        var ex = Assert.Throws<ArgumentException>(() => AuditEntryRules.Validate(entry));
        Assert.Contains(key, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_free_text_values_and_does_not_echo_them()
    {
        const string email = "leak@example.test";
        var entry = new AuditEntry("auth.login.failed", AuditOutcome.Failure)
        {
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = email },
        };

        var ex = Assert.Throws<ArgumentException>(() => AuditEntryRules.Validate(entry));
        Assert.DoesNotContain(email, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_non_primitive_values()
    {
        var entry = new AuditEntry("auth.login.failed", AuditOutcome.Failure)
        {
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = new { nested = true } },
        };

        Assert.Throws<ArgumentException>(() => AuditEntryRules.Validate(entry));
    }
}
