using System.Text.RegularExpressions;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// S8b (ADR-0005 decision 4, L2): the per-event schema registry. The matrix (every Identity event type registered,
/// both directions, also in the running host), the rejections (none of which echoes the value), and the R6 pattern
/// edge cases. The pattern architecture test is <see cref="AuditPatternArchitectureTests"/>.
/// </summary>
public class AuditSchemaTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private static readonly Guid User = Guid.CreateVersion7();
    private static readonly Guid Family = Guid.CreateVersion7();
    private static readonly AuditSchemaRegistry Registry = new(IdentityAuditSchemas.All);

    /// <summary>What <c>AuditLog.Record</c> runs: the generic rules, then the event's schema.</summary>
    private static void Validate(AuditEntry entry)
    {
        AuditEntryRules.Validate(entry);
        Registry.Validate(entry);
    }

    private static AuditEntry Entry(string eventType, Guid? familyId, params (string Key, object? Value)[] data) =>
        new(eventType, AuditOutcome.Failure)
        {
            ActorUserId = User,
            FamilyId = familyId,
            Data = data.ToDictionary(d => d.Key, d => d.Value, StringComparer.Ordinal),
        };

    private static void AssertRejectedWithoutEcho(AuditEntry entry, string? value)
    {
        var ex = Assert.Throws<ArgumentException>(() => Validate(entry));
        if (!string.IsNullOrEmpty(value))
        {
            Assert.DoesNotContain(value.Trim(), ex.Message, StringComparison.Ordinal);
        }
    }

    // ----- matrix -----

    [Fact]
    public void Every_identity_event_type_has_exactly_one_schema_and_every_schema_is_a_known_event_type()
    {
        var registered = IdentityAuditSchemas.All.Select(s => s.EventType).ToList();

        Assert.Equal(registered.Count, registered.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(AuthAuditEvents.All.Order(StringComparer.Ordinal), registered.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_running_host_registers_exactly_the_identity_schemas()
    {
        var registry = factory.Services.GetRequiredService<AuditSchemaRegistry>();

        Assert.Equal(
            AuthAuditEvents.All.Order(StringComparer.Ordinal),
            registry.Schemas.Select(s => s.EventType).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Every_mfa_event_and_lockout_requires_family_and_step_and_login_failed_requires_step_only()
    {
        string[] mfaSuccess =
        [
            AuthAuditEvents.MfaChallengeSucceeded, AuthAuditEvents.MfaRecoveryCodeUsed,
            AuthAuditEvents.MfaTotpEnrolled, AuthAuditEvents.MfaRecoveryCodesRegenerated, AuthAuditEvents.MfaReset,
        ];
        var byType = IdentityAuditSchemas.All.ToDictionary(s => s.EventType);
        foreach (var type in mfaSuccess)
        {
            Assert.True(byType[type].FamilyIdRequired, type);
            Assert.True(byType[type].Keys[AuditDataKeys.Step].Required, type);
        }

        // Written inside a counter/challenge-kill transaction: family whenever one exists, never a throw (M-1).
        foreach (var type in new[] { AuthAuditEvents.MfaChallengeFailed, AuthAuditEvents.LockoutStarted })
        {
            Assert.Equal(AuditFamilyIdPresence.WhenAccountHasFamily, byType[type].FamilyIdPresence);
            Assert.True(byType[type].Keys[AuditDataKeys.Step].Required, type);
        }

        Assert.False(byType[AuthAuditEvents.LoginFailed].FamilyIdRequired); // N-3
        Assert.True(byType[AuthAuditEvents.LoginFailed].Keys[AuditDataKeys.Step].Required);
        Assert.Equal(
            [AuthSteps.Login, AuthSteps.Setup],
            ((AuditOneOf)byType[AuthAuditEvents.LoginFailed].Keys[AuditDataKeys.Step].Rule).Values.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Every_step_value_in_any_schema_is_in_the_AuthSteps_vocabulary()
    {
        var steps = IdentityAuditSchemas.All
            .Where(s => s.Keys.ContainsKey(AuditDataKeys.Step))
            .SelectMany(s => ((AuditOneOf)s.Keys[AuditDataKeys.Step].Rule).Values)
            .ToHashSet(StringComparer.Ordinal);

        Assert.Subset(AuthSteps.All.ToHashSet(StringComparer.Ordinal), steps);
        Assert.Equal(["confirm", "login", "login_mfa", "regenerate", "reset", "setup"], AuthSteps.All.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Mfa_failed_reasons_include_secret_unavailable()
    {
        Assert.Contains("secret_unavailable", AuthAuditEvents.MfaFailedReasons.All);
        Validate(Entry(AuthAuditEvents.MfaChallengeFailed, Family, ("step", "login_mfa"), ("reason", "secret_unavailable"), ("method", "totp")));
    }

    [Fact]
    public void A_duplicate_registration_fails()
    {
        Assert.Throws<InvalidOperationException>(() => new AuditSchemaRegistry([.. IdentityAuditSchemas.All, IdentityAuditSchemas.All[0]]));
    }

    [Fact]
    public void A_schema_key_outside_the_global_allow_list_fails_at_construction()
    {
        Assert.Throws<ArgumentException>(() => new AuditEventSchema(
            "auth.test.bad", true, new Dictionary<string, AuditKey> { ["email"] = AuditKey.Opt(AuditValueRule.OneOf("x")) }));
    }

    // ----- accepted shapes -----

    [Fact]
    public void Accepts_well_formed_entries_of_each_kind()
    {
        Validate(Entry(AuthAuditEvents.MfaChallengeFailed, Family, ("step", "login_mfa"), ("reason", "bad_code"), ("method", "totp"), ("attemptsRemaining", 0)));
        Validate(Entry(AuthAuditEvents.MfaChallengeFailed, Family, ("step", "confirm"), ("reason", "locked")));
        Validate(Entry(AuthAuditEvents.LockoutStarted, Family, ("step", "regenerate"), ("retryAfterSeconds", 900)));
        Validate(Entry(AuthAuditEvents.LoginFailed, null, ("step", "login"), ("reason", "unknown_account")));
        Validate(Entry(AuthAuditEvents.SessionsRevokedAll, Family, ("reason", "mfa_reset"), ("sessionsRevoked", 0L)));
        Validate(Entry(AuthAuditEvents.MfaReset, Family, ("step", "reset"), ("reason", "SUPPRT-12345678"), ("operatorId", "op_" + new string('a', 32))));
        Validate(Entry(AuthAuditEvents.Registered, Family));
    }

    // ----- rejections (no value echo) -----

    [Fact]
    public void Rejects_an_unregistered_event_type_without_naming_it()
    {
        AssertRejectedWithoutEcho(Entry("auth.something.unknown", Family), "auth.something.unknown");
    }

    [Fact]
    public void Rejects_a_key_that_is_allow_listed_but_not_in_the_event_schema()
    {
        var ex = Assert.Throws<ArgumentException>(() => Validate(Entry(AuthAuditEvents.Registered, Family, ("reason", "sneaky_value"))));
        Assert.Contains("reason", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("sneaky_value", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("reset")] // a real step, but not one this event can have
    [InlineData("totp_setup")] // the pre-S8b log name
    [InlineData("LOGIN_MFA")]
    public void Rejects_a_step_outside_the_events_set(string step)
    {
        AssertRejectedWithoutEcho(Entry(AuthAuditEvents.MfaChallengeFailed, Family, ("step", step), ("reason", "bad_code")), step);
    }

    [Fact]
    public void Rejects_a_missing_required_step()
    {
        Assert.Throws<ArgumentException>(() => Validate(Entry(AuthAuditEvents.MfaRecoveryCodeUsed, Family)));
        Assert.Throws<ArgumentException>(() => Validate(Entry(AuthAuditEvents.LoginFailed, null, ("reason", "bad_password"))));
    }

    [Theory]
    [InlineData(6)]
    [InlineData(-1)]
    public void Rejects_attempts_remaining_outside_0_to_5(int remaining)
    {
        var ex = Assert.Throws<ArgumentException>(() => Validate(
            Entry(AuthAuditEvents.MfaChallengeFailed, Family, ("step", "login_mfa"), ("reason", "bad_code"), ("attemptsRemaining", remaining))));
        Assert.DoesNotContain(remaining.ToString(System.Globalization.CultureInfo.InvariantCulture), ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_a_string_where_an_integer_is_required()
    {
        AssertRejectedWithoutEcho(Entry(AuthAuditEvents.LockoutStarted, Family, ("step", "login"), ("retryAfterSeconds", "900")), null);
    }

    [Theory]
    [InlineData("free text")]
    [InlineData("free_text_reason")]
    [InlineData("called-the-parent")]
    [InlineData("sup-1042")]
    public void Rejects_a_free_text_reset_reason(string reason)
    {
        AssertRejectedWithoutEcho(Entry(AuthAuditEvents.MfaReset, Family, ("step", "reset"), ("reason", reason), ("operatorId", "op_abcdef")), reason);
    }

    [Theory]
    [InlineData("support.lead@example.test")]
    [InlineData("op_support.lead")]
    [InlineData("op_ABCDEF")]
    [InlineData("opabcdef1")]
    public void Rejects_an_operator_id_that_is_not_opaque(string operatorId)
    {
        AssertRejectedWithoutEcho(
            Entry(AuthAuditEvents.MfaReset, Family, ("step", "reset"), ("reason", "SUP-1042"), ("operatorId", operatorId)), operatorId);
    }

    [Theory]
    [InlineData(AuthAuditEvents.MfaChallengeSucceeded, "login_mfa")]
    [InlineData(AuthAuditEvents.MfaRecoveryCodeUsed, "login_mfa")]
    [InlineData(AuthAuditEvents.MfaTotpEnrolled, "confirm")]
    [InlineData(AuthAuditEvents.MfaRecoveryCodesRegenerated, "regenerate")]
    [InlineData(AuthAuditEvents.MfaReset, "reset")]
    public void Rejects_a_null_family_on_every_mfa_success_event(string eventType, string step)
    {
        var data = MfaData(eventType, step);
        Validate(Entry(eventType, Family, [.. data])); // the same entry with the family is valid

        var ex = Assert.Throws<ArgumentException>(() => Validate(Entry(eventType, null, [.. data])));
        Assert.Contains("FamilyId", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(User.ToString(), ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// S8b security gate M-1 (ADR-0005 decision 4, presence rule): these events are written in the transaction that
    /// moves the lockout counter, kills the challenge, or revokes every session. A membership-less account must not
    /// make them throw; with the family they stay valid.
    /// </summary>
    [Theory]
    [InlineData(AuthAuditEvents.MfaChallengeFailed, "login_mfa")]
    [InlineData(AuthAuditEvents.MfaChallengeFailed, "confirm")]
    [InlineData(AuthAuditEvents.MfaChallengeFailed, "regenerate")]
    [InlineData(AuthAuditEvents.LockoutStarted, "login")]
    [InlineData(AuthAuditEvents.LockoutStarted, "setup")]
    [InlineData(AuthAuditEvents.SessionsRevokedAll, null)]
    public void Accepts_a_null_family_on_security_write_events(string eventType, string? step)
    {
        var data = MfaData(eventType, step);

        Validate(Entry(eventType, Family, [.. data]));
        Validate(Entry(eventType, null, [.. data]));
    }

    [Fact]
    public void Only_the_three_security_write_events_accept_a_missing_family_when_the_account_has_one()
    {
        Assert.Equal(
            new[] { AuthAuditEvents.LockoutStarted, AuthAuditEvents.MfaChallengeFailed, AuthAuditEvents.SessionsRevokedAll }.Order(StringComparer.Ordinal),
            IdentityAuditSchemas.All.Where(s => s.FamilyIdPresence == AuditFamilyIdPresence.WhenAccountHasFamily)
                .Select(s => s.EventType).Order(StringComparer.Ordinal));
        Assert.Equal(
            [AuthAuditEvents.LoginFailed],
            IdentityAuditSchemas.All.Where(s => s.FamilyIdPresence == AuditFamilyIdPresence.Optional).Select(s => s.EventType));
    }

    [Fact]
    public void Attempts_remaining_bound_is_the_challenge_attempt_cap()
    {
        var rule = IdentityAuditSchemas.All.Single(s => s.EventType == AuthAuditEvents.MfaChallengeFailed).Keys[AuditDataKeys.AttemptsRemaining].Rule;

        Assert.True(rule.Accepts(MfaChallenges.MaxFailedAttempts));
        Assert.True(rule.Accepts(0));
        Assert.False(rule.Accepts(MfaChallenges.MaxFailedAttempts + 1));
        Assert.False(rule.Accepts(-1));
    }

    /// <summary>S8b security gate L-1: the running host's lockout duration fits the <c>retryAfterSeconds</c> rule.</summary>
    [Fact]
    public void Default_lockout_duration_is_within_the_retry_after_cap_of_the_audit_schema()
    {
        var lockout = factory.Services.GetRequiredService<IOptions<IdentityOptions>>().Value.Lockout.DefaultLockoutTimeSpan;
        var rule = IdentityAuditSchemas.All.Single(s => s.EventType == AuthAuditEvents.LockoutStarted).Keys[AuditDataKeys.RetryAfterSeconds].Rule;

        Assert.Equal(TimeSpan.FromMinutes(15), lockout);
        Assert.True(lockout.TotalSeconds <= IdentityAuditSchemas.MaxRetryAfterSeconds);
        Assert.True(rule.Accepts((int)Math.Ceiling(lockout.TotalSeconds)));
        Assert.True(IdentityModule.LockoutFitsAuditSchema(new IdentityOptions { Lockout = { DefaultLockoutTimeSpan = lockout } }));
    }

    [Fact]
    public void A_lockout_duration_above_the_retry_after_cap_fails_startup()
    {
        using var tooLong = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<IdentityOptions>(o => o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromSeconds(IdentityAuditSchemas.MaxRetryAfterSeconds + 1))));

        var ex = Assert.ThrowsAny<Exception>(() => tooLong.CreateClient());

        Assert.Contains(IdentityModule.LockoutDurationMessage, ex.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(86_400, true)]
    [InlineData(86_401, false)]
    [InlineData(0, false)]
    public void Lockout_startup_rule_boundaries(int seconds, bool fits)
    {
        Assert.Equal(fits, IdentityModule.LockoutFitsAuditSchema(new IdentityOptions { Lockout = { DefaultLockoutTimeSpan = TimeSpan.FromSeconds(seconds) } }));
        if (fits)
        {
            var rule = IdentityAuditSchemas.All.Single(s => s.EventType == AuthAuditEvents.LockoutStarted).Keys[AuditDataKeys.RetryAfterSeconds].Rule;
            Assert.True(rule.Accepts(seconds));
        }
    }

    private static List<(string, object?)> MfaData(string eventType, string? step)
    {
        var data = new List<(string, object?)>();
        if (step is not null)
        {
            data.Add(("step", step));
        }

        data.AddRange(eventType switch
        {
            AuthAuditEvents.MfaChallengeFailed => [("reason", "bad_code")],
            AuthAuditEvents.MfaChallengeSucceeded => [("method", "totp")],
            AuthAuditEvents.MfaReset => [("reason", "SUP-1042"), ("operatorId", "op_abcdef")],
            AuthAuditEvents.LockoutStarted => [("retryAfterSeconds", 900)],
            AuthAuditEvents.SessionsRevokedAll => [("reason", "logout_all"), ("sessionsRevoked", 1)],
            _ => [],
        });
        return data;
    }

    // ----- R6 pattern edge cases -----

    [Theory]
    [InlineData("AB-1")]
    [InlineData("ABC-123")]
    [InlineData("SUP-20260042")]
    [InlineData("ABCDEF-12345678")] // exactly 15
    public void Ticket_pattern_accepts_ticket_ids(string ticket) => Assert.True(IdentityAuditSchemas.TicketId.IsMatch(ticket));

    [Theory]
    [InlineData("ABC-123\n")] // '$' would accept this; '\z' does not
    [InlineData("ABC-123\r\n")]
    [InlineData(" ABC-123")]
    [InlineData("ABC-123 ")]
    [InlineData("ABC-１２３")] // full-width digits; \d would accept them
    [InlineData("ＡBC-123")]
    [InlineData("ABCDEF-123456789")] // 16: one over maxLength
    [InlineData("A-1")]
    [InlineData("ABCDEFG-1")]
    [InlineData("ABC-")]
    [InlineData("abc-123")]
    [InlineData("")]
    public void Ticket_pattern_rejects_everything_else(string ticket)
    {
        Assert.False(IdentityAuditSchemas.TicketId.IsMatch(ticket));
        AssertRejectedWithoutEcho(
            Entry(AuthAuditEvents.MfaReset, Family, ("step", "reset"), ("reason", ticket), ("operatorId", "op_abcdef")), ticket);
    }

    [Theory]
    [InlineData("op_abcdef")]
    [InlineData("op_a1b2c3d4")]
    public void Operator_pattern_accepts_opaque_ids(string id) => Assert.True(IdentityAuditSchemas.OperatorId.IsMatch(id));

    [Fact]
    public void Operator_pattern_accepts_exactly_max_length_and_rejects_one_over()
    {
        Assert.True(IdentityAuditSchemas.OperatorId.IsMatch("op_" + new string('a', 32))); // 35
        Assert.False(IdentityAuditSchemas.OperatorId.IsMatch("op_" + new string('a', 33))); // 36
    }

    [Theory]
    [InlineData("op_abcdef\n")]
    [InlineData(" op_abcdef")]
    [InlineData("op_abcdef ")]
    [InlineData("op_abcde")] // 5 after the prefix
    [InlineData("op_ａｂｃｄｅｆ")] // full-width letters
    [InlineData("op_abc１２３")] // full-width digits
    [InlineData("op_ABCDEF")]
    [InlineData("OP_abcdef")]
    [InlineData("op_abc-def")]
    [InlineData("op_abc@def")]
    public void Operator_pattern_rejects_everything_else(string id) => Assert.False(IdentityAuditSchemas.OperatorId.IsMatch(id));

    [Fact]
    public void Max_length_is_enforced_even_where_the_regex_would_match()
    {
        var pattern = AuditValueRule.Pattern(@"\A[a-z]{1,64}\z", maxLength: 5);

        Assert.True(pattern.IsMatch("abcde"));
        Assert.False(pattern.IsMatch("abcdef"));
    }

    [Fact]
    public void Patterns_are_culture_invariant_with_a_100_ms_match_timeout()
    {
        foreach (var pattern in new[] { IdentityAuditSchemas.TicketId, IdentityAuditSchemas.OperatorId })
        {
            Assert.True(pattern.Regex.Options.HasFlag(RegexOptions.CultureInvariant));
            Assert.Equal(TimeSpan.FromMilliseconds(100), pattern.Regex.MatchTimeout);
        }
    }

    [Fact]
    public void A_match_timeout_is_a_rejection_not_an_exception()
    {
        // Bounded quantifiers only (passes R6), but nested: catastrophic backtracking on a near-miss input.
        const string Expression = @"\A([a-z]{1,32}){1,32}a[0-9]\z";
        var input = new string('a', 63) + "!";
        Assert.Throws<RegexMatchTimeoutException>(() =>
            new Regex(Expression, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)).IsMatch(input));

        var pattern = AuditValueRule.Pattern(Expression, maxLength: 64);

        Assert.False(pattern.IsMatch(input));
        Assert.False(pattern.Accepts(input));
    }
}
