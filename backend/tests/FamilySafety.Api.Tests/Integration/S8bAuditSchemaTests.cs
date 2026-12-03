using System.Net;
using System.Text.RegularExpressions;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S8b (ADR-0005 decision 4): through the real endpoints (and the <see cref="MfaReset"/> service), every MFA event
/// carries the user's <c>FamilyId</c> and the expected <c>step</c>, for each reason on each step it can occur on
/// (including <c>contended</c> and <c>locked</c>), and <c>auth.lockout.started</c> carries the step that started it.
/// Password-login <c>auth.login.failed</c> stays account-scoped (N-3). Every test ends with a sweep over all of the
/// user's rows against the schema registered for each row's event type: schema version 2, the family where the
/// schema requires one, and a <c>step</c> from that event type's allowed set (or none where the schema has no step).
/// </summary>
[Collection(PostgresCollection.Name)]
public partial class S8bAuditSchemaTests(PostgresFixture postgres)
{
    private const string WrongPassword = "Wrong-password-1234";
    private static readonly TimeSpan ShortLock = TimeSpan.FromMilliseconds(200);

    private MfaTestHost Host(Dictionary<string, string?>? configuration = null) => MfaTestHost.Create(postgres, configuration, s =>
        s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = ShortLock));

    // ----- password login (step login; account-scoped, N-3) -----

    [Fact]
    public async Task Password_login_failures_carry_step_login_without_family_and_lockout_carries_the_family()
    {
        await using var host = Host();
        var (userId, email, password, _, _) = await host.RegisterAsync();
        var familyId = await FamilyOfAsync(host, userId);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, WrongPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, new string('x', 300))).StatusCode);
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userId))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, password)).StatusCode);
        }

        await SetFailedCountAsync(host, userId, 9);
        Assert.Equal((HttpStatusCode)423, (await host.Client.LoginAsync(email, WrongPassword)).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.Client.LoginAsync(email, password)).StatusCode);

        var failed = await host.AuditAsync(userId, AuthAuditEvents.LoginFailed);
        Assert.Equal(Sorted("bad_password", "password_too_long", "contended", "locked"), Sorted(failed.Select(e => e.Reason())));
        Assert.All(failed, e => Assert.Equal(AuthSteps.Login, e.Str("step")));
        Assert.All(failed, e => Assert.Null(e.FamilyId)); // N-3: account-scoped
        var lockout = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted));
        AssertShape(lockout, familyId, AuthSteps.Login);
        Assert.InRange(lockout.Int("retryAfterSeconds")!.Value, 1, 86_400);

        await AssertEveryRowMatchesItsSchemaAsync(host, userId, familyId);
    }

    [Fact]
    public async Task Unknown_account_login_failure_carries_step_login_and_no_user()
    {
        await using var host = Host();
        var before = await UnknownAccountRowIdsAsync(host);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(TestData.UniqueEmail(), WrongPassword)).StatusCode);

        var row = Assert.Single(await UnknownAccountRowsAsync(host), e => !before.Contains(e.Id));
        Assert.Equal(AuthSteps.Login, row.Str("step"));
        Assert.Null(row.ActorUserId);
        Assert.Null(row.FamilyId);
        Assert.Equal(2, row.SchemaVersion);
    }

    [Fact]
    public async Task Pre_enrollment_login_and_registration_carry_the_family()
    {
        await using var host = Host();
        var (userId, email, password, _, _) = await host.RegisterAsync();
        var familyId = await FamilyOfAsync(host, userId);

        Assert.Equal(HttpStatusCode.OK, (await host.Client.LoginAsync(email, password)).StatusCode);

        Assert.Equal(familyId, Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.Registered)).FamilyId);
        var login = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginSucceeded));
        Assert.Equal(familyId, login.FamilyId);
        Assert.Equal("pwd", login.Str("method"));
        await AssertEveryRowMatchesItsSchemaAsync(host, userId, familyId);
    }

    // ----- setup (auth.login.failed step setup, with the family) -----

    [Fact]
    public async Task Setup_failures_carry_step_setup_and_the_family_including_contended_locked_and_lockout()
    {
        await using var host = Host();
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var familyId = await FamilyOfAsync(host, userId);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, WrongPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, new string('x', 300))).StatusCode);
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userId))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, password)).StatusCode);
        }

        await SetFailedCountAsync(host, userId, 9);
        Assert.Equal((HttpStatusCode)423, (await host.SetupAsync(token, WrongPassword)).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.SetupAsync(token, password)).StatusCode);

        var failed = await host.AuditAsync(userId, AuthAuditEvents.LoginFailed);
        Assert.Equal(Sorted("bad_password", "password_too_long", "contended", "locked"), Sorted(failed.Select(e => e.Reason())));
        Assert.All(failed, e => AssertShape(e, familyId, AuthSteps.Setup));
        AssertShape(Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted)), familyId, AuthSteps.Setup);
        AssertStepLogLines(host, AuthSteps.Setup);
        await AssertEveryRowMatchesItsSchemaAsync(host, userId, familyId);
    }

    // ----- confirm -----

    [Fact]
    public async Task Confirm_events_carry_step_confirm_and_the_family_for_every_reason_and_lockout()
    {
        await using var host = Host();
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var familyId = await FamilyOfAsync(host, userId);
        var secret = await host.StartSetupAsync(token, password);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.ConfirmAsync(token, host.WrongCode(secret))).StatusCode);
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userId))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);
        }

        await SetFailedCountAsync(host, userId, 9);
        Assert.Equal((HttpStatusCode)423, (await host.ConfirmAsync(token, host.WrongCode(secret))).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);

        var failed = await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(Sorted("bad_code", "contended", "bad_code", "locked"), Sorted(failed.Select(e => e.Reason())));
        Assert.All(failed, e => AssertShape(e, familyId, AuthSteps.Confirm));
        Assert.All(failed, e => Assert.Null(e.Int("attemptsRemaining"))); // login_mfa only
        Assert.All(failed, e => Assert.Equal("totp", e.Str("method")));
        AssertShape(Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted)), familyId, AuthSteps.Confirm);
        AssertStepLogLines(host, AuthSteps.Confirm);
        await AssertEveryRowMatchesItsSchemaAsync(host, userId, familyId);
    }

    [Fact]
    public async Task Enrollment_success_carries_step_confirm_and_the_family()
    {
        await using var host = Host();
        var parent = await host.EnrollAsync();
        var familyId = await FamilyOfAsync(host, parent.UserId);

        var enrolled = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaTotpEnrolled));
        AssertShape(enrolled, familyId, AuthSteps.Confirm);
        Assert.Null(enrolled.Str("method")); // the schema has step only
        await AssertEveryRowMatchesItsSchemaAsync(host, parent.UserId, familyId);
    }

    // ----- login/mfa -----

    [Fact]
    public async Task Login_mfa_events_carry_step_login_mfa_and_the_family_for_every_reason_success_and_lockout()
    {
        await using var host = Host();
        var parent = await host.EnrollAsync();
        var familyId = await FamilyOfAsync(host, parent.UserId);

        var first = await host.ChallengeAsync(parent);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(first, host.WrongCode(parent.Secret))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(first, recoveryCode: "ZZZZ-ZZZZ-ZZZZ-ZZZZ")).StatusCode);
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", parent.UserId))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(first, host.CurrentCode(parent.Secret))).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(first, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: parent.RecoveryCodes[0])).StatusCode);

        var last = await host.ChallengeAsync(parent);
        await SetFailedCountAsync(host, parent.UserId, 9);
        host.NextStep();
        Assert.Equal((HttpStatusCode)423, (await host.LoginMfaAsync(last, host.WrongCode(parent.Secret))).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.LoginMfaAsync(last, host.CurrentCode(parent.Secret))).StatusCode);

        var failed = await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(
            Sorted("bad_code/4/totp", "bad_recovery_code/3/recovery_code", "contended/3/totp", "bad_code/4/totp", "locked//totp"),
            Sorted(failed.Select(e => $"{e.Reason()}/{e.Int("attemptsRemaining")}/{e.Str("method")}")));
        Assert.All(failed, e => AssertShape(e, familyId, AuthSteps.LoginMfa));

        var succeeded = await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded);
        Assert.Equal(Sorted("totp", "recovery_code"), Sorted(succeeded.Select(e => e.Str("method"))));
        Assert.All(succeeded, e => AssertShape(e, familyId, AuthSteps.LoginMfa));
        AssertShape(Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodeUsed)), familyId, AuthSteps.LoginMfa);
        AssertShape(Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted)), familyId, AuthSteps.LoginMfa);
        AssertStepLogLines(host, AuthSteps.LoginMfa);
        await AssertEveryRowMatchesItsSchemaAsync(host, parent.UserId, familyId);
    }

    // ----- regenerate -----

    [Fact]
    public async Task Regenerate_events_carry_step_regenerate_and_the_family_for_every_reason_success_and_lockout()
    {
        await using var host = Host();
        var parent = await host.EnrollAsync();
        var familyId = await FamilyOfAsync(host, parent.UserId);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret))).StatusCode);
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", parent.UserId))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);
        host.NextStep();
        await SetFailedCountAsync(host, parent.UserId, 9);
        Assert.Equal((HttpStatusCode)423, (await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret))).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);

        var failed = await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(Sorted("bad_code", "contended", "bad_code", "locked"), Sorted(failed.Select(e => e.Reason())));
        Assert.All(failed, e => AssertShape(e, familyId, AuthSteps.Regenerate));
        Assert.All(failed, e => Assert.Null(e.Int("attemptsRemaining")));
        AssertShape(Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated)), familyId, AuthSteps.Regenerate);
        AssertShape(Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted)), familyId, AuthSteps.Regenerate);
        AssertStepLogLines(host, AuthSteps.Regenerate);
        await AssertEveryRowMatchesItsSchemaAsync(host, parent.UserId, familyId);
    }

    // ----- refresh and revocation events (FamilyId, no step) -----

    [Fact]
    public async Task Refresh_and_revocation_events_carry_the_family()
    {
        await using var host = Host();
        var parent = await host.EnrollAsync();
        var familyId = await FamilyOfAsync(host, parent.UserId);

        var rotated = await host.Client.RefreshAsync(parent.Cookie);
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        Assert.Equal(ProblemCodes.RefreshTokenSuperseded, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(parent.Cookie)));
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(ProblemCodes.RefreshTokenReused, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(parent.Cookie)));
        var second = await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret));
        var secondToken = (await second.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(RefreshTestData.LogoutAllRoute, null, secondToken)).StatusCode);

        Assert.Equal(familyId, Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.RefreshSuperseded)).FamilyId);
        Assert.Equal(familyId, Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.RefreshReuseDetected)).FamilyId);
        Assert.Contains(await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionRevoked), e => e.Reason() == "reuse_detected");
        Assert.Contains(await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll), e => e.Reason() == "logout_all");
        await AssertEveryRowMatchesItsSchemaAsync(host, parent.UserId, familyId);
    }

    // ----- MFA reset (operator actor) -----

    [Fact]
    public async Task Reset_is_stored_with_actor_operator_step_reset_ticket_operator_id_and_the_family()
    {
        await using var host = Host(MfaTestHost.WithTestOperator());
        var parent = await host.EnrollAsync();
        var familyId = await FamilyOfAsync(host, parent.UserId);

        Assert.Equal(MfaResetResult.Reset, await host.ResetMfaAsync(parent.UserId, "SUP-1042"));

        var reset = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaReset));
        Assert.Equal("operator", reset.ActorType);
        Assert.Equal(parent.UserId, reset.ActorUserId); // the subject account
        AssertShape(reset, familyId, AuthSteps.Reset);
        Assert.Equal("SUP-1042", reset.Reason());
        Assert.Equal(MfaTestHost.TestOperatorId, reset.Str("operatorId"));

        // The stored value passes the database check constraint replaced by the AuditActorTypeOperator migration.
        var stored = await host.DbAsync(db => db.Database
            .SqlQueryRaw<string>("SELECT \"ActorType\" AS \"Value\" FROM audit.audit_events WHERE \"Id\" = {0}", reset.Id).SingleAsync());
        Assert.Equal("operator", stored);
        await AssertEveryRowMatchesItsSchemaAsync(host, parent.UserId, familyId);
    }

    [Fact]
    public async Task Reset_is_refused_for_an_operator_not_in_the_list_and_changes_nothing()
    {
        await using var host = Host(MfaTestHost.WithTestOperator());
        var parent = await host.EnrollAsync();

        Assert.Equal(MfaResetResult.OperatorNotAllowed, await host.ResetMfaAsync(parent.UserId, "SUP-1042", "op_notlisted01"));

        await AssertUntouchedAsync(host, parent);
        var refusal = Assert.Single(host.Logs.Records, r => r.EventId.Id == 1046);
        Assert.DoesNotContain("op_notlisted01", refusal.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("SUP-1042", refusal.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reset_is_refused_for_every_operator_when_the_list_is_empty()
    {
        await using var host = Host(); // Support:OperatorIds not configured: empty by default
        var parent = await host.EnrollAsync();

        Assert.Equal(MfaResetResult.OperatorNotAllowed, await host.ResetMfaAsync(parent.UserId, "SUP-1042"));

        await AssertUntouchedAsync(host, parent);
    }

    [Theory]
    [InlineData("ABC-123\n", "op_testops01")]
    [InlineData(" ABC-123", "op_testops01")]
    [InlineData("ABC-123 ", "op_testops01")]
    [InlineData("ABC-１２３", "op_testops01")]
    [InlineData("ABCDEF-123456789", "op_testops01")]
    [InlineData("called the parent", "op_testops01")]
    [InlineData("SUP-1042", "op_testops01\n")]
    [InlineData("SUP-1042", "support.lead@example.test")]
    [InlineData("SUP-1042", " op_testops01")]
    [InlineData("SUP-1042", "op_TESTOPS01")]
    public async Task Malformed_ticket_or_operator_ids_are_rejected_before_any_change_without_echo(string ticketId, string operatorId)
    {
        await using var host = Host(new Dictionary<string, string?> { ["Support:OperatorIds:0"] = MfaTestHost.TestOperatorId });
        var parent = await host.EnrollAsync();

        var ex = await Assert.ThrowsAsync<ArgumentException>(() => host.ResetMfaAsync(parent.UserId, ticketId, operatorId));

        Assert.DoesNotContain(ticketId.Trim(), ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(operatorId.Trim(), ex.Message, StringComparison.Ordinal);
        await AssertUntouchedAsync(host, parent);
    }

    // ----- helpers -----

    /// <summary>Order-insensitive comparison: rows written within one request share the frozen fake clock's timestamp.</summary>
    private static string[] Sorted(params IEnumerable<string?> values) => values.Select(v => v ?? "").Order(StringComparer.Ordinal).ToArray();

    private static void AssertShape(AuditEvent e, Guid familyId, string step)
    {
        Assert.Equal(familyId, e.FamilyId);
        Assert.Equal(step, e.Str("step"));
        Assert.Equal(2, e.SchemaVersion);
    }

    /// <summary>The <c>MfaStepFailed</c> (1031) log lines use the <see cref="AuthSteps"/> vocabulary.</summary>
    private static void AssertStepLogLines(MfaTestHost host, string expectedStep)
    {
        var steps = host.Logs.Records.Where(r => r.EventId.Id == 1031).Select(r => StepValue().Match(r.Text).Groups[1].Value).ToList();
        Assert.Contains(expectedStep, steps);
        Assert.All(steps, s => Assert.Contains(s, AuthSteps.All));
    }

    /// <summary>
    /// Every row of the user is checked against the schema registered for its event type in
    /// <see cref="IdentityAuditSchemas.All"/>: schema version 2; the user's family where the schema requires a
    /// <c>FamilyId</c> or expects it whenever the account has one; a <c>step</c> in that event type's allowed set where the schema has a step key (required
    /// ones must be present); and no <c>step</c> where the schema has none.
    /// </summary>
    private static async Task AssertEveryRowMatchesItsSchemaAsync(MfaTestHost host, Guid userId, Guid familyId)
    {
        var schemas = IdentityAuditSchemas.All.ToDictionary(s => s.EventType, StringComparer.Ordinal);
        var rows = await host.AuditAsync(userId);
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            Assert.Equal(2, row.SchemaVersion);
            Assert.True(schemas.TryGetValue(row.EventType, out var schema), $"no registered schema for {row.EventType}");
            // These accounts have a family, so "when the account has a family" events must carry it too.
            if (schema.FamilyIdPresence != AuditFamilyIdPresence.Optional)
            {
                Assert.Equal(familyId, row.FamilyId);
            }

            var step = row.Str(AuditDataKeys.Step);
            if (schema.Keys.TryGetValue(AuditDataKeys.Step, out var stepKey))
            {
                var allowed = Assert.IsType<AuditOneOf>(stepKey.Rule).Values;
                if (stepKey.Required || step is not null)
                {
                    Assert.NotNull(step);
                    Assert.Contains(step, allowed);
                }
            }
            else
            {
                Assert.Null(step);
            }
        }
    }

    private static async Task AssertUntouchedAsync(MfaTestHost host, EnrolledParent parent)
    {
        Assert.True((await host.UserAsync(parent.UserId)).TwoFactorEnabled);
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaReset));
        Assert.DoesNotContain(await host.SessionsAsync(parent.UserId), s => s.RevokedReason == SessionRevokedReasons.MfaReset);
    }

    private static Task<Guid> FamilyOfAsync(MfaTestHost host, Guid userId) =>
        host.DbAsync(db => db.Set<FamilyMembership>().AsNoTracking().Where(m => m.UserId == userId).Select(m => m.FamilyId).SingleAsync());

    private static Task SetFailedCountAsync(MfaTestHost host, Guid userId, int count) =>
        host.DbAsync(db => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s.SetProperty(u => u.AccessFailedCount, count)));

    private static async Task<List<AuditEvent>> UnknownAccountRowsAsync(MfaTestHost host)
    {
        var rows = await host.DbAsync(db => db.Set<AuditEvent>().AsNoTracking()
            .Where(e => e.EventType == AuthAuditEvents.LoginFailed && e.ActorUserId == null).ToListAsync());
        return rows.Where(e => e.Reason() == "unknown_account").ToList();
    }

    private static async Task<HashSet<Guid>> UnknownAccountRowIdsAsync(MfaTestHost host) =>
        (await UnknownAccountRowsAsync(host)).Select(e => e.Id).ToHashSet();

    [GeneratedRegex(@"\| Step=([a-z_]+)")]
    private static partial Regex StepValue();
}
