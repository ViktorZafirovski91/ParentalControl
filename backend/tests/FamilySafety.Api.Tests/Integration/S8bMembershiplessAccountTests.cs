using System.Net;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S8b security gate M-1 (ADR-0005 decision 4, presence rule): a required field whose source is a nullable read must
/// not gate a security write. An account whose <c>FamilyMembership</c> row is gone (brief 10 will make memberships
/// removable; here the row is deleted by SQL) must still be counted toward lockout, still have its MFA challenge
/// killed after 5 bad codes, and still have every session revoked. Before the fix, the lockout, challenge-failure,
/// and revoke-all audit rows required a <c>FamilyId</c>, the audit write threw inside the attempt transaction, and the
/// security write rolled back (500, counter stuck at max - 1, unlimited guessing; sessions survived logout-all).
/// The rows are written without a family; the response shapes are the ones a family account gets.
/// </summary>
[Collection(PostgresCollection.Name)]
public class S8bMembershiplessAccountTests(PostgresFixture postgres)
{
    private const string WrongPassword = "Wrong-password-1234";
    private const int MaxFailedAccessAttempts = 10;

    [Fact]
    public async Task Ten_bad_passwords_on_a_membership_less_account_start_the_lockout_without_a_500()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, _, _) = await host.RegisterAsync();
        await DeleteMembershipAsync(host, userId);

        for (var attempt = 1; attempt < MaxFailedAccessAttempts; attempt++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, WrongPassword)).StatusCode);
        }

        Assert.Equal(MaxFailedAccessAttempts - 1, (await host.UserAsync(userId)).AccessFailedCount);
        Assert.Equal((HttpStatusCode)423, (await host.Client.LoginAsync(email, WrongPassword)).StatusCode);

        // The lockout committed: the correct password is refused, and nothing is counted further.
        Assert.Equal((HttpStatusCode)423, (await host.Client.LoginAsync(email, password)).StatusCode);
        Assert.NotNull((await host.UserAsync(userId)).LockoutEnd);
        var lockout = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted));
        Assert.Null(lockout.FamilyId);
        Assert.Equal(AuthSteps.Login, lockout.Str(AuditDataKeys.Step));
        Assert.DoesNotContain(host.Logs.Records, r => r.Level >= LogLevel.Error);
    }

    [Fact]
    public async Task Five_bad_codes_on_login_mfa_still_kill_the_challenge_of_a_membership_less_account()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        await DeleteMembershipAsync(host, parent.UserId);

        for (var attempt = 1; attempt <= MfaChallenges.MaxFailedAttempts; attempt++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(mfaToken, host.WrongCode(parent.Secret))).StatusCode);
        }

        var challenge = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(MfaChallenges.MaxFailedAttempts, challenge.FailedAttempts);
        Assert.Equal(challenge.CreatedAt, challenge.ExpiresAt); // killed

        // Dead: even the correct code is refused and not counted.
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(MfaChallenges.MaxFailedAttempts, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        var failed = await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(MfaChallenges.MaxFailedAttempts, failed.Count);
        Assert.All(failed, e => Assert.Null(e.FamilyId));
        Assert.Equal(new[] { 0, 1, 2, 3, 4 }, failed.Select(e => e.Int(AuditDataKeys.AttemptsRemaining)!.Value).Order());
        Assert.DoesNotContain(host.Logs.Records, r => r.Level >= LogLevel.Error);
    }

    [Fact]
    public async Task Logout_all_on_a_membership_less_account_revokes_every_session_and_writes_its_audit_row()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var second = await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        var live = (await host.SessionsAsync(parent.UserId)).Count(s => s.RevokedAt is null);
        Assert.Equal(2, live);
        await DeleteMembershipAsync(host, parent.UserId);

        var response = await host.PostAsync(RefreshTestData.LogoutAllRoute, null, parent.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.All(await host.SessionsAsync(parent.UserId), s => Assert.NotNull(s.RevokedAt));
        var revokedAll = Assert.Single(
            await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll),
            e => e.Reason() == SessionRevokedReasons.LogoutAll);
        Assert.Null(revokedAll.FamilyId);
        Assert.Equal(live, revokedAll.Int(AuditDataKeys.SessionsRevoked));
    }

    [Fact]
    public async Task Credential_change_revocation_of_a_membership_less_account_commits_and_keeps_each_sessions_family()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var sessionFamily = (await host.SessionsAsync(parent.UserId)).Select(s => s.FamilyId).Distinct().Single();
        await DeleteMembershipAsync(host, parent.UserId);

        await using (var scope = host.Factory.Services.CreateAsyncScope())
        {
            var revoked = await scope.ServiceProvider.GetRequiredService<SessionRevocation>().RevokeAllSessionsAsync(
                parent.UserId, SessionRevokedReasons.PasswordChanged, AuditActorType.System, CancellationToken.None, credentialChange: true);
            Assert.Equal(1, revoked);
        }

        Assert.All(await host.SessionsAsync(parent.UserId), s => Assert.NotNull(s.RevokedAt));
        var perSession = (await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionRevoked))
            .Where(e => e.Reason() == SessionRevokedReasons.PasswordChanged).ToList();
        Assert.Equal(sessionFamily, Assert.Single(perSession).FamilyId); // the session row's own family
        var revokedAll = Assert.Single(
            await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll),
            e => e.Reason() == SessionRevokedReasons.PasswordChanged);
        Assert.Null(revokedAll.FamilyId);
    }

    [Fact]
    public async Task Bad_setup_passwords_on_a_membership_less_account_start_the_lockout_without_a_500()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        await DeleteMembershipAsync(host, userId);

        for (var attempt = 1; attempt < MaxFailedAccessAttempts; attempt++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, WrongPassword)).StatusCode);
        }

        Assert.Equal((HttpStatusCode)423, (await host.SetupAsync(token, WrongPassword)).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.SetupAsync(token, password)).StatusCode);
        Assert.Null(Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted)).FamilyId);
    }

    [Fact]
    public async Task Bad_confirm_codes_on_a_membership_less_account_are_counted_to_the_lockout_without_a_500()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        await DeleteMembershipAsync(host, userId);

        for (var attempt = 1; attempt < MaxFailedAccessAttempts; attempt++)
        {
            var response = await host.ConfirmAsync(token, host.WrongCode(secret));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(attempt, (await host.UserAsync(userId)).AccessFailedCount);
        }

        Assert.Equal((HttpStatusCode)423, (await host.ConfirmAsync(token, host.WrongCode(secret))).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
        var failed = await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed);
        Assert.All(failed, e => Assert.Null(e.FamilyId));
        Assert.Null(Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted)).FamilyId);
    }

    [Fact]
    public async Task Bad_regenerate_codes_on_a_membership_less_account_are_counted_to_the_lockout_without_a_500()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        await DeleteMembershipAsync(host, parent.UserId);

        for (var attempt = 1; attempt < MaxFailedAccessAttempts; attempt++)
        {
            var response = await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(attempt, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        }

        Assert.Equal((HttpStatusCode)423, (await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret))).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count); // not regenerated
        Assert.All(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed), e => Assert.Null(e.FamilyId));
        Assert.Null(Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted)).FamilyId);
    }

    /// <summary>
    /// Out of M-1's scope, pinned so the behaviour is explicit: an operator reset of a membership-less account is
    /// refused as a whole (<c>auth.mfa.reset</c> keeps a required family), so MFA, recovery codes, and sessions are
    /// untouched. Fail-closed; brief 10 defines what a reset of a removed member means.
    /// </summary>
    [Fact]
    public async Task Mfa_reset_of_a_membership_less_account_fails_closed_and_changes_nothing()
    {
        await using var host = MfaTestHost.Create(postgres, MfaTestHost.WithTestOperator());
        var parent = await host.EnrollAsync();
        await DeleteMembershipAsync(host, parent.UserId);

        await Assert.ThrowsAsync<ArgumentException>(() => host.ResetMfaAsync(parent.UserId, "SUP-1042"));

        Assert.True((await host.UserAsync(parent.UserId)).TwoFactorEnabled);
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count);
        Assert.Contains(await host.SessionsAsync(parent.UserId), s => s.RevokedAt is null);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaReset));
    }

    // ----- success paths: accepted behaviour is "fails closed with 500, no partial state" (final-round LOW-A) -----
    // The success audit rows keep a required FamilyId and the family is read from a membership that is gone, so the
    // audit write throws inside the transaction and everything rolls back. Brief 10 decides what a removed member
    // should get instead; these tests pin the interim behaviour so a change is a conscious one.

    [Fact]
    public async Task Correct_password_login_of_an_unenrolled_membership_less_account_fails_closed_with_no_session()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, _, _) = await host.RegisterAsync();
        await DeleteMembershipAsync(host, userId);
        var before = await SnapshotAsync(host, userId);

        var response = await host.Client.LoginAsync(email, password);

        await AssertFailsClosedAsync(response);
        await AssertNothingChangedAsync(host, userId, before);
        Assert.Empty(await host.AuditAsync(userId, AuthAuditEvents.LoginSucceeded));
    }

    [Fact]
    public async Task Correct_totp_code_on_login_mfa_of_a_membership_less_account_fails_closed_and_keeps_the_challenge()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        await DeleteMembershipAsync(host, parent.UserId);
        var before = await SnapshotAsync(host, parent.UserId);

        var response = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));

        await AssertFailsClosedAsync(response);
        await AssertNothingChangedAsync(host, parent.UserId, before);
        Assert.Null(Assert.Single(await host.ChallengesAsync(parent.UserId)).ConsumedAt);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.LoginSucceeded));
    }

    [Fact]
    public async Task Correct_recovery_code_on_login_mfa_of_a_membership_less_account_fails_closed_and_stays_unused()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        await DeleteMembershipAsync(host, parent.UserId);
        var before = await SnapshotAsync(host, parent.UserId);

        var response = await host.LoginMfaAsync(mfaToken, recoveryCode: parent.RecoveryCodes[0]);

        await AssertFailsClosedAsync(response);
        await AssertNothingChangedAsync(host, parent.UserId, before);
        Assert.Null(Assert.Single(await host.ChallengesAsync(parent.UserId)).ConsumedAt);
        Assert.All(await host.RecoveryCodeRowsAsync(parent.UserId), c => Assert.Null(c.UsedAt));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodeUsed));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded));
    }

    [Fact]
    public async Task Correct_confirm_code_of_a_membership_less_account_fails_closed_and_leaves_mfa_disabled()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password); // setup succeeds; only confirm fails
        await DeleteMembershipAsync(host, userId);
        var before = await SnapshotAsync(host, userId);

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));

        await AssertFailsClosedAsync(response);
        await AssertNothingChangedAsync(host, userId, before);
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
        Assert.Empty(await host.RecoveryCodeRowsAsync(userId));
        Assert.Empty(await host.AuditAsync(userId, AuthAuditEvents.MfaTotpEnrolled));
    }

    [Fact]
    public async Task Correct_regenerate_code_of_a_membership_less_account_fails_closed_and_keeps_the_old_codes()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        await DeleteMembershipAsync(host, parent.UserId);
        var before = await SnapshotAsync(host, parent.UserId);

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        await AssertFailsClosedAsync(response);
        await AssertNothingChangedAsync(host, parent.UserId, before);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
    }

    private sealed record Snapshot(
        int Sessions, int Audit, int AccessFailedCount, long? TotpLastUsedStep, bool TwoFactorEnabled, string[] RecoveryCodes);

    private static async Task<Snapshot> SnapshotAsync(MfaTestHost host, Guid userId)
    {
        var user = await host.UserAsync(userId);
        var codes = (await host.RecoveryCodeRowsAsync(userId))
            .Select(c => $"{Convert.ToHexString(c.CodeHash)}:{c.UsedAt is not null}").Order().ToArray();
        return new Snapshot(
            (await host.SessionsAsync(userId)).Count, (await host.AuditAsync(userId)).Count,
            user.AccessFailedCount, user.TotpLastUsedStep, user.TwoFactorEnabled, codes);
    }

    private static async Task AssertNothingChangedAsync(MfaTestHost host, Guid userId, Snapshot before)
    {
        var after = await SnapshotAsync(host, userId);
        Assert.Equal(before.Sessions, after.Sessions); // no new AuthSession
        Assert.Equal(before.Audit, after.Audit); // no success row, and no partial row
        Assert.Equal(before.AccessFailedCount, after.AccessFailedCount);
        Assert.Equal(before.TotpLastUsedStep, after.TotpLastUsedStep);
        Assert.Equal(before.TwoFactorEnabled, after.TwoFactorEnabled);
        Assert.Equal(before.RecoveryCodes, after.RecoveryCodes); // not replaced, not consumed
    }

    private static async Task AssertFailsClosedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"), "no refresh cookie may be issued");
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("accessToken", body);
        Assert.DoesNotContain("recoveryCodes", body);
        Assert.DoesNotContain("Exception", body);
        Assert.DoesNotContain("   at ", body); // no stack trace
        Assert.DoesNotContain("FamilyId", body);
        Assert.DoesNotContain("familyId", body);
    }

    private static async Task DeleteMembershipAsync(MfaTestHost host, Guid userId)
    {
        var deleted = await host.DbAsync(db => db.Database.ExecuteSqlRawAsync(
            """DELETE FROM identity.family_memberships WHERE "UserId" = {0}""", userId));
        Assert.Equal(1, deleted);
        Assert.False(await host.DbAsync(db => db.Set<FamilyMembership>().AnyAsync(m => m.UserId == userId)));
    }
}
