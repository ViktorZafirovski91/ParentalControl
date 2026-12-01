using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S6/S7 review fixes (ADR-0002): regenerate requires a live session (QA S6S7-1, security L-1, code review #2);
/// the recovery-code path requires <c>TwoFactorEnabled</c> (code review #1); every challenge kill stores
/// <c>ExpiresAt = CreatedAt</c> (code review #3); MFA audit events carry <c>FamilyId</c> (security L-3).
/// </summary>
[Collection(PostgresCollection.Name)]
public class S6S7ReviewFixTests(PostgresFixture postgres)
{
    private static Guid FamilyIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("fid").GetString()!);

    // ----- regenerate requires a live session -----

    [Fact]
    public async Task Regenerate_after_logout_all_is_session_expired_with_codes_untouched_and_nothing_counted()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var rowsBefore = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray();
        var stepBefore = (await host.UserAsync(parent.UserId)).TotpLastUsedStep;
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(RefreshTestData.LogoutAllRoute, null, parent.AccessToken)).StatusCode);

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(response));
        Assert.Equal(rowsBefore, (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray());
        var user = await host.UserAsync(parent.UserId);
        Assert.Equal(stepBefore, user.TotpLastUsedStep);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
    }

    [Fact]
    public async Task Regenerate_on_an_idle_expired_session_is_session_expired()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        host.Clock.Advance(TimeSpan.FromDays(7) + TimeSpan.FromMinutes(1)); // past the 7-day idle timeout

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(response));
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count(r => r.UsedAt is null));
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }

    // ----- recovery codes require TwoFactorEnabled -----

    [Fact]
    public async Task Recovery_code_rows_left_while_mfa_is_off_never_mint_a_session()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        var sessionsBefore = (await host.SessionsAsync(parent.UserId)).Count;

        // MFA off with the code rows and a live challenge left behind (what a partial or buggy reset would leave).
        await host.DbAsync(db => db.Users.Where(u => u.Id == parent.UserId).ExecuteUpdateAsync(s => s.SetProperty(u => u.TwoFactorEnabled, false)));

        var response = await host.LoginMfaAsync(mfaToken, recoveryCode: parent.RecoveryCodes[0]);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(response));
        Assert.Null(response.RefreshCookieHeader());
        Assert.Equal(sessionsBefore, (await host.SessionsAsync(parent.UserId)).Count);
        Assert.All(await host.RecoveryCodeRowsAsync(parent.UserId), r => Assert.Null(r.UsedAt));
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount); // a dead challenge counts nothing
        Assert.Null(Assert.Single(await host.ChallengesAsync(parent.UserId)).ConsumedAt);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodeUsed));
    }

    [Fact]
    public async Task The_verifier_refuses_a_recovery_code_when_mfa_is_off_on_the_locked_user()
    {
        // The verifier's own guard, independent of the login flow's dead-challenge check.
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        Assert.True(await UseRecoveryCodeUnderLockAsync(host, parent.UserId, parent.RecoveryCodes[0])); // control: MFA on

        await host.DbAsync(db => db.Users.Where(u => u.Id == parent.UserId).ExecuteUpdateAsync(s => s.SetProperty(u => u.TwoFactorEnabled, false)));
        Assert.False(await UseRecoveryCodeUnderLockAsync(host, parent.UserId, parent.RecoveryCodes[1]));

        var rows = await host.RecoveryCodeRowsAsync(parent.UserId);
        Assert.Equal(1, rows.Count(r => r.UsedAt is not null)); // only the control code
    }

    private static async Task<bool> UseRecoveryCodeUnderLockAsync(MfaTestHost host, Guid userId, string recoveryCode)
    {
        await using var scope = host.Factory.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync(u => u.Id == userId);
        await using var attempt = await services.GetRequiredService<AccountAttemptGuard>()
            .BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
        Assert.NotNull(attempt);
        var used = await services.GetRequiredService<MfaCodeVerifier>().UseRecoveryCodeAsync(attempt, recoveryCode, host.Clock.GetUtcNow());
        await attempt.CommitAsync(CancellationToken.None);
        return used;
    }

    // ----- challenge kill = ExpiresAt = CreatedAt -----

    [Fact]
    public async Task The_five_attempt_cap_kills_the_challenge_with_expires_at_equal_to_created_at()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        var wrong = host.WrongCode(parent.Secret);
        for (var i = 0; i < 4; i++)
        {
            await host.LoginMfaAsync(mfaToken, wrong);
        }

        var beforeCap = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(beforeCap.CreatedAt + TimeSpan.FromMinutes(5), beforeCap.ExpiresAt); // 4 failures: still the normal expiry

        await host.LoginMfaAsync(mfaToken, wrong);

        var killed = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(5, killed.FailedAttempts);
        Assert.Equal(killed.CreatedAt, killed.ExpiresAt);
    }

    [Fact]
    public async Task The_outstanding_cap_kill_holds_against_a_lagging_clock_on_another_node()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var oldestToken = await host.ChallengeAsync(parent);
        var createdAt = Assert.Single(await host.ChallengesAsync(parent.UserId)).CreatedAt;

        // Three more password successes 3 minutes later kill the oldest (outstanding cap of 3).
        host.Clock.Advance(TimeSpan.FromMinutes(3));
        for (var i = 0; i < 3; i++)
        {
            await host.ChallengeAsync(parent);
        }

        var killed = (await host.ChallengesAsync(parent.UserId))[0];
        Assert.Equal(createdAt, killed.CreatedAt);
        Assert.Equal(killed.CreatedAt, killed.ExpiresAt);

        // A second node whose clock lags the killing node by 2 minutes (after the challenge was created, before the
        // kill). With "ExpiresAt = now of the killer" it would still see the challenge as live and accept a code.
        await using var lagging = MfaTestHost.Create(postgres);
        var laggingNow = createdAt + TimeSpan.FromMinutes(1);
        Assert.True(lagging.Clock.GetUtcNow() <= laggingNow);
        lagging.Clock.SetUtcNow(laggingNow);

        var response = await lagging.LoginMfaAsync(oldestToken, recoveryCode: parent.RecoveryCodes[0]);

        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(response));
        Assert.All(await host.RecoveryCodeRowsAsync(parent.UserId), r => Assert.Null(r.UsedAt));
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }

    [Fact]
    public async Task Reset_kills_every_unconsumed_challenge_with_expires_at_equal_to_created_at_and_leaves_consumed_ones()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret))).StatusCode);
        var consumedBefore = Assert.Single(await host.ChallengesAsync(parent.UserId));
        await host.ChallengeAsync(parent);
        await host.ChallengeAsync(parent);

        await using (var scope = host.Factory.Services.CreateAsyncScope())
        {
            Assert.Equal(MfaResetResult.Reset, await scope.ServiceProvider.GetRequiredService<MfaReset>().ResetAsync(parent.UserId, "SUP-2026-0101", CancellationToken.None));
        }

        var challenges = await host.ChallengesAsync(parent.UserId);
        var consumed = Assert.Single(challenges, c => c.ConsumedAt is not null);
        Assert.Equal(consumedBefore.ExpiresAt, consumed.ExpiresAt);
        var killed = challenges.Where(c => c.ConsumedAt is null).ToList();
        Assert.Equal(2, killed.Count);
        Assert.All(killed, c => Assert.Equal(c.CreatedAt, c.ExpiresAt));
    }

    // ----- FamilyId on MFA audit events -----

    [Fact]
    public async Task Mfa_failure_and_regeneration_events_carry_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);

        // confirm: wrong code
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var familyId = FamilyIdOf(token);
        var secret = await host.StartSetupAsync(token, password);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(await host.ConfirmAsync(token, host.WrongCode(secret))));
        var confirmFailed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Equal(familyId, confirmFailed.FamilyId);

        // login/mfa: wrong code (anonymous actor, family still recorded)
        var parent = await host.EnrollAsync();
        var parentFamily = FamilyIdOf(parent.AccessToken);
        await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.WrongCode(parent.Secret));

        // regenerate: wrong code, then success
        await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret));
        Assert.Equal(HttpStatusCode.OK, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);

        var failed = await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(2, failed.Count);
        Assert.Contains(failed, e => e.ActorType == "anonymous");
        Assert.Contains(failed, e => e.ActorType == "parent");
        Assert.All(failed, e => Assert.Equal(parentFamily, e.FamilyId));
        Assert.Equal(parentFamily, Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated)).FamilyId);
    }

    [Fact]
    public async Task A_lockout_started_by_an_mfa_step_carries_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var wrong = host.WrongCode(parent.Secret);
        for (var i = 0; i < 10; i++)
        {
            await host.RegenerateAsync(parent.AccessToken, wrong);
        }

        var lockout = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted));
        Assert.Equal(FamilyIdOf(parent.AccessToken), lockout.FamilyId);
    }
}
