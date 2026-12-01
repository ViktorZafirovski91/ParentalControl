using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S6/S7 re-gate fixes: <c>FamilyId</c> on setup password failures and on the password-login lockout (code review
/// low, security N-3); regenerate with MFA off is 403 <c>mfa_required</c> (ADR-0002 "Recovery codes"); and the
/// ADR-0002 test-list items for setup with a revoked session, a clock-free reset kill, and the MFA-off guard on
/// the TOTP path of <c>login/mfa</c>.
/// </summary>
[Collection(PostgresCollection.Name)]
public class S6S7GateFixTests(PostgresFixture postgres)
{
    private static Guid FamilyIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("fid").GetString()!);

    private static Task SetMfaOffAsync(MfaTestHost host, Guid userId) =>
        host.DbAsync(db => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s.SetProperty(u => u.TwoFactorEnabled, false)));

    // ----- FamilyId on setup's auth.login.failed, one test per reason -----

    [Fact]
    public async Task Setup_bad_password_failure_carries_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, _, token, _) = await host.RegisterAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, "Not-The-Password-42!")).StatusCode);

        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed));
        Assert.Equal("bad_password", failed.Reason());
        Assert.Equal(FamilyIdOf(token), failed.FamilyId);
        Assert.NotNull(failed.SessionId);
    }

    [Fact]
    public async Task Setup_locked_failure_carries_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        await host.DbAsync(db => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.LockoutEnd, host.Clock.GetUtcNow() + TimeSpan.FromMinutes(15))
            .SetProperty(u => u.AccessFailedCount, 3)));

        Assert.Equal((HttpStatusCode)423, (await host.SetupAsync(token, password)).StatusCode);

        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed));
        Assert.Equal("locked", failed.Reason());
        Assert.Equal(FamilyIdOf(token), failed.FamilyId);
    }

    [Fact]
    public async Task Setup_password_too_long_failure_carries_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, _, token, _) = await host.RegisterAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SetupAsync(token, new string('x', 129))).StatusCode);

        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed));
        Assert.Equal("password_too_long", failed.Reason());
        Assert.Equal(FamilyIdOf(token), failed.FamilyId);
    }

    [Fact]
    public async Task Setup_contended_failure_carries_the_family_id_read_after_the_rollback()
    {
        await using var host = MfaTestHost.Create(postgres, services: s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromMilliseconds(200)));
        var (userId, _, password, token, _) = await host.RegisterAsync();

        HttpResponseMessage response;
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userId))
        {
            response = await host.SetupAsync(token, password);
        }

        Assert.Equal(ProblemCodes.InvalidCredentials, await MfaTestHost.CodeOf(response));
        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed));
        Assert.Equal("contended", failed.Reason());
        Assert.Equal(FamilyIdOf(token), failed.FamilyId);
    }

    [Fact]
    public async Task A_lockout_started_by_password_login_carries_the_family_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, _, token, _) = await host.RegisterAsync();
        for (var i = 0; i < 10; i++)
        {
            await host.Client.LoginAsync(email, "Wrong-Password-123!");
        }

        var lockout = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted));
        Assert.Equal("anonymous", lockout.ActorType);
        Assert.Equal(FamilyIdOf(token), lockout.FamilyId);
        Assert.Null(lockout.SessionId);
    }

    // ----- regenerate with MFA off under the lock -----

    [Fact]
    public async Task Regenerate_when_the_reloaded_account_has_mfa_off_is_403_mfa_required_and_counts_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var rowsBefore = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray();
        var stepBefore = (await host.UserAsync(parent.UserId)).TotpLastUsedStep;
        await SetMfaOffAsync(host, parent.UserId); // the session stays live; the token still carries amr mfa

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaRequired, await MfaTestHost.CodeOf(response));
        var user = await host.UserAsync(parent.UserId);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Equal(stepBefore, user.TotpLastUsedStep);
        Assert.Equal(rowsBefore, (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray());
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted));
    }

    [Fact]
    public async Task The_policy_level_and_the_endpoint_level_mfa_required_403_have_identical_bodies()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (_, _, _, pwdOnlyToken, _) = await host.RegisterAsync();
        var parent = await host.EnrollAsync();
        await SetMfaOffAsync(host, parent.UserId);

        var policy = await host.RegenerateAsync(pwdOnlyToken, "123456"); // MfaRequiredResultHandler
        var endpoint = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret)); // AuthProblems.MfaRequired

        Assert.Equal(HttpStatusCode.Forbidden, policy.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, endpoint.StatusCode);
        Assert.Equal(policy.Content.Headers.ContentType?.MediaType, endpoint.Content.Headers.ContentType?.MediaType);
        var policyBody = StableBody(await policy.ReadJsonAsync());
        Assert.Equal(policyBody, StableBody(await endpoint.ReadJsonAsync()));
        Assert.Contains("code=\"" + ProblemCodes.MfaRequired + "\"", policyBody, StringComparison.Ordinal);
    }

    /// <summary>The body without the per-request trace id.</summary>
    private static string StableBody(System.Text.Json.JsonElement body) =>
        string.Join(",", body.EnumerateObject().Where(p => p.Name != ApiProblem.TraceIdExtension).OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => p.Name + "=" + p.Value.GetRawText()));

    // ----- setup with a revoked session's token, before enrollment -----

    [Fact]
    public async Task Setup_with_a_revoked_sessions_token_still_returns_a_secret_but_confirm_with_it_is_session_expired()
    {
        // ADR-0002: setup has no live-sid check (it only stores a 15-minute pending secret behind the password);
        // confirm re-checks the sid, so the revoked session cannot turn the pending secret into MFA.
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(RefreshTestData.LogoutRoute, null, token)).StatusCode);
        Assert.NotNull(Assert.Single(await host.SessionsAsync(userId)).RevokedAt);

        var secret = await host.StartSetupAsync(token, password);
        Assert.False(string.IsNullOrEmpty(secret));
        Assert.NotNull((await host.UserAsync(userId)).TotpPendingSecretProtected);

        var confirm = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.Equal(HttpStatusCode.Unauthorized, confirm.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(confirm));
        var user = await host.UserAsync(userId);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Empty(await host.RecoveryCodeRowsAsync(userId));
        Assert.Single(await host.SessionsAsync(userId)); // no new session minted
    }

    // ----- manual reset kill values do not depend on any clock -----

    [Fact]
    public async Task Reset_kills_challenges_created_far_behind_and_far_ahead_of_the_wall_clock_with_expires_at_equal_to_created_at()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret))).StatusCode);
        var consumedBefore = Assert.Single(await host.ChallengesAsync(parent.UserId));

        // Far behind: a challenge moved ten years into the past (still unconsumed, long since expired by time).
        await host.ChallengeAsync(parent);
        var behind = (await host.ChallengesAsync(parent.UserId)).Single(c => c.Id != consumedBefore.Id);
        var behindCreated = behind.CreatedAt - TimeSpan.FromDays(3650);
        await host.DbAsync(db => db.Set<MfaChallenge>().Where(c => c.Id == behind.Id).ExecuteUpdateAsync(s => s
            .SetProperty(c => c.CreatedAt, behindCreated)
            .SetProperty(c => c.ExpiresAt, behindCreated + TimeSpan.FromMinutes(5))));

        // Far ahead: a challenge created on a clock ten years in the future.
        host.Clock.Advance(TimeSpan.FromDays(3650));
        await host.ChallengeAsync(parent);

        // The reset runs on a different host whose clock is the real time: far ahead of one, far behind the other.
        await using var resetHost = MfaTestHost.Create(postgres);
        await using (var scope = resetHost.Factory.Services.CreateAsyncScope())
        {
            Assert.Equal(MfaResetResult.Reset, await scope.ServiceProvider.GetRequiredService<MfaReset>()
                .ResetAsync(parent.UserId, "SUP-2026-0102", CancellationToken.None));
        }

        var challenges = await host.ChallengesAsync(parent.UserId);
        Assert.Equal(3, challenges.Count);
        var consumed = Assert.Single(challenges, c => c.ConsumedAt is not null);
        Assert.Equal(consumedBefore.CreatedAt, consumed.CreatedAt);
        Assert.Equal(consumedBefore.ExpiresAt, consumed.ExpiresAt);
        var killed = challenges.Where(c => c.ConsumedAt is null).ToList();
        Assert.Equal(2, killed.Count);
        Assert.Contains(killed, c => c.CreatedAt == behindCreated);
        Assert.Contains(killed, c => c.CreatedAt > DateTimeOffset.UtcNow + TimeSpan.FromDays(3000));
        Assert.All(killed, c => Assert.Equal(c.CreatedAt, c.ExpiresAt));
    }

    // ----- MFA-off guard on the TOTP path -----

    [Fact]
    public async Task Login_mfa_with_a_totp_code_when_the_reloaded_account_has_mfa_off_is_challenge_expired_and_counts_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        var sessionsBefore = (await host.SessionsAsync(parent.UserId)).Count;
        var stepBefore = (await host.UserAsync(parent.UserId)).TotpLastUsedStep;
        await SetMfaOffAsync(host, parent.UserId); // the TOTP secret stays, so a correct code would otherwise verify

        var response = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(response));
        Assert.Null(response.RefreshCookieHeader());
        Assert.Equal(sessionsBefore, (await host.SessionsAsync(parent.UserId)).Count);
        var user = await host.UserAsync(parent.UserId);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Equal(stepBefore, user.TotpLastUsedStep);
        var challenge = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(0, challenge.FailedAttempts);
        Assert.Null(challenge.ConsumedAt);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
    }

    [Fact]
    public async Task The_verifier_refuses_a_totp_code_when_mfa_is_off_on_the_locked_user()
    {
        // The verifier's own guard, independent of the login flow's dead-challenge check.
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        Assert.True(await VerifyTotpUnderLockAsync(host, parent.UserId, host.CurrentCode(parent.Secret))); // control: MFA on
        var stepAfterControl = (await host.UserAsync(parent.UserId)).TotpLastUsedStep;

        host.NextStep();
        await SetMfaOffAsync(host, parent.UserId);
        Assert.False(await VerifyTotpUnderLockAsync(host, parent.UserId, host.CurrentCode(parent.Secret)));

        Assert.Equal(stepAfterControl, (await host.UserAsync(parent.UserId)).TotpLastUsedStep);
    }

    private static async Task<bool> VerifyTotpUnderLockAsync(MfaTestHost host, Guid userId, string code)
    {
        await using var scope = host.Factory.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<AppDbContext>();
        var user = await db.Users.SingleAsync(u => u.Id == userId);
        await using var attempt = await services.GetRequiredService<AccountAttemptGuard>()
            .BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
        Assert.NotNull(attempt);
        var verified = await services.GetRequiredService<MfaCodeVerifier>().VerifyActiveTotpAsync(attempt, code, host.Clock.GetUtcNow());
        await attempt.CommitAsync(CancellationToken.None);
        return verified;
    }
}
