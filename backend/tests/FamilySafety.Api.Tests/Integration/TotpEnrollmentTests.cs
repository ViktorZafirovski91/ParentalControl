using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S6: TOTP setup and confirm (ADR-0002 "Enrollment flow" and the S6/S7 checklist), on a real Postgres.</summary>
[Collection(PostgresCollection.Name)]
public class TotpEnrollmentTests(PostgresFixture postgres)
{
    // ----- setup -----

    [Fact]
    public async Task Setup_returns_the_secret_and_uri_once_and_stores_only_a_user_bound_ciphertext()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, token, _) = await host.RegisterAsync();

        var response = await host.SetupAsync(token, password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Null(response.RefreshCookieHeader());
        var body = await response.ReadJsonAsync();
        var secret = body.GetProperty("secret").GetString()!;
        Assert.Equal(20, Base32Encoding.ToBytes(secret).Length);
        Assert.Equal(
            $"otpauth://totp/FamilySafety:{Uri.EscapeDataString(email)}?secret={secret}&issuer=FamilySafety&algorithm=SHA1&digits=6&period=30",
            body.GetProperty("otpauthUri").GetString());
        Assert.Equal(host.Clock.GetUtcNow() + TimeSpan.FromMinutes(15), body.GetProperty("expiresAt").GetDateTimeOffset());

        var user = await host.UserAsync(userId);
        Assert.False(user.TwoFactorEnabled);
        Assert.Null(user.TotpSecretProtected);
        Assert.NotNull(user.TotpPendingSecretProtected);
        Assert.DoesNotContain(secret, user.TotpPendingSecretProtected, StringComparison.OrdinalIgnoreCase);
        var protector = host.Factory.Services.GetRequiredService<TotpSecretProtector>();
        Assert.True(protector.TryUnprotect(userId, user.TotpPendingSecretProtected, out var stored));
        Assert.Equal(Base32Encoding.ToBytes(secret), stored);
        Assert.False(protector.TryUnprotect(Guid.NewGuid(), user.TotpPendingSecretProtected, out _)); // per-user sub-purpose
        Assert.Equal(0, user.AccessFailedCount);
    }

    [Fact]
    public async Task Setup_with_a_wrong_password_is_401_counted_and_audited_as_login_failed()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, _, token, _) = await host.RegisterAsync();

        var response = await host.SetupAsync(token, "Wrong-password-1234");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidCredentials, await MfaTestHost.CodeOf(response));
        var user = await host.UserAsync(userId);
        Assert.Equal(1, user.AccessFailedCount);
        Assert.Null(user.TotpPendingSecretProtected);
        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed));
        Assert.Equal("bad_password", failed.Reason());
        Assert.Equal("parent", failed.ActorType);
        Assert.Equal(RefreshTestData.SessionIdOf(token), failed.SessionId);
    }

    [Fact]
    public async Task Setup_without_a_password_is_400_and_over_long_is_401_uncounted()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, _, token, _) = await host.RegisterAsync();

        Assert.Equal(HttpStatusCode.BadRequest, (await host.PostAsync(MfaTestHost.SetupRoute, new { }, token)).StatusCode);
        var tooLong = await host.SetupAsync(token, new string('x', 129));

        Assert.Equal(HttpStatusCode.Unauthorized, tooLong.StatusCode);
        Assert.Equal(0, (await host.UserAsync(userId)).AccessFailedCount);
        Assert.Equal("password_too_long", Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed)).Reason());
    }

    [Fact]
    public async Task Setup_when_mfa_is_already_enabled_is_409()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var response = await host.SetupAsync(parent.AccessToken, parent.Password);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaAlreadyEnabled, await MfaTestHost.CodeOf(response));
        Assert.Null((await host.UserAsync(parent.UserId)).TotpPendingSecretProtected);
    }

    [Fact]
    public async Task A_second_setup_replaces_the_pending_secret()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (_, _, password, token, _) = await host.RegisterAsync();
        var first = await host.StartSetupAsync(token, password);
        var second = await host.StartSetupAsync(token, password);
        Assert.NotEqual(first, second);

        var withOld = await host.ConfirmAsync(token, host.CurrentCode(first));
        var withNew = await host.ConfirmAsync(token, host.CurrentCode(second));

        Assert.Equal(HttpStatusCode.Unauthorized, withOld.StatusCode);
        Assert.Equal(HttpStatusCode.OK, withNew.StatusCode);
    }

    // ----- confirm: the session replacement (ADR-0002 "Enrollment replaces the session", L-c) -----

    [Fact]
    public async Task Confirm_enables_mfa_and_revokes_every_session_in_the_same_commit_then_issues_a_new_mfa_session()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, tokenA, cookieA) = await host.RegisterAsync();
        var loginB = await host.Client.LoginAsync(email, password); // a second pre-enrollment session
        var cookieB = loginB.RefreshCookieValue();
        var sessionB = RefreshTestData.SessionIdOf((await loginB.ReadJsonAsync()).GetProperty("accessToken").GetString()!);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        var secret = await host.StartSetupAsync(tokenA, password);
        var code = host.CurrentCode(secret);

        var response = await host.ConfirmAsync(tokenA, code);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.True(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.False(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        var recoveryCodes = body.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToArray();
        Assert.Equal(10, recoveryCodes.Length);
        var newToken = body.GetProperty("accessToken").GetString()!;
        Assert.Equal(new[] { "pwd", "mfa" }, MfaTestHost.AmrOf(newToken));
        var newSessionId = RefreshTestData.SessionIdOf(newToken);
        Assert.NotEqual(RefreshTestData.SessionIdOf(tokenA), newSessionId);
        var newCookie = response.RefreshCookieValue();

        // Every pre-existing session was revoked with mfa_enrolled, at the same instant as the enrollment.
        var user = await host.UserAsync(userId);
        Assert.True(user.TwoFactorEnabled);
        Assert.Equal(host.Clock.GetUtcNow(), user.TotpEnabledAt);
        var sessions = await host.SessionsAsync(userId);
        Assert.All(sessions.Where(s => s.Id != newSessionId), s =>
        {
            Assert.Equal(SessionRevokedReasons.MfaEnrolled, s.RevokedReason);
            Assert.Equal(user.TotpEnabledAt, s.RevokedAt);
        });
        Assert.Contains(sessions, s => s.Id == sessionB);
        var fresh = Assert.Single(sessions, s => s.Id == newSessionId);
        Assert.Null(fresh.RevokedAt);
        Assert.Equal(user.TotpEnabledAt, fresh.MfaSatisfiedAt);
        Assert.Equal(fresh.CreatedAt + TimeSpan.FromDays(30), fresh.AbsoluteExpiresAt);

        // Old cookies are dead; the new one refreshes into an MFA token.
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(cookieA)));
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(cookieB)));
        var refreshed = await host.Client.RefreshAsync(newCookie);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.Equal(new[] { "pwd", "mfa" }, MfaTestHost.AmrOf((await refreshed.ReadJsonAsync()).GetProperty("accessToken").GetString()!));

        // Secret moved from pending to active, step recorded, counter reset at full authentication.
        Assert.Null(user.TotpPendingSecretProtected);
        Assert.Null(user.TotpPendingExpiresAt);
        Assert.True(host.Factory.Services.GetRequiredService<TotpSecretProtector>().TryUnprotect(userId, user.TotpSecretProtected, out var active));
        Assert.Equal(Base32Encoding.ToBytes(secret), active);
        Assert.Equal(TotpCodes.StepAt(host.Clock.GetUtcNow()), user.TotpLastUsedStep);
        Assert.Equal(0, user.AccessFailedCount);

        // Recovery codes stored only as hashes of the normalized codes.
        var rows = await host.RecoveryCodeRowsAsync(userId);
        Assert.Equal(10, rows.Count);
        Assert.Equal(
            recoveryCodes.Select(c => Convert.ToHexString(RecoveryCodes.Hash(c.Replace("-", "")))).Order(),
            rows.Select(r => Convert.ToHexString(r.CodeHash)).Order());

        // Audit: enrolled + revoked_all (count 2) + one session.revoked per session, all committed together.
        var enrolled = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.MfaTotpEnrolled));
        Assert.Equal(newSessionId, enrolled.SessionId);
        var revokedAll = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.SessionsRevokedAll));
        Assert.Equal("mfa_enrolled", revokedAll.Reason());
        Assert.Equal(2, revokedAll.Int("sessionsRevoked"));
        Assert.Equal(2, (await host.AuditAsync(userId, AuthAuditEvents.SessionRevoked)).Count(e => e.Reason() == "mfa_enrolled"));
    }

    [Fact]
    public async Task Me_reports_mfa_enabled_and_ten_recovery_codes_after_enrollment()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var me = await (await host.Client.GetWithBearerAsync(TestData.MeRoute, parent.AccessToken)).ReadJsonAsync();

        Assert.True(me.GetProperty("mfa").GetProperty("enabled").GetBoolean());
        Assert.Equal(10, me.GetProperty("mfa").GetProperty("recoveryCodesRemaining").GetInt32());
        Assert.False(me.GetProperty("mfaEnrollmentRequired").GetBoolean());
    }

    [Fact]
    public async Task Pwd_only_tokens_reach_setup_and_confirm_but_not_regenerate()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (_, _, password, token, _) = await host.RegisterAsync();
        Assert.Equal(new[] { "pwd" }, MfaTestHost.AmrOf(token));

        var setup = await host.SetupAsync(token, password);
        var confirm = await host.ConfirmAsync(token, "000000");

        Assert.NotEqual(HttpStatusCode.Forbidden, setup.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, confirm.StatusCode);
        var regenerate = await host.RegenerateAsync(token, "000000");
        Assert.Equal(HttpStatusCode.Forbidden, regenerate.StatusCode);
        Assert.Equal(ProblemCodes.MfaRequired, await MfaTestHost.CodeOf(regenerate));
    }

    // ----- confirm: preconditions (ADR-0002 order) -----

    [Fact]
    public async Task Confirm_with_a_revoked_sid_is_session_expired_and_enables_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(RefreshTestData.LogoutRoute, null, token)).StatusCode);

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(response));
        var user = await host.UserAsync(userId);
        Assert.False(user.TwoFactorEnabled);
        Assert.NotNull(user.TotpPendingSecretProtected);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Empty(await host.RecoveryCodeRowsAsync(userId));
    }

    [Fact]
    public async Task Confirm_with_an_expired_pre_enrollment_session_is_session_expired()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        host.Clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1)); // past the absolute pre-enrollment lifetime

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(response));
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
    }

    [Fact]
    public async Task Confirm_when_already_enabled_is_409_and_with_the_replaced_token_is_session_expired()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var withMfaToken = await host.ConfirmAsync(parent.AccessToken, host.CurrentCode(parent.Secret));
        var withOldToken = await host.ConfirmAsync(parent.PreEnrollmentAccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Conflict, withMfaToken.StatusCode);
        Assert.Equal(ProblemCodes.MfaAlreadyEnabled, await MfaTestHost.CodeOf(withMfaToken));
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(withOldToken));
        Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaTotpEnrolled));
    }

    [Fact]
    public async Task Confirm_without_setup_is_409_not_started_and_after_15_minutes_409_expired_uncounted()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();

        var notStarted = await host.ConfirmAsync(token, "123456");
        var secret = await host.StartSetupAsync(token, password);
        host.Clock.Advance(TimeSpan.FromMinutes(15));
        var expired = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.Equal(HttpStatusCode.Conflict, notStarted.StatusCode);
        Assert.Equal(ProblemCodes.MfaSetupNotStarted, await MfaTestHost.CodeOf(notStarted));
        Assert.Equal(HttpStatusCode.Conflict, expired.StatusCode);
        Assert.Equal(ProblemCodes.MfaSetupExpired, await MfaTestHost.CodeOf(expired));
        var user = await host.UserAsync(userId);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(0, user.AccessFailedCount);
    }

    [Fact]
    public async Task Confirm_just_before_the_pending_expiry_succeeds()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (_, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        host.Clock.Advance(TimeSpan.FromMinutes(15) - TimeSpan.FromSeconds(1));

        Assert.Equal(HttpStatusCode.OK, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);
    }

    [Fact]
    public async Task Wrong_confirm_code_is_401_invalid_mfa_code_counted_and_audited()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);

        var response = await host.ConfirmAsync(token, host.WrongCode(secret));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.InvalidMfaCode, body.GetProperty("code").GetString());
        Assert.False(body.TryGetProperty("attemptsRemaining", out _)); // only login/mfa has a challenge budget
        var user = await host.UserAsync(userId);
        Assert.Equal(1, user.AccessFailedCount);
        Assert.False(user.TwoFactorEnabled);
        var failed = Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Equal("bad_code", failed.Reason());
        Assert.Equal("parent", failed.ActorType);
        Assert.Null((await host.SessionsAsync(userId)).Single().RevokedAt);
    }

    [Fact]
    public async Task Two_parallel_valid_confirms_enable_once()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        var code = host.CurrentCode(secret);

        var responses = await Task.WhenAll(host.ConfirmAsync(token, code), host.ConfirmAsync(token, code));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        var loser = Assert.Single(responses, r => r.StatusCode != HttpStatusCode.OK);
        Assert.Contains(await MfaTestHost.CodeOf(loser), new[] { ProblemCodes.MfaAlreadyEnabled, ProblemCodes.SessionExpired });
        Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.MfaTotpEnrolled));
        Assert.Single(await host.SessionsAsync(userId), s => s.RevokedAt is null);
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(userId)).Count);
    }

    [Fact]
    public async Task The_confirm_code_cannot_be_replayed_at_login_mfa_in_the_same_step()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        var code = host.CurrentCode(secret);
        Assert.Equal(HttpStatusCode.OK, (await host.ConfirmAsync(token, code)).StatusCode);
        var login = await (await host.Client.LoginAsync(email, password)).ReadJsonAsync();
        var mfaToken = login.GetProperty("mfaToken").GetString()!;

        var replay = await host.LoginMfaAsync(mfaToken, code);
        var previousStep = await host.LoginMfaAsync(mfaToken, MfaTestHost.CodeAt(secret, host.Clock.GetUtcNow().AddSeconds(-30)));

        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(replay));
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(previousStep));
        Assert.Equal(2, (await host.UserAsync(userId)).AccessFailedCount); // replays are counted failures
        host.NextStep();
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(mfaToken, host.CurrentCode(secret))).StatusCode);
        Assert.Equal(0, (await host.UserAsync(userId)).AccessFailedCount);
    }

    [Fact]
    public async Task A_secret_copied_into_another_users_row_cannot_be_used_and_fails_closed()
    {
        await using var host = MfaTestHost.Create(postgres);
        var a = await host.EnrollAsync();
        var b = await host.EnrollAsync();
        var aCiphertext = (await host.UserAsync(a.UserId)).TotpSecretProtected;
        await host.DbAsync(db => db.Users.Where(u => u.Id == b.UserId)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.TotpSecretProtected, aCiphertext)));
        var mfaToken = await host.ChallengeAsync(b);

        var withACode = await host.LoginMfaAsync(mfaToken, host.CurrentCode(a.Secret));
        var withBCode = await host.LoginMfaAsync(mfaToken, host.CurrentCode(b.Secret));

        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(withACode));
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(withBCode));
        Assert.Contains(host.Logs.Records, r => r.EventId.Id == 1037 && r.Text.Contains(b.UserId.ToString()));
        Assert.Equal(2, (await host.UserAsync(b.UserId)).AccessFailedCount);
    }
}
