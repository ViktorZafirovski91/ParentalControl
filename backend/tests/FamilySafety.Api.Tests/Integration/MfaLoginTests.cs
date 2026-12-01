using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S7: <c>login/mfa</c>, recovery-code use, and the challenge caps (ADR-0002 "Login with MFA", checklist).</summary>
[Collection(PostgresCollection.Name)]
public class MfaLoginTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Login_mfa_with_a_totp_code_creates_a_full_session_and_resets_the_counter()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(parent.Email, "Wrong-password-1234")).StatusCode);
        var mfaToken = await host.ChallengeAsync(parent);
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount); // the password step does not reset (H1)

        var response = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.ReadJsonAsync();
        Assert.True(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.False(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        var token = body.GetProperty("accessToken").GetString()!;
        Assert.Equal(new[] { "pwd", "mfa" }, MfaTestHost.AmrOf(token));
        var sessionId = RefreshTestData.SessionIdOf(token);
        var session = Assert.Single(await host.SessionsAsync(parent.UserId), s => s.Id == sessionId);
        Assert.Equal(host.Clock.GetUtcNow(), session.MfaSatisfiedAt);
        Assert.Equal(session.CreatedAt + TimeSpan.FromDays(30), session.AbsoluteExpiresAt);

        var user = await host.UserAsync(parent.UserId);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Equal(TotpCodes.StepAt(host.Clock.GetUtcNow()), user.TotpLastUsedStep);
        var challenge = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(host.Clock.GetUtcNow(), challenge.ConsumedAt);
        var succeeded = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded));
        Assert.Equal("totp", succeeded.Str("method"));
        Assert.Equal(sessionId, succeeded.SessionId);

        // The MFA session refreshes and reaches ParentMfa endpoints.
        var refreshed = await host.Client.RefreshAsync(response.RefreshCookieValue());
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.Client.GetWithBearerAsync(MfaProbeStartupFilter.Route, token)).StatusCode);
    }

    [Fact]
    public async Task A_consumed_challenge_cannot_be_reused()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret))).StatusCode);
        host.NextStep();

        var again = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));

        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(again));
    }

    [Fact]
    public async Task A_replayed_code_is_rejected_and_two_parallel_uses_of_one_code_succeed_once()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var code = host.CurrentCode(parent.Secret);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), code)).StatusCode);

        var replay = await host.LoginMfaAsync(await host.ChallengeAsync(parent), code);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(replay));

        host.NextStep();
        var fresh = host.CurrentCode(parent.Secret);
        var tokens = new[] { await host.ChallengeAsync(parent), await host.ChallengeAsync(parent) };
        var parallel = await Task.WhenAll(tokens.Select(t => host.LoginMfaAsync(t, fresh)));

        Assert.Single(parallel, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Single(parallel, r => r.StatusCode == HttpStatusCode.Unauthorized);
        Assert.DoesNotContain(parallel, r => r.StatusCode == HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task A_wrong_code_counts_on_the_challenge_and_the_account_in_one_commit()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);

        var response = await host.LoginMfaAsync(mfaToken, host.WrongCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.InvalidMfaCode, body.GetProperty("code").GetString());
        Assert.Equal(4, body.GetProperty("attemptsRemaining").GetInt32());
        Assert.Null(response.RefreshCookieHeader());
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        Assert.Equal(1, Assert.Single(await host.ChallengesAsync(parent.UserId)).FailedAttempts);
        var failed = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Equal("bad_code", failed.Reason());
        Assert.Equal(4, failed.Int("attemptsRemaining"));
        Assert.Equal("anonymous", failed.ActorType);
    }

    [Fact]
    public async Task Five_wrong_codes_kill_the_challenge_even_for_a_correct_sixth_code()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        var wrong = host.WrongCode(parent.Secret);

        var remaining = new List<int>();
        for (var i = 0; i < 5; i++)
        {
            remaining.Add((await (await host.LoginMfaAsync(mfaToken, wrong)).ReadJsonAsync()).GetProperty("attemptsRemaining").GetInt32());
        }

        var sixth = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));

        Assert.Equal(new[] { 4, 3, 2, 1, 0 }, remaining);
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(sixth));
        Assert.Equal(5, (await host.UserAsync(parent.UserId)).AccessFailedCount); // the 6th was not counted
        Assert.Single(await host.SessionsAsync(parent.UserId), s => s.RevokedAt is null); // only the enrollment session
    }

    [Fact]
    public async Task Twenty_parallel_wrong_codes_on_one_challenge_count_exactly_five()
    {
        // 10 s lock wait (not the 2 s default): on a slow runner a queued request must not time out as contended.
        await using var host = MfaTestHost.Create(postgres, services: s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromSeconds(10)));
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        var wrong = host.WrongCode(parent.Secret);

        var responses = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => host.LoginMfaAsync(mfaToken, wrong)));
        var codes = await Task.WhenAll(responses.Select(MfaTestHost.CodeOf));

        Assert.DoesNotContain(responses, r => r.StatusCode == HttpStatusCode.InternalServerError);
        Assert.Equal(5, codes.Count(c => c == ProblemCodes.InvalidMfaCode));
        Assert.Equal(15, codes.Count(c => c == ProblemCodes.MfaChallengeExpired));
        Assert.Equal(5, Assert.Single(await host.ChallengesAsync(parent.UserId)).FailedAttempts);
        Assert.Equal(5, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        Assert.Equal(5, (await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed)).Count);
    }

    [Fact]
    public async Task A_fourth_password_success_kills_the_oldest_live_challenge()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var tokens = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            tokens.Add(await host.ChallengeAsync(parent));
            host.Clock.Advance(TimeSpan.FromSeconds(1));
        }

        var now = host.Clock.GetUtcNow();
        var challenges = await host.ChallengesAsync(parent.UserId);
        Assert.Equal(4, challenges.Count);
        Assert.Equal(3, challenges.Count(c => MfaChallenges.IsLive(c, now)));
        Assert.False(MfaChallenges.IsLive(challenges[0], now)); // the oldest

        var oldest = await host.LoginMfaAsync(tokens[0], host.CurrentCode(parent.Secret));
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(oldest));
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount); // a killed challenge counts nothing
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(tokens[1], host.CurrentCode(parent.Secret))).StatusCode);
    }

    [Fact]
    public async Task A_challenge_expires_after_five_minutes_on_the_injected_clock()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var early = await host.ChallengeAsync(parent);
        var late = await host.ChallengeAsync(parent);

        host.Clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(early, host.CurrentCode(parent.Secret))).StatusCode);
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        host.NextStep();
        var expired = await host.LoginMfaAsync(late, host.CurrentCode(parent.Secret));

        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(expired));
    }

    public static TheoryData<string?> MalformedTokens => new()
    {
        null,
        "",
        "garbage",
        new string('A', 42) + "+", // right length, outside the base64url alphabet
        new string('A', 42) + "!",
        new string('A', 44),
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), // well-formed but unknown
    };

    [Theory]
    [MemberData(nameof(MalformedTokens))]
    public async Task Malformed_or_unknown_mfa_tokens_are_challenge_expired_never_500(string? mfaToken)
    {
        await using var host = MfaTestHost.Create(postgres);

        var response = await host.LoginMfaAsync(mfaToken, "123456");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(response));
    }

    [Fact]
    public async Task Exactly_one_of_code_or_recovery_code_is_required()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);

        var neither = await host.LoginMfaAsync(mfaToken);
        var both = await host.LoginMfaAsync(mfaToken, "123456", parent.RecoveryCodes[0]);

        Assert.Equal(HttpStatusCode.BadRequest, neither.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, both.StatusCode);
        Assert.Equal(ProblemCodes.ValidationFailed, await MfaTestHost.CodeOf(both));
        Assert.Equal(0, Assert.Single(await host.ChallengesAsync(parent.UserId)).FailedAttempts);
    }

    // ----- recovery codes -----

    [Fact]
    public async Task A_recovery_code_signs_in_once_and_the_remaining_count_drops()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var code = parent.RecoveryCodes[3];

        var response = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: code);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var token = (await response.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        Assert.Equal(new[] { "pwd", "mfa" }, MfaTestHost.AmrOf(token));
        var me = await (await host.Client.GetWithBearerAsync(TestData.MeRoute, token)).ReadJsonAsync();
        Assert.Equal(9, me.GetProperty("mfa").GetProperty("recoveryCodesRemaining").GetInt32());
        Assert.Single(await host.RecoveryCodeRowsAsync(parent.UserId), r => r.UsedAt == host.Clock.GetUtcNow());
        Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodeUsed));
        Assert.Equal("recovery_code", Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeSucceeded)).Str("method"));

        var again = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: code);

        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(again));
        Assert.Equal("bad_recovery_code", Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed)).Reason());
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }

    [Fact]
    public async Task Recovery_code_input_is_normalized()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        // Lowercase, hyphens replaced by spaces, and every 1/0 written as l/o (I/L/O map back to 1/1/0).
        var sloppy = parent.RecoveryCodes[0].ToLowerInvariant().Replace('-', ' ').Replace('1', 'l').Replace('0', 'o');

        var response = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: sloppy);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task One_recovery_code_used_in_parallel_succeeds_once()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var tokens = new[] { await host.ChallengeAsync(parent), await host.ChallengeAsync(parent) };

        var responses = await Task.WhenAll(tokens.Select(t => host.LoginMfaAsync(t, recoveryCode: parent.RecoveryCodes[0])));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Unauthorized);
        Assert.Single(await host.RecoveryCodeRowsAsync(parent.UserId), r => r.UsedAt is not null);
    }

    [Fact]
    public async Task Login_mfa_presenting_an_old_cookie_revokes_its_session_as_logout()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var response = await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret), cookie: parent.Cookie);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var old = Assert.Single(await host.SessionsAsync(parent.UserId), s => s.Id == RefreshTestData.SessionIdOf(parent.AccessToken));
        Assert.Equal(SessionRevokedReasons.Logout, old.RevokedReason);
    }
}
