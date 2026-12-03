using System.Data.Common;
using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S7: the manual MFA reset service operation (ADR-0002 "Manual MFA reset", ADR-0001 revocation rules).</summary>
[Collection(PostgresCollection.Name)]
public class MfaResetTests(PostgresFixture postgres)
{
    private const string Ticket = "SUP-20260042";

    private static Task<MfaResetResult> ResetAsync(MfaTestHost host, Guid userId, string ticket = Ticket) =>
        host.ResetMfaAsync(userId, ticket);

    private static MfaTestHost Host(PostgresFixture postgres, Action<IServiceCollection>? services = null) =>
        MfaTestHost.Create(postgres, MfaTestHost.WithTestOperator(), services);

    [Fact]
    public async Task Reset_revokes_every_session_in_the_same_commit_kills_challenges_and_leads_back_to_enrollment()
    {
        await using var host = Host(postgres);
        var parent = await host.EnrollAsync();
        var login = await host.LoginMfaAsync(await host.ChallengeAsync(parent), host.CurrentCode(parent.Secret));
        var secondCookie = login.RefreshCookieValue();
        var pendingChallenge = await host.ChallengeAsync(parent);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(parent.Email, "Wrong-password-1234")).StatusCode);

        Assert.Equal(MfaResetResult.Reset, await ResetAsync(host, parent.UserId));

        var user = await host.UserAsync(parent.UserId);
        Assert.False(user.TwoFactorEnabled);
        Assert.Null(user.TotpSecretProtected);
        Assert.Null(user.TotpPendingSecretProtected);
        Assert.Null(user.TotpPendingExpiresAt);
        Assert.Null(user.TotpEnabledAt);
        Assert.Null(user.TotpLastUsedStep);
        Assert.Equal(1, user.AccessFailedCount); // the lockout counter is not touched
        Assert.Empty(await host.RecoveryCodeRowsAsync(parent.UserId));

        var now = host.Clock.GetUtcNow();
        var sessions = await host.SessionsAsync(parent.UserId);
        var revokedNow = sessions.Where(s => s.RevokedReason == "mfa_reset").ToList();
        Assert.Equal(2, revokedNow.Count); // the enrollment session and the login/mfa session
        Assert.All(revokedNow, s => Assert.Equal(now, s.RevokedAt));
        Assert.DoesNotContain(sessions, s => s.RevokedAt is null);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(parent.Cookie)));
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(await host.Client.RefreshAsync(secondCookie)));
        Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(await host.LoginMfaAsync(pendingChallenge, host.CurrentCode(parent.Secret))));

        var reset = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaReset));
        Assert.Equal("operator", reset.ActorType);
        Assert.Equal(MfaTestHost.TestOperatorId, reset.Str("operatorId"));
        Assert.Equal("reset", reset.Str("step"));
        Assert.Equal(Ticket, reset.Reason());
        var revokedAll = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll), e => e.Reason() == "mfa_reset");
        Assert.Equal(2, revokedAll.Int("sessionsRevoked"));
        // credentialChange: true. One auth.session.revoked per session actually revoked, naming exactly those
        // sessions, with the reset's actor and the family (as the confirm tests assert for mfa_enrolled).
        var perSession = (await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionRevoked)).Where(e => e.Reason() == "mfa_reset").ToList();
        Assert.Equal(2, perSession.Count);
        Assert.Equal(revokedNow.Select(s => s.Id).Order(), perSession.Select(e => e.SessionId!.Value).Order());
        Assert.All(perSession, e => Assert.Equal("system", e.ActorType));
        Assert.All(perSession, e => Assert.Equal(reset.FamilyId, e.FamilyId));
        Assert.NotNull(reset.FamilyId);

        // The next login is a pre-enrollment login, and re-enrollment works with a new secret.
        var next = await host.Client.LoginAsync(parent.Email, parent.Password);
        var body = await next.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.True(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        var token = body.GetProperty("accessToken").GetString()!;
        var me = await (await host.Client.GetWithBearerAsync(TestData.MeRoute, token)).ReadJsonAsync();
        Assert.True(me.GetProperty("mfaEnrollmentRequired").GetBoolean());
        var secret = await host.StartSetupAsync(token, parent.Password);
        Assert.NotEqual(parent.Secret, secret);
        Assert.Equal(HttpStatusCode.OK, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);
    }

    [Fact]
    public async Task Reset_without_live_sessions_still_audits_revoked_all_with_zero()
    {
        await using var host = Host(postgres);
        var parent = await host.EnrollAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(RefreshTestData.LogoutAllRoute, null, parent.AccessToken)).StatusCode);

        Assert.Equal(MfaResetResult.Reset, await ResetAsync(host, parent.UserId));

        var revokedAll = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll), e => e.Reason() == "mfa_reset");
        Assert.Equal(0, revokedAll.Int("sessionsRevoked"));
        Assert.DoesNotContain(await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionRevoked), e => e.Reason() == "mfa_reset");
    }

    [Fact]
    public async Task A_failed_commit_rolls_back_the_reset_and_the_revocation_together()
    {
        var failCommit = new FailingCommitInterceptor();
        await using var host = Host(postgres, services: s => s.ConfigureDbContext<AppDbContext>(o => o.AddInterceptors(failCommit)));
        var parent = await host.EnrollAsync();
        failCommit.Armed = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() => ResetAsync(host, parent.UserId));
        failCommit.Armed = false;

        Assert.True((await host.UserAsync(parent.UserId)).TwoFactorEnabled);
        Assert.Equal(10, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count);
        Assert.Contains(await host.SessionsAsync(parent.UserId), s => s.RevokedAt is null);
        Assert.Equal(HttpStatusCode.OK, (await host.Client.RefreshAsync(parent.Cookie)).StatusCode);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaReset));
        Assert.DoesNotContain(host.Logs.Records, r => r.EventId.Id is 1021 && r.Text.Contains("mfa_reset", StringComparison.Ordinal));
        Assert.DoesNotContain(host.Logs.Records, r => r.EventId.Id is 1036);
    }

    [Fact]
    public async Task Reset_under_contention_changes_nothing()
    {
        await using var host = Host(postgres, services: s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromMilliseconds(200)));
        var parent = await host.EnrollAsync();

        MfaResetResult result;
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", parent.UserId))
        {
            result = await ResetAsync(host, parent.UserId);
        }

        Assert.Equal(MfaResetResult.Contended, result);
        Assert.True((await host.UserAsync(parent.UserId)).TwoFactorEnabled);
        Assert.Equal(HttpStatusCode.OK, (await host.Client.RefreshAsync(parent.Cookie)).StatusCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("parent@example.test")]
    [InlineData("called the parent, verified")]
    public async Task Free_text_ticket_references_are_refused_before_any_change(string ticket)
    {
        await using var host = Host(postgres);
        var parent = await host.EnrollAsync();

        await Assert.ThrowsAsync<ArgumentException>(() => ResetAsync(host, parent.UserId, ticket));

        Assert.True((await host.UserAsync(parent.UserId)).TwoFactorEnabled);
    }

    [Fact]
    public async Task Reset_of_an_unknown_user_reports_not_found()
    {
        await using var host = Host(postgres);

        Assert.Equal(MfaResetResult.UserNotFound, await ResetAsync(host, Guid.NewGuid()));
    }

    [Fact]
    public async Task Refresh_of_an_mfa_session_after_reset_and_re_enrollment_is_rejected()
    {
        // L-c: the boolean H2 check alone would miss reset + re-enroll; the same-commit revocation catches it.
        await using var host = Host(postgres);
        var parent = await host.EnrollAsync();
        Assert.Equal(MfaResetResult.Reset, await ResetAsync(host, parent.UserId));
        var token = (await (await host.Client.LoginAsync(parent.Email, parent.Password)).ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        var secret = await host.StartSetupAsync(token, parent.Password);
        Assert.Equal(HttpStatusCode.OK, (await host.ConfirmAsync(token, host.CurrentCode(secret))).StatusCode);

        var refresh = await host.Client.RefreshAsync(parent.Cookie);

        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(refresh));
    }

    private sealed class FailingCommitInterceptor : DbTransactionInterceptor
    {
        public volatile bool Armed;

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default) =>
            Armed ? throw new InvalidOperationException("simulated commit failure") : ValueTask.FromResult(result);
    }
}
