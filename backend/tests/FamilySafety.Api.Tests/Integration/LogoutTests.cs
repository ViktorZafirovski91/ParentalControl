using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S5: logout (idempotent 204), logout-all, RevokeAllSessions transaction contract, pre-enrollment reach.</summary>
[Collection(PostgresCollection.Name)]
public class LogoutTests(PostgresFixture postgres)
{
    private readonly HttpClient _client = postgres.Factory.CreateManualCookieClient();

    private async Task<List<AuditEvent>> AuditAsync(Func<AuditEvent, bool> filter)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var all = await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuditEvent>().AsNoTracking()
            .Where(a => a.EventType.StartsWith("auth.session")).ToListAsync();
        return all.Where(filter).ToList();
    }

    private static Guid UserIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);

    [Fact]
    public async Task Logout_with_the_cookie_revokes_the_session_clears_the_cookie_and_is_idempotent()
    {
        var (_, _, accessToken, cookie) = await _client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        var first = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie);

        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.True(first.ClearsRefreshCookie());
        Assert.True(first.Headers.CacheControl?.NoStore);
        var session = await postgres.Factory.SessionAsync(sessionId);
        Assert.Equal(SessionRevokedReasons.Logout, session.RevokedReason);
        Assert.Single(await AuditAsync(a => a.SessionId == sessionId && a.EventType == "auth.session.revoked"));

        var second = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie);

        Assert.Equal(HttpStatusCode.NoContent, second.StatusCode);
        Assert.True(second.ClearsRefreshCookie());
        Assert.Single(await AuditAsync(a => a.SessionId == sessionId && a.EventType == "auth.session.revoked"));
        Assert.Equal(ProblemCodes.SessionExpired, (await (await _client.RefreshAsync(cookie)).ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Logout_with_only_a_bearer_revokes_the_session_of_its_sid()
    {
        var (_, _, accessToken, _) = await _client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        var response = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, null, accessToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(SessionRevokedReasons.Logout, (await postgres.Factory.SessionAsync(sessionId)).RevokedReason);
    }

    [Fact]
    public async Task Logout_with_nothing_or_garbage_is_still_204_and_clears_the_cookie()
    {
        foreach (var cookie in new[] { null, "garbage", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" })
        {
            var response = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie, bearer: "not-a-jwt");
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.True(response.ClearsRefreshCookie());
        }
    }

    [Fact]
    public async Task A_bearer_cannot_log_out_another_users_session_through_a_forged_sid()
    {
        var (_, _, victimToken, _) = await _client.RegisterWithCookieAsync();
        var victimSession = RefreshTestData.SessionIdOf(victimToken);
        // Validly signed (test key) but for a different user: its sid points at the victim's session.
        var attacker = new TokenForge { Amr = ["pwd"], SessionId = victimSession }.Create();

        var response = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, null, attacker);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null((await postgres.Factory.SessionAsync(victimSession)).RevokedAt);
    }

    [Fact]
    public async Task Logout_all_revokes_every_session_of_the_user_with_one_audit_event()
    {
        var (email, password, accessToken, cookie) = await _client.RegisterWithCookieAsync();
        var login = await _client.LoginAsync(email, password);
        var secondCookie = login.RefreshCookieValue();
        var userId = UserIdOf(accessToken);

        var response = await _client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.True(response.ClearsRefreshCookie());
        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var sessions = await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuthSession>().AsNoTracking()
                .Where(s => s.UserId == userId).ToListAsync();
            Assert.Equal(2, sessions.Count);
            Assert.All(sessions, s => Assert.Equal(SessionRevokedReasons.LogoutAll, s.RevokedReason));
        }

        var audit = Assert.Single(await AuditAsync(a => a.ActorUserId == userId && a.EventType == "auth.sessions.revoked_all"));
        var data = System.Text.Json.JsonDocument.Parse(audit.Data).RootElement; // jsonb normalizes spacing
        Assert.Equal(2, data.GetProperty("sessionsRevoked").GetInt32());
        Assert.Contains("logout_all", audit.Data, StringComparison.Ordinal);
        foreach (var c in new[] { cookie, secondCookie })
        {
            Assert.Equal(ProblemCodes.SessionExpired, (await (await _client.RefreshAsync(c)).ReadJsonAsync()).GetProperty("code").GetString());
        }
    }

    [Fact]
    public async Task Logout_all_requires_a_bearer()
    {
        var response = await _client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Pre_enrollment_session_is_not_rejected_with_mfa_required_on_refresh_logout_and_logout_all()
    {
        var (_, _, accessToken, cookie) = await _client.RegisterWithCookieAsync();

        var refresh = await _client.RefreshAsync(cookie);
        var newToken = (await refresh.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        var logout = await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, refresh.RefreshCookieValue());
        var (_, _, otherToken, _) = await _client.RegisterWithCookieAsync();
        var logoutAll = await _client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, otherToken);

        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        Assert.Equal(new[] { "pwd" }, TokenForge.DecodeSegment(newToken, 1).GetProperty("amr").EnumerateArray().Select(a => a.GetString()).ToArray());
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, logoutAll.StatusCode);
        Assert.NotNull(accessToken);
    }

    /// <summary>ADR-0001 accepted risk: an access token of a revoked session stays valid until it expires (max 10 min).</summary>
    [Fact]
    public async Task Access_token_of_a_revoked_session_stays_valid_until_expiry_accepted_risk()
    {
        var (_, _, accessToken, cookie) = await _client.RegisterWithCookieAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await _client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await _client.GetWithBearerAsync(TestData.MeRoute, accessToken)).StatusCode);
    }

    [Fact]
    public async Task Revoke_all_joins_an_ambient_transaction_and_rolls_back_with_it()
    {
        var (_, _, accessToken, _) = await _client.RegisterWithCookieAsync();
        var userId = UserIdOf(accessToken);
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            await using var transaction = await db.Database.BeginTransactionAsync();

            var count = await revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.MfaReset, AuditActorType.System, CancellationToken.None);

            Assert.Equal(1, count);
            Assert.Same(transaction, db.Database.CurrentTransaction); // no nested transaction was started
            Assert.True(db.ChangeTracker.HasChanges()); // the audit event waits for the caller's SaveChanges
            await transaction.RollbackAsync();
        }

        Assert.Null((await postgres.Factory.SessionAsync(sessionId)).RevokedAt);
        Assert.Empty(await AuditAsync(a => a.ActorUserId == userId && a.EventType == "auth.sessions.revoked_all"));

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            await using var transaction = await db.Database.BeginTransactionAsync();
            await revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.MfaReset, AuditActorType.System, CancellationToken.None);
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }

        Assert.Equal(SessionRevokedReasons.MfaReset, (await postgres.Factory.SessionAsync(sessionId)).RevokedReason);
        Assert.Single(await AuditAsync(a => a.ActorUserId == userId && a.EventType == "auth.sessions.revoked_all"));
    }

    [Fact]
    public async Task Revoke_all_without_an_ambient_transaction_commits_on_its_own()
    {
        var (_, _, accessToken, _) = await _client.RegisterWithCookieAsync();
        var userId = UserIdOf(accessToken);

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            Assert.Equal(1, await revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.Admin, AuditActorType.System, CancellationToken.None));
            Assert.Equal(0, await revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.Admin, AuditActorType.System, CancellationToken.None));
        }

        Assert.Equal(SessionRevokedReasons.Admin, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(accessToken))).RevokedReason);
        // M-2: the second call revoked nothing, so it writes no revoked_all row.
        Assert.Single(await AuditAsync(a => a.ActorUserId == userId && a.EventType == "auth.sessions.revoked_all"));
    }
}
