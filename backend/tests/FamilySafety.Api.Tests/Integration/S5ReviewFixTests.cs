using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S5 review fixes: deterministic races around the refresh consume (code review #2, #3, L-b), the credential
/// re-check in the login guard (#1), lock contention inside an attempt scope (M-3), logout-all limits and audit
/// (M-2), log-after-commit (#6), and logout/login session hygiene (L-d, L-e).
/// </summary>
[Collection(PostgresCollection.Name)]
public class S5ReviewFixTests(PostgresFixture postgres)
{
    private static async Task<T> WithDbAsync<T>(WebApplicationFactory<Program> factory, Func<AppDbContext, Task<T>> work)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    private static Task<List<AuditEvent>> AuditAsync(WebApplicationFactory<Program> factory, Guid userId, string eventType) =>
        WithDbAsync(factory, db => db.Set<AuditEvent>().AsNoTracking()
            .Where(a => a.ActorUserId == userId && a.EventType == eventType).ToListAsync());

    private static Guid UserIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);

    private async Task ExecuteSqlAsync(string sql, params (string Name, object Value)[] parameters)
    {
        await using var connection = new NpgsqlConnection(postgres.ConnectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        await command.ExecuteNonQueryAsync();
    }

    private (ApiFactory Host, WebApplicationFactory<Program> Factory) HostWithInterceptors(
        Dictionary<string, string?> config, params IInterceptor[] interceptors)
    {
        var host = postgres.CreateFactory(config);
        return (host, host.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.ConfigureDbContext<AppDbContext>(o => o.AddInterceptors(interceptors)))));
    }

    private static Task<HttpResponseMessage> PostJsonWithCookieAsync(HttpClient client, string route, object body, string? cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route) { Content = JsonContent.Create(body) };
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", $"{RefreshTokenCookie.Name}={cookie}");
        }

        return client.SendAsync(request);
    }

    // ----- Code review #2 / #3, security L-b: the window just before the consume UPDATE -----

    [Fact]
    public async Task Session_revoked_just_before_the_consume_is_session_expired_with_the_token_unconsumed()
    {
        var hook = new BeforeConsumeHook();
        var (host, factory) = HostWithInterceptors([], hook);
        await using var _ = host;
        await using var __ = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        hook.Arm(() => ExecuteSqlAsync(
            "UPDATE identity.auth_sessions SET \"RevokedAt\" = now(), \"RevokedReason\" = 'admin' WHERE \"Id\" = @id", ("id", sessionId)));

        var response = await client.RefreshAsync(cookie);

        Assert.True(hook.Fired, "the hook must run between the reads and the consume UPDATE");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(response.ClearsRefreshCookie());
        var tokens = await WithDbAsync(factory, db => db.Set<RefreshToken>().AsNoTracking().Where(t => t.SessionId == sessionId).ToListAsync());
        var token = Assert.Single(tokens); // no successor row
        Assert.Null(token.ConsumedAt); // the consume was rolled back
        Assert.Null(token.ReplacedById);
    }

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("00:00:15")]
    public async Task Losing_the_consume_race_is_always_superseded_never_reuse(string grace)
    {
        // The winner's ConsumedAt is a day old, far outside any grace window: only the race-loser branch
        // (conditional UPDATE matched 0 rows) can make this superseded rather than reuse.
        var hook = new BeforeConsumeHook();
        var (host, factory) = HostWithInterceptors(new() { ["Auth:Session:RotationGracePeriod"] = grace }, hook);
        await using var _ = host;
        await using var __ = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var userId = UserIdOf(accessToken);
        hook.Arm(() => ExecuteSqlAsync(
            "UPDATE identity.refresh_tokens SET \"ConsumedAt\" = now() - interval '1 day' WHERE \"SessionId\" = @id", ("id", sessionId)));

        var response = await client.RefreshAsync(cookie);

        Assert.True(hook.Fired);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.RefreshTokenSuperseded, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Null(response.RefreshCookieHeader()); // superseded leaves the cookie alone
        Assert.Null((await factory.SessionAsync(sessionId)).RevokedAt);
        Assert.Single(await AuditAsync(factory, userId, AuthAuditEvents.RefreshSuperseded));
        Assert.Empty(await AuditAsync(factory, userId, AuthAuditEvents.RefreshReuseDetected));
        Assert.Single(await WithDbAsync(factory, db => db.Set<RefreshToken>().AsNoTracking().Where(t => t.SessionId == sessionId).ToListAsync()));
    }

    [Fact]
    public async Task Session_deleted_just_before_the_consume_is_invalid_token_not_500()
    {
        var hook = new BeforeConsumeHook();
        var (host, factory) = HostWithInterceptors([], hook);
        await using var _ = host;
        await using var __ = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        hook.Arm(() => ExecuteSqlAsync("DELETE FROM identity.auth_sessions WHERE \"Id\" = @id", ("id", sessionId))); // cascades to the token

        var response = await client.RefreshAsync(cookie);

        Assert.True(hook.Fired);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(response.ClearsRefreshCookie());
    }

    [Fact]
    public async Task Sequential_replay_with_grace_zero_is_still_reuse()
    {
        // Grace 0 removes the time window for replays, but not the race-loser rule above.
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?> { ["Auth:Session:RotationGracePeriod"] = "00:00:00" });
        var client = factory.CreateManualCookieClient();
        var (_, _, _, cookie) = await client.RegisterWithCookieAsync();
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookie)).StatusCode);
        await Task.Delay(5); // strictly after the consume

        var replay = await client.RefreshAsync(cookie);

        Assert.Equal(ProblemCodes.RefreshTokenReused, (await replay.ReadJsonAsync()).GetProperty("code").GetString());
    }

    // ----- Code review #1: the credential re-check under the lock -----

    [Fact]
    public async Task Password_changed_during_verification_is_verified_again_and_counted_as_bad_password()
    {
        var hasher = new MutatingPasswordHasher(postgres.ConnectionString, MutatingPasswordHasher.Mode.ChangePasswordOnce);
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(_ => hasher))));
        var client = factory.CreateApiClient();
        var (email, oldPassword, accessToken) = await client.RegisterParentAsync();
        var userId = UserIdOf(accessToken);
        hasher.Target = userId;

        var response = await client.LoginAsync(email, oldPassword);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(2, hasher.Verifications); // round 1 against the old hash, round 2 against the new one
        Assert.Equal(1, await WithDbAsync(factory, db => db.Users.Where(u => u.Id == userId).Select(u => u.AccessFailedCount).SingleAsync()));
        var failed = Assert.Single(await AuditAsync(factory, userId, AuthAuditEvents.LoginFailed));
        Assert.Contains(AuthAuditEvents.LoginFailedReasons.BadPassword, failed.Data, StringComparison.Ordinal);
        Assert.Empty(await AuditAsync(factory, userId, AuthAuditEvents.LoginSucceeded));

        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, MutatingPasswordHasher.NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Security_stamp_changing_every_round_fails_closed_as_contended_without_counting()
    {
        var hasher = new MutatingPasswordHasher(postgres.ConnectionString, MutatingPasswordHasher.Mode.ChangeStampEveryRound);
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(_ => hasher))));
        var client = factory.CreateApiClient();
        var (email, password, accessToken) = await client.RegisterParentAsync();
        var userId = UserIdOf(accessToken);
        hasher.Target = userId;

        var response = await client.LoginAsync(email, password);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidCredentials, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Null(response.RefreshCookieHeader());
        Assert.Equal(2, hasher.Verifications);
        Assert.Equal(0, await WithDbAsync(factory, db => db.Users.Where(u => u.Id == userId).Select(u => u.AccessFailedCount).SingleAsync()));
        var failed = Assert.Single(await AuditAsync(factory, userId, AuthAuditEvents.LoginFailed));
        Assert.Contains(AuthAuditEvents.LoginFailedReasons.Contended, failed.Data, StringComparison.Ordinal);
    }

    // ----- Security M-3 / code review #7: lock waits inside an attempt scope -----

    [Fact]
    public async Task Revocation_inside_an_attempt_scope_maps_a_session_row_lock_timeout_to_contended()
    {
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromMilliseconds(200))));
        var (_, _, accessToken, _) = await factory.CreateManualCookieClient().RegisterWithCookieAsync();
        var userId = UserIdOf(accessToken);
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        // A concurrent refresh/logout holds the session row.
        await using var connection = new NpgsqlConnection(postgres.ConnectionString);
        await connection.OpenAsync();
        await using var blocker = await connection.BeginTransactionAsync();
        await using (var command = new NpgsqlCommand("SELECT 1 FROM identity.auth_sessions WHERE \"Id\" = @id FOR UPDATE", connection, blocker))
        {
            command.Parameters.AddWithValue("id", sessionId);
            await command.ExecuteNonQueryAsync();
        }

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            var user = await db.Users.SingleAsync(u => u.Id == userId);
            await using var attempt = await scope.ServiceProvider.GetRequiredService<AccountAttemptGuard>()
                .BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
            Assert.NotNull(attempt);

            await Assert.ThrowsAsync<AccountAttemptContendedException>(() => attempt.ExecuteAsync(() =>
                revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.PasswordChanged, AuditActorType.Parent, CancellationToken.None)));
        }

        await blocker.RollbackAsync();
        Assert.Null((await factory.SessionAsync(sessionId)).RevokedAt);
    }

    [Fact]
    public async Task Revocation_inside_an_attempt_scope_commits_with_the_scope_when_uncontended()
    {
        var (_, _, accessToken, _) = await postgres.Factory.CreateManualCookieClient().RegisterWithCookieAsync();
        var userId = UserIdOf(accessToken);

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            var user = await db.Users.SingleAsync(u => u.Id == userId);
            await using var attempt = await scope.ServiceProvider.GetRequiredService<AccountAttemptGuard>()
                .BeginAsync(user, CredentialSnapshot.Of(user), CancellationToken.None);
            Assert.NotNull(attempt);

            var count = await attempt.ExecuteAsync(() =>
                revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.PasswordChanged, AuditActorType.Parent, CancellationToken.None));
            await attempt.CommitAsync(CancellationToken.None);

            Assert.Equal(1, count);
        }

        Assert.Equal(SessionRevokedReasons.PasswordChanged, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(accessToken))).RevokedReason);
        Assert.Single(await AuditAsync(postgres.Factory, userId, AuthAuditEvents.SessionsRevokedAll));
    }

    // ----- Security M-2: logout-all rate limit and no empty audit -----

    [Fact]
    public async Task Logout_all_shares_the_auth_refresh_limit()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Refresh:PermitLimit"] = "3",
            ["Auth:RateLimits:Refresh:Window"] = "00:01:00",
        });
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, _) = await client.RegisterWithCookieAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken)).StatusCode);
        var rejected = await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.Equal(ProblemCodes.RateLimited, (await rejected.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Repeated_logout_all_writes_one_revoked_all_audit()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, _) = await client.RegisterWithCookieAsync();
        var userId = UserIdOf(accessToken);

        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken)).StatusCode);

        Assert.Single(await AuditAsync(postgres.Factory, userId, AuthAuditEvents.SessionsRevokedAll));
    }

    // ----- Code review #6: log only after commit -----

    [Fact]
    public async Task A_failed_commit_logs_no_revocation()
    {
        var failCommit = new FailingCommitInterceptor();
        var (host, factory) = HostWithInterceptors([], failCommit);
        await using var _ = host;
        await using var __ = factory;
        var (_, _, accessToken, _) = await factory.CreateManualCookieClient().RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var userId = UserIdOf(accessToken);

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            failCommit.Armed = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                revocation.RevokeSessionAsync(sessionId, SessionRevokedReasons.Admin, AuditActorType.System, CancellationToken.None));
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                revocation.RevokeAllSessionsAsync(userId, SessionRevokedReasons.Admin, AuditActorType.System, CancellationToken.None));
            failCommit.Armed = false;
        }

        Assert.Null((await factory.SessionAsync(sessionId)).RevokedAt);
        Assert.DoesNotContain(host.Logs.Records, r => r.EventId.Id is 1020 or 1021 && (r.Text.Contains(sessionId.ToString()) || r.Text.Contains(userId.ToString())));
    }

    [Fact]
    public async Task Ambient_revocation_logs_staged_not_revoked()
    {
        await using var host = postgres.CreateFactory(new Dictionary<string, string?>());
        var (_, _, accessToken, _) = await host.CreateManualCookieClient().RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var userId = UserIdOf(accessToken);

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var revocation = scope.ServiceProvider.GetRequiredService<SessionRevocation>();
            await using var transaction = await db.Database.BeginTransactionAsync();
            Assert.True(await revocation.RevokeSessionAsync(sessionId, SessionRevokedReasons.Admin, AuditActorType.System, CancellationToken.None));
            await transaction.RollbackAsync();
        }

        Assert.Contains(host.Logs.Records, r => r.EventId.Id == 1024 && r.Text.Contains(sessionId.ToString()));
        Assert.DoesNotContain(host.Logs.Records, r => r.EventId.Id == 1020 && r.Text.Contains(sessionId.ToString()));
        Assert.Null((await host.SessionAsync(sessionId)).RevokedAt);
        Assert.Empty(await AuditAsync(host, userId, AuthAuditEvents.SessionRevoked));
    }

    // ----- Security L-d: logout revokes both sessions of the same user -----

    [Fact]
    public async Task Logout_with_a_cookie_and_a_bearer_of_two_sessions_of_one_user_revokes_both()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, password, tokenA, cookieA) = await client.RegisterWithCookieAsync();
        var login = await client.LoginAsync(email, password);
        var tokenB = (await login.ReadJsonAsync()).GetProperty("accessToken").GetString()!;

        var response = await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookieA, tokenB);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(SessionRevokedReasons.Logout, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(tokenA))).RevokedReason);
        Assert.Equal(SessionRevokedReasons.Logout, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(tokenB))).RevokedReason);
    }

    // ----- Security L-e: login/register revoke the session of the replaced cookie -----

    [Fact]
    public async Task Login_presenting_an_old_cookie_revokes_its_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, password, oldToken, oldCookie) = await client.RegisterWithCookieAsync();

        var login = await PostJsonWithCookieAsync(client, "/api/auth/login", new { email, password }, oldCookie);

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var newToken = (await login.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        Assert.Equal(SessionRevokedReasons.Logout, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(oldToken))).RevokedReason);
        Assert.Null((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(newToken))).RevokedAt);
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(login.RefreshCookieValue())).StatusCode);
    }

    [Fact]
    public async Task Register_presenting_another_accounts_cookie_revokes_that_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, oldToken, oldCookie) = await client.RegisterWithCookieAsync();

        var register = await PostJsonWithCookieAsync(client, "/api/auth/register",
            new { email = TestData.UniqueEmail(), password = TestData.StrongPassword() }, oldCookie);

        Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        Assert.Equal(SessionRevokedReasons.Logout, (await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(oldToken))).RevokedReason);
    }

    [Fact]
    public async Task Failed_login_or_a_garbage_cookie_revokes_nothing()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, password, oldToken, oldCookie) = await client.RegisterWithCookieAsync();

        var failed = await PostJsonWithCookieAsync(client, "/api/auth/login", new { email, password = "Wrong-password-1234" }, oldCookie);
        var garbage = await PostJsonWithCookieAsync(client, "/api/auth/login", new { email, password }, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+");

        Assert.Equal(HttpStatusCode.Unauthorized, failed.StatusCode);
        Assert.Equal(HttpStatusCode.OK, garbage.StatusCode);
        Assert.Null((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(oldToken))).RevokedAt);
    }

    // ----- Test doubles -----

    /// <summary>Runs a hook once, just before the refresh consume UPDATE (after token/session reads and H2).</summary>
    private sealed class BeforeConsumeHook : DbCommandInterceptor
    {
        private Func<Task>? _hook;

        public bool Fired { get; private set; }

        public void Arm(Func<Task> hook) => _hook = hook;

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var sql = command.CommandText;
            if (sql.StartsWith("UPDATE identity.refresh_tokens", StringComparison.Ordinal)
                && sql.Contains("\"ReplacedById\"", StringComparison.Ordinal)
                && Interlocked.Exchange(ref _hook, null) is { } hook)
            {
                await hook();
                Fired = true;
            }

            return result;
        }
    }

    private sealed class FailingCommitInterceptor : DbTransactionInterceptor
    {
        public volatile bool Armed;

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default) =>
            Armed ? throw new InvalidOperationException("simulated commit failure") : ValueTask.FromResult(result);
    }

    /// <summary>Changes the target user's credential over a separate connection while a password is verified.</summary>
    private sealed class MutatingPasswordHasher(string connectionString, MutatingPasswordHasher.Mode mode) : IPasswordHasher<ParentUser>
    {
        public const string NewPassword = "Changed-Kettle-Password-42";

        public enum Mode { ChangePasswordOnce, ChangeStampEveryRound }

        private readonly PasswordHasher<ParentUser> _inner = new();
        private int _verifications;
        private bool _changed;

        public Guid Target { get; set; }

        public int Verifications => _verifications;

        public string HashPassword(ParentUser user, string password) => _inner.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(ParentUser user, string hashedPassword, string providedPassword)
        {
            var result = _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
            if (Target == Guid.Empty || user.Id != Target)
            {
                return result;
            }

            Interlocked.Increment(ref _verifications);
            if (mode == Mode.ChangeStampEveryRound)
            {
                Execute("UPDATE identity.users SET \"SecurityStamp\" = @v WHERE \"Id\" = @id", Guid.NewGuid().ToString("N"));
            }
            else if (!_changed)
            {
                _changed = true;
                Execute("UPDATE identity.users SET \"PasswordHash\" = @v WHERE \"Id\" = @id", _inner.HashPassword(user, NewPassword));
            }

            return result;
        }

        private void Execute(string sql, string value)
        {
            using var connection = new NpgsqlConnection(connectionString);
            connection.Open();
            using var command = new NpgsqlCommand(sql, connection);
            command.Parameters.AddWithValue("v", value);
            command.Parameters.AddWithValue("id", Target);
            command.ExecuteNonQuery();
        }
    }
}
