using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S5: refresh rotation in the ADR-0001 order, grace/superseded (M3), reuse, expiry, H2 re-read, X2.</summary>
[Collection(PostgresCollection.Name)]
public class RefreshTests(PostgresFixture postgres)
{
    private static byte[] HashOf(string cookie) => SHA256.HashData(Base64Url.DecodeFromChars(cookie));

    private static async Task<List<AuditEvent>> AuditAsync(WebApplicationFactory<Program> factory, Guid sessionId, string eventType)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuditEvent>().AsNoTracking()
            .Where(a => a.SessionId == sessionId && a.EventType == eventType).ToListAsync();
    }

    private static async Task<T> WithDbAsync<T>(WebApplicationFactory<Program> factory, Func<AppDbContext, Task<T>> work)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    private static Task WithDbAsync(WebApplicationFactory<Program> factory, Func<AppDbContext, Task> work) =>
        WithDbAsync(factory, async db => { await work(db); return 0; });

    /// <summary>Host on the shared database with a fake clock (and optional config such as a short idle timeout).</summary>
    private (WebApplicationFactory<Program> Factory, FakeTimeProvider Clock) ClockedHost(Dictionary<string, string?>? config = null)
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var host = postgres.CreateFactory(config ?? new Dictionary<string, string?>());
        return (host.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(clock))), clock);
    }

    [Fact]
    public async Task Refresh_rotates_the_token_within_the_same_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookieA) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        var response = await client.RefreshAsync(cookieA);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.False(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.True(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        Assert.False(body.TryGetProperty("refreshToken", out _));
        var claims = TokenForge.DecodeSegment(body.GetProperty("accessToken").GetString()!, 1);
        Assert.Equal(sessionId.ToString(), claims.GetProperty("sid").GetString());
        Assert.Equal(new[] { "pwd" }, claims.GetProperty("amr").EnumerateArray().Select(a => a.GetString()).ToArray());

        var cookieB = response.RefreshCookieValue();
        Assert.NotEqual(cookieA, cookieB);
        var header = response.RefreshCookieHeader()!.ToLowerInvariant();
        Assert.Contains("httponly", header, StringComparison.Ordinal);
        Assert.Contains("samesite=strict", header, StringComparison.Ordinal);
        Assert.Contains("path=/api/auth", header, StringComparison.Ordinal);

        var (old, next) = await WithDbAsync(postgres.Factory, async db => (
            await db.Set<RefreshToken>().AsNoTracking().SingleAsync(t => t.TokenHash == HashOf(cookieA)),
            await db.Set<RefreshToken>().AsNoTracking().SingleAsync(t => t.TokenHash == HashOf(cookieB))));
        Assert.NotNull(old.ConsumedAt);
        Assert.Equal(next.Id, old.ReplacedById);
        Assert.Equal(sessionId, next.SessionId);
        Assert.Null(next.ConsumedAt);

        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookieB)).StatusCode);
        Assert.Empty(await AuditAsync(postgres.Factory, sessionId, "auth.refresh.superseded")); // routine refresh: no audit
    }

    [Fact]
    public async Task Replay_within_the_grace_window_is_superseded_without_tokens_cookie_or_revocation()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookieA) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var cookieB = (await client.RefreshAsync(cookieA)).RefreshCookieValue();

        // Just inside the 15 s window (Postgres stores ConsumedAt in microseconds, so the exact boundary is not portable).
        clock.Advance(TimeSpan.FromSeconds(15) - TimeSpan.FromMilliseconds(1));
        var replay = await client.RefreshAsync(cookieA);

        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.False(replay.Headers.Contains("Set-Cookie"));
        var problem = await replay.ReadJsonAsync();
        Assert.Equal(ProblemCodes.RefreshTokenSuperseded, problem.GetProperty("code").GetString());
        Assert.False(problem.TryGetProperty("accessToken", out _));
        Assert.Null((await factory.SessionAsync(sessionId)).RevokedAt);
        var audit = Assert.Single(await AuditAsync(factory, sessionId, "auth.refresh.superseded"));
        Assert.Equal("info", audit.Severity);
        Assert.Equal("failure", audit.Outcome);

        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookieB)).StatusCode);
    }

    [Fact]
    public async Task Replay_after_the_grace_window_revokes_the_session_and_kills_the_newer_token()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookieA) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var cookieB = (await client.RefreshAsync(cookieA)).RefreshCookieValue();

        clock.Advance(TimeSpan.FromSeconds(16));
        var replay = await client.RefreshAsync(cookieA);

        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Equal(ProblemCodes.RefreshTokenReused, (await replay.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(replay.ClearsRefreshCookie());
        var session = await factory.SessionAsync(sessionId);
        Assert.Equal(SessionRevokedReasons.ReuseDetected, session.RevokedReason);
        Assert.Equal("warning", Assert.Single(await AuditAsync(factory, sessionId, "auth.refresh.reuse_detected")).Severity);
        Assert.Single(await AuditAsync(factory, sessionId, "auth.session.revoked"));

        var newer = await client.RefreshAsync(cookieB);
        Assert.Equal(HttpStatusCode.Unauthorized, newer.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await newer.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(newer.ClearsRefreshCookie());
    }

    [Theory]
    [InlineData(2)]
    [InlineData(10)]
    public async Task Simultaneous_refreshes_of_one_token_yield_exactly_one_success(int parallel)
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        var responses = await Task.WhenAll(Enumerable.Range(0, parallel).Select(_ => client.RefreshAsync(cookie)));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);
        foreach (var loser in responses.Where(r => r.StatusCode != HttpStatusCode.OK))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, loser.StatusCode);
            Assert.Equal(ProblemCodes.RefreshTokenSuperseded, (await loser.ReadJsonAsync()).GetProperty("code").GetString());
            Assert.False(loser.Headers.Contains("Set-Cookie"));
        }

        var tokens = await WithDbAsync(postgres.Factory, db => db.Set<RefreshToken>().AsNoTracking().Where(t => t.SessionId == sessionId).ToListAsync());
        Assert.Equal(2, tokens.Count);
        Assert.Single(tokens, t => t.ConsumedAt is null);
        Assert.Null((await postgres.Factory.SessionAsync(sessionId)).RevokedAt);
    }

    [Fact]
    public async Task Idle_expiry_slides_on_refresh_and_ends_the_session_when_it_passes()
    {
        var (factory, clock) = ClockedHost(new() { ["Auth:Session:IdleTimeout"] = "00:10:00" });
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);

        clock.Advance(TimeSpan.FromMinutes(9));
        var first = await client.RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(clock.GetUtcNow() + TimeSpan.FromMinutes(10), (await factory.SessionAsync(sessionId)).IdleExpiresAt, TimeSpan.FromMilliseconds(1));

        clock.Advance(TimeSpan.FromMinutes(9)); // 18 min after creation: alive only because the idle expiry slid
        var second = await client.RefreshAsync(first.RefreshCookieValue());
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);

        clock.Advance(TimeSpan.FromMinutes(10)); // exactly at the idle expiry
        var expired = await client.RefreshAsync(second.RefreshCookieValue());
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await expired.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(expired.ClearsRefreshCookie());
    }

    [Fact]
    public async Task Pre_enrollment_session_is_never_extended_past_its_absolute_expiry()
    {
        var (factory, clock) = ClockedHost(new() { ["Auth:Session:IdleTimeout"] = "00:10:00" });
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var absolute = (await factory.SessionAsync(sessionId)).AbsoluteExpiresAt;

        // Keep refreshing every 9 minutes; at 54 minutes the idle expiry is capped at the 1 h absolute expiry.
        for (var i = 0; i < 6; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(9));
            var response = await client.RefreshAsync(cookie);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            cookie = response.RefreshCookieValue();
            var session = await factory.SessionAsync(sessionId);
            Assert.True(session.IdleExpiresAt <= session.AbsoluteExpiresAt);
            var maxAge = (int)(absolute - clock.GetUtcNow()).TotalSeconds;
            Assert.Contains($"max-age={maxAge}", response.RefreshCookieHeader()!, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(absolute, (await factory.SessionAsync(sessionId)).IdleExpiresAt, TimeSpan.FromMilliseconds(1));

        clock.Advance(TimeSpan.FromMinutes(6)); // 60 minutes: absolute expiry reached
        var expired = await client.RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await expired.ReadJsonAsync()).GetProperty("code").GetString());
    }

    /// <summary>
    /// Default lifetimes (7 d idle, 30 d absolute) on an MFA session. S5 cannot create one through the API (S7),
    /// so the session is seeded directly for an MFA-enabled user.
    /// </summary>
    [Fact]
    public async Task Mfa_session_uses_7_day_idle_and_30_day_absolute_expiry()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (email, _, _, _) = await client.RegisterWithCookieAsync();
        var (sessionId, cookie) = await SeedMfaSessionAsync(factory, email, clock.GetUtcNow());

        clock.Advance(TimeSpan.FromDays(6));
        var response = await client.RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadJsonAsync();
        Assert.True(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.False(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        Assert.Equal(new[] { "pwd", "mfa" },
            TokenForge.DecodeSegment(body.GetProperty("accessToken").GetString()!, 1).GetProperty("amr").EnumerateArray().Select(a => a.GetString()).ToArray());
        Assert.Equal(clock.GetUtcNow() + TimeSpan.FromDays(7), (await factory.SessionAsync(sessionId)).IdleExpiresAt, TimeSpan.FromMilliseconds(1));
        cookie = response.RefreshCookieValue();

        // Refresh every 6 days: alive at day 24, then the 30-day absolute expiry ends it.
        for (var day = 12; day <= 24; day += 6)
        {
            clock.Advance(TimeSpan.FromDays(6));
            var again = await client.RefreshAsync(cookie);
            Assert.Equal(HttpStatusCode.OK, again.StatusCode);
            cookie = again.RefreshCookieValue();
        }

        clock.Advance(TimeSpan.FromDays(6));
        Assert.Equal(ProblemCodes.SessionExpired, (await (await client.RefreshAsync(cookie)).ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Mfa_session_idle_for_more_than_7_days_expires()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (email, _, _, _) = await client.RegisterWithCookieAsync();
        var (_, cookie) = await SeedMfaSessionAsync(factory, email, clock.GetUtcNow());

        clock.Advance(TimeSpan.FromDays(7));

        Assert.Equal(ProblemCodes.SessionExpired, (await (await client.RefreshAsync(cookie)).ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-token")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // well-formed, unknown
    public async Task Missing_malformed_or_unknown_cookie_is_invalid_refresh_token_and_clears_it(string? cookie)
    {
        var response = await postgres.Factory.CreateManualCookieClient().RefreshAsync(cookie);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(response.ClearsRefreshCookie());
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Refresh_after_the_membership_is_deleted_revokes_the_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var userId = Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);
        await WithDbAsync(postgres.Factory, db => db.Set<FamilyMembership>().Where(m => m.UserId == userId).ExecuteDeleteAsync());

        var response = await client.RefreshAsync(cookie);

        await AssertSessionEndedAsync(response, sessionId, SessionRevokedReasons.MembershipChanged);
    }

    [Fact]
    public async Task Refresh_after_the_membership_moves_to_another_family_revokes_the_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var userId = Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);
        await WithDbAsync(postgres.Factory, async db =>
        {
            await db.Set<FamilyMembership>().Where(m => m.UserId == userId).ExecuteDeleteAsync();
            var family = Family.Create(DateTimeOffset.UtcNow);
            db.Add(family);
            db.Add(new FamilyMembership { FamilyId = family.Id, UserId = userId, Role = FamilyRole.Owner, CreatedAt = DateTimeOffset.UtcNow });
            await db.SaveChangesAsync();
        });

        await AssertSessionEndedAsync(await client.RefreshAsync(cookie), sessionId, SessionRevokedReasons.MembershipChanged);
    }

    [Fact]
    public async Task Refresh_after_mfa_state_changed_under_the_session_revokes_it()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var normalized = email.ToUpperInvariant();
        await WithDbAsync(postgres.Factory, db => db.Users.Where(u => u.NormalizedEmail == normalized)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.TwoFactorEnabled, true)));

        await AssertSessionEndedAsync(await client.RefreshAsync(cookie), sessionId, SessionRevokedReasons.MfaStateChanged);
    }

    /// <summary>
    /// ADR-0001 says 401 <c>session_expired</c> here, but sessions and refresh tokens cascade-delete with the user
    /// (S1 schema), so step 2 finds no token and the normative answer is <c>invalid_refresh_token</c>. Reported.
    /// </summary>
    [Fact]
    public async Task Refresh_after_the_user_is_deleted_is_401_and_clears_the_cookie()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, _, _, cookie) = await client.RegisterWithCookieAsync();
        var normalized = email.ToUpperInvariant();
        await WithDbAsync(postgres.Factory, db => db.Users.Where(u => u.NormalizedEmail == normalized).ExecuteDeleteAsync());

        var response = await client.RefreshAsync(cookie);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(response.ClearsRefreshCookie());
    }

    [Fact]
    public async Task Refresh_issues_an_access_token_with_the_current_family_role()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var userId = Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);
        await WithDbAsync(postgres.Factory, db => db.Set<FamilyMembership>().Where(m => m.UserId == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.Role, FamilyRole.CoParent)));

        var response = await client.RefreshAsync(cookie);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var claims = TokenForge.DecodeSegment((await response.ReadJsonAsync()).GetProperty("accessToken").GetString()!, 1);
        Assert.Equal("co_parent", claims.GetProperty("family_role").GetString());
    }

    [Fact]
    public async Task Refresh_while_the_account_is_locked_out_succeeds_but_login_is_still_423()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, password, accessToken, cookie) = await client.RegisterWithCookieAsync();
        for (var i = 0; i < 10; i++)
        {
            await client.LoginAsync(email, "Wrong-password-1234");
        }

        var response = await client.RefreshAsync(cookie);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotNull(response.RefreshCookieHeader());
        Assert.Null((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(accessToken))).RevokedAt);
        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
    }

    [Fact]
    public async Task Refresh_never_takes_the_user_row_lock()
    {
        // A transaction holding the user's row lock must not block refresh (X2), even with a short client timeout.
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        var userId = Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);
        await using var connection = new Npgsql.NpgsqlConnection(postgres.ConnectionString);
        await connection.OpenAsync();
        await using var blocker = await connection.BeginTransactionAsync();
        await using (var command = new Npgsql.NpgsqlCommand("SELECT 1 FROM identity.users WHERE \"Id\" = @id FOR UPDATE", connection, blocker))
        {
            command.Parameters.AddWithValue("id", userId);
            await command.ExecuteNonQueryAsync();
        }

        var refresh = client.RefreshAsync(cookie);
        var finished = await Task.WhenAny(refresh, Task.Delay(TimeSpan.FromSeconds(10)));

        Assert.Same(refresh, finished);
        Assert.Equal(HttpStatusCode.OK, (await refresh).StatusCode);
        await blocker.RollbackAsync();
    }

    [Fact]
    public async Task Refresh_and_logout_without_the_csrf_header_are_403_and_change_nothing()
    {
        var (_, _, accessToken, cookie) = await postgres.Factory.CreateManualCookieClient().RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var noCsrf = postgres.Factory.CreateClientWithoutCsrfHeader();

        foreach (var route in new[] { RefreshTestData.RefreshRoute, RefreshTestData.LogoutRoute })
        {
            var response = await noCsrf.PostWithCookieAsync(route, cookie, accessToken);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal(ProblemCodes.CsrfHeaderMissing, (await response.ReadJsonAsync()).GetProperty("code").GetString());
            Assert.False(response.Headers.Contains("Set-Cookie"));
        }

        Assert.Null((await postgres.Factory.SessionAsync(sessionId)).RevokedAt);
        Assert.Null(await WithDbAsync(postgres.Factory, db => db.Set<RefreshToken>().AsNoTracking()
            .Where(t => t.TokenHash == HashOf(cookie)).Select(t => t.ConsumedAt).SingleAsync()));
    }

    private async Task AssertSessionEndedAsync(HttpResponseMessage response, Guid sessionId, string reason)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.True(response.ClearsRefreshCookie());
        var session = await postgres.Factory.SessionAsync(sessionId);
        Assert.Equal(reason, session.RevokedReason);
        var revoked = Assert.Single(await AuditAsync(postgres.Factory, sessionId, "auth.session.revoked"));
        Assert.Contains(reason, revoked.Data, StringComparison.Ordinal);
    }

    private static async Task<(Guid SessionId, string Cookie)> SeedMfaSessionAsync(WebApplicationFactory<Program> factory, string email, DateTimeOffset now)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = email.ToUpperInvariant();
        var user = await db.Users.SingleAsync(u => u.NormalizedEmail == normalized);
        user.TwoFactorEnabled = true;
        var membership = await db.Set<FamilyMembership>().AsNoTracking().SingleAsync(m => m.UserId == user.Id);
        await db.Set<AuthSession>().Where(s => s.UserId == user.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now).SetProperty(x => x.RevokedReason, SessionRevokedReasons.MfaEnrolled));
        var session = new AuthSession
        {
            Id = Guid.CreateVersion7(),
            UserId = user.Id,
            FamilyId = membership.FamilyId,
            CreatedAt = now,
            AuthenticatedAt = now,
            MfaSatisfiedAt = now,
            LastRefreshedAt = now,
            IdleExpiresAt = now + TimeSpan.FromDays(7),
            AbsoluteExpiresAt = now + TimeSpan.FromDays(30),
        };
        var token = OpaqueToken.Generate();
        db.Add(session);
        db.Add(new RefreshToken { Id = Guid.CreateVersion7(), SessionId = session.Id, TokenHash = token.Hash, CreatedAt = now, ExpiresAt = session.IdleExpiresAt });
        await db.SaveChangesAsync();
        return (session.Id, token.Value);
    }
}
