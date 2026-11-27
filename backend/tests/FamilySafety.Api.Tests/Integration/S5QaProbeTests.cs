using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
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

/// <summary>Independent QA probes for S5 (refresh, logout, logout-all). Adversarial HTTP-level checks.</summary>
[Collection(PostgresCollection.Name)]
public class S5QaProbeTests(PostgresFixture postgres)
{
    private const string Unknown = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static async Task<T> WithDbAsync<T>(WebApplicationFactory<Program> factory, Func<AppDbContext, Task<T>> work)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    private static HttpRequestMessage Raw(string route, string? cookieHeader, string? bearer = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route);
        if (cookieHeader is not null)
        {
            request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        return request;
    }

    private (WebApplicationFactory<Program> Factory, FakeTimeProvider Clock) ClockedHost(Dictionary<string, string?>? config = null)
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var host = postgres.CreateFactory(config ?? new Dictionary<string, string?>());
        return (host.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(clock))), clock);
    }

    [Fact]
    public async Task Wrong_cookie_name_is_invalid_refresh_token_and_never_consumes_the_real_token()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, _, cookie) = await client.RegisterWithCookieAsync();

        foreach (var name in new[] { "fs_rt", "_Secure-fs_rt", "__Host-fs_rt" })
        {
            var response = await client.SendAsync(Raw(RefreshTestData.RefreshRoute, $"{name}={cookie}"));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        }

        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookie)).StatusCode);
    }

    [Theory]
    [InlineData(100)]
    [InlineData(4096)]
    [InlineData(60000)]
    public async Task Oversized_cookie_values_are_rejected_as_invalid_token_not_500(int length)
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var response = await client.RefreshAsync(new string('A', length));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.DoesNotContain(new string('A', 100), await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("%41AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!")]
    public async Task Non_base64url_cookie_values_are_invalid_token(string cookie)
    {
        var response = await postgres.Factory.CreateManualCookieClient().RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidRefreshToken, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Theory]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!")]
    public async Task Logout_with_a_43_char_non_base64url_cookie_is_still_204(string cookie)
    {
        var response = await postgres.Factory.CreateManualCookieClient().PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Duplicate_cookies_never_500_and_the_real_token_is_consumed_at_most_once()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, _, cookie) = await client.RegisterWithCookieAsync();
        var name = RefreshTokenCookie.Name;

        var garbageFirst = await client.SendAsync(Raw(RefreshTestData.RefreshRoute, $"{name}={Unknown}; {name}={cookie}"));
        var validFirst = await client.SendAsync(Raw(RefreshTestData.RefreshRoute, $"{name}={cookie}; {name}={Unknown}"));

        Assert.NotEqual(HttpStatusCode.InternalServerError, garbageFirst.StatusCode);
        Assert.NotEqual(HttpStatusCode.InternalServerError, validFirst.StatusCode);
        Assert.True(new[] { garbageFirst, validFirst }.Count(r => r.StatusCode == HttpStatusCode.OK) <= 1);
    }

    [Theory]
    [InlineData("fs-dashboard ")]
    [InlineData("FS-DASHBOARD")]
    [InlineData("fetch")]
    public async Task Wrong_csrf_header_value_is_403_on_refresh_and_logout_and_changes_nothing(string value)
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, accessToken, cookie) = await client.RegisterWithCookieAsync();
        foreach (var route in new[] { RefreshTestData.RefreshRoute, RefreshTestData.LogoutRoute })
        {
            var request = Raw(route, $"{RefreshTokenCookie.Name}={cookie}", accessToken);
            request.Headers.Remove("X-Requested-With");
            request.Headers.TryAddWithoutValidation("X-Requested-With", value);
            var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal(ProblemCodes.CsrfHeaderMissing, (await response.ReadJsonAsync()).GetProperty("code").GetString());
            Assert.False(response.Headers.Contains("Set-Cookie"));
        }

        Assert.Null((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(accessToken))).RevokedAt);
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookie)).StatusCode);
    }

    [Fact]
    public async Task Csrf_failure_wins_over_an_invalid_token_and_sets_no_cookie()
    {
        var noCsrf = postgres.Factory.CreateClientWithoutCsrfHeader();
        var response = await noCsrf.PostWithCookieAsync(RefreshTestData.RefreshRoute, Unknown);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Refresh_chain_of_30_rotations_works_and_old_links_are_reuse_after_grace()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, accessToken, first) = await client.RegisterWithCookieAsync();
        var sessionId = RefreshTestData.SessionIdOf(accessToken);
        var current = first;
        var seen = new HashSet<string> { first };
        for (var i = 0; i < 30; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(1));
            var response = await client.RefreshAsync(current);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            current = response.RefreshCookieValue();
            Assert.True(seen.Add(current), "token repeated");
            Assert.Equal(sessionId, RefreshTestData.SessionIdOf((await response.ReadJsonAsync()).GetProperty("accessToken").GetString()!));
        }

        var count = await WithDbAsync(factory, db => db.Set<RefreshToken>().CountAsync(t => t.SessionId == sessionId));
        Assert.Equal(31, count);
        var reuse = await client.RefreshAsync(first);
        Assert.Equal(ProblemCodes.RefreshTokenReused, (await reuse.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(current)).StatusCode);
    }

    [Fact]
    public async Task Refresh_after_password_hash_change_still_succeeds_by_design_adr_revokes_explicitly()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (email, _, _, cookie) = await client.RegisterWithCookieAsync();
        var normalized = email.ToUpperInvariant();
        await WithDbAsync(postgres.Factory, db => db.Users.Where(u => u.NormalizedEmail == normalized)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.PasswordHash, "changed").SetProperty(u => u.SecurityStamp, "stamp2")));

        // ADR-0001 alternatives: security-stamp comparison on refresh is deferred; revoke-all is the mechanism.
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookie)).StatusCode);
    }

    [Fact]
    public async Task Cookie_of_user_A_with_bearer_of_user_B_refreshes_only_A_and_logout_revokes_only_A()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, tokenA, cookieA) = await client.RegisterWithCookieAsync();
        var (_, _, tokenB, _) = await client.RegisterWithCookieAsync();
        var sidA = RefreshTestData.SessionIdOf(tokenA);
        var sidB = RefreshTestData.SessionIdOf(tokenB);

        var refreshed = await client.PostWithCookieAsync(RefreshTestData.RefreshRoute, cookieA, tokenB);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.Equal(sidA, RefreshTestData.SessionIdOf((await refreshed.ReadJsonAsync()).GetProperty("accessToken").GetString()!));

        var logout = await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, refreshed.RefreshCookieValue(), tokenB);
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.NotNull((await postgres.Factory.SessionAsync(sidA)).RevokedAt);
        Assert.Null((await postgres.Factory.SessionAsync(sidB)).RevokedAt);
    }

    [Fact]
    public async Task Logout_with_a_garbage_cookie_and_a_valid_bearer_falls_back_to_the_bearer_sid()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, token, cookie) = await client.RegisterWithCookieAsync();

        var response = await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, Unknown, token);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.NotNull((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(token))).RevokedAt);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(cookie)).StatusCode);
    }

    [Fact]
    public async Task Logout_with_an_expired_bearer_only_is_204_and_revokes_nothing()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, token, _) = await client.RegisterWithCookieAsync();
        var sid = RefreshTestData.SessionIdOf(token);
        var expired = new TokenForge
        {
            Amr = ["pwd"],
            SessionId = sid,
            Expires = DateTimeOffset.UtcNow.AddHours(-1),
            IssuedAt = DateTimeOffset.UtcNow.AddHours(-2),
        }.Create();

        var response = await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, null, expired);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null((await postgres.Factory.SessionAsync(sid)).RevokedAt);
    }

    [Fact]
    public async Task Logout_all_leaves_other_users_alone_and_rejects_missing_or_garbage_bearer_and_is_repeatable()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, tokenA, _) = await client.RegisterWithCookieAsync();
        var (_, _, tokenB, cookieB) = await client.RegisterWithCookieAsync();

        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, tokenA)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, tokenA)).StatusCode);
        Assert.Null((await postgres.Factory.SessionAsync(RefreshTestData.SessionIdOf(tokenB))).RevokedAt);
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(cookieB)).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, "x.y.z")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null)).StatusCode);
    }

    [Fact]
    public async Task Set_cookie_flags_and_max_age_on_refresh_match_the_remaining_absolute_lifetime()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, _, cookie) = await client.RegisterWithCookieAsync();
        clock.Advance(TimeSpan.FromMinutes(3));

        var response = await client.RefreshAsync(cookie);

        var header = response.RefreshCookieHeader()!.ToLowerInvariant();
        foreach (var flag in new[] { "secure", "httponly", "samesite=strict", "path=/api/auth" })
        {
            Assert.Contains(flag, header, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("domain=", header, StringComparison.Ordinal);
        var maxAge = int.Parse(Regex.Match(header, @"max-age=(\d+)").Groups[1].Value);
        var sid = RefreshTestData.SessionIdOf((await response.ReadJsonAsync()).GetProperty("accessToken").GetString()!);
        var session = await factory.SessionAsync(sid);
        Assert.Equal((session.AbsoluteExpiresAt - clock.GetUtcNow()).TotalSeconds, maxAge, 1.5);
        Assert.Single(response.Headers.GetValues("Set-Cookie"));
    }

    [Fact]
    public async Task Failure_paths_set_exactly_one_clearing_cookie_except_superseded_which_sets_none()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, _, cookieA) = await client.RegisterWithCookieAsync();
        var cookieB = (await client.RefreshAsync(cookieA)).RefreshCookieValue();

        var superseded = await client.RefreshAsync(cookieA);
        Assert.False(superseded.Headers.Contains("Set-Cookie"));

        clock.Advance(TimeSpan.FromSeconds(20));
        foreach (var response in new[] { await client.RefreshAsync(cookieA), await client.RefreshAsync(cookieB), await client.RefreshAsync(Unknown) })
        {
            Assert.True(response.ClearsRefreshCookie());
            Assert.Single(response.Headers.GetValues("Set-Cookie"));
        }
    }

    [Fact]
    public async Task Idle_boundary_is_exclusive_the_session_is_dead_exactly_at_idle_expiry()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, token, cookie) = await client.RegisterWithCookieAsync();
        var sid = RefreshTestData.SessionIdOf(token);
        var session = await factory.SessionAsync(sid);

        clock.SetUtcNow(session.IdleExpiresAt - TimeSpan.FromMilliseconds(1));
        var alive = await client.RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.OK, alive.StatusCode);
        var slid = await factory.SessionAsync(sid);
        Assert.True(slid.IdleExpiresAt <= slid.AbsoluteExpiresAt);

        clock.SetUtcNow(slid.IdleExpiresAt);
        var dead = await client.RefreshAsync(alive.RefreshCookieValue());
        Assert.Equal(ProblemCodes.SessionExpired, (await dead.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Concurrent_reuse_after_grace_revokes_once_and_never_500s()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, token, cookieA) = await client.RegisterWithCookieAsync();
        var sid = RefreshTestData.SessionIdOf(token);
        await client.RefreshAsync(cookieA);
        clock.Advance(TimeSpan.FromSeconds(30));

        var responses = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => client.RefreshAsync(cookieA)));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode));
        Assert.All(responses, r => Assert.True(r.ClearsRefreshCookie()));
        var revokedAudits = await WithDbAsync(factory, db => db.Set<AuditEvent>().CountAsync(a => a.SessionId == sid && a.EventType == "auth.session.revoked"));
        Assert.Equal(1, revokedAudits);
    }

    [Fact]
    public async Task Logout_racing_with_refresh_never_500s_and_leaves_no_usable_session()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        for (var i = 0; i < 5; i++)
        {
            var (_, _, _, cookie) = await client.RegisterWithCookieAsync();
            var results = await Task.WhenAll(
                client.RefreshAsync(cookie),
                client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookie));
            Assert.NotEqual(HttpStatusCode.InternalServerError, results[0].StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, results[1].StatusCode);
            if (results[0].StatusCode == HttpStatusCode.OK)
            {
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(results[0].RefreshCookieValue())).StatusCode);
            }
        }
    }

    [Fact]
    public async Task Audit_rows_for_superseded_reuse_and_revocation_contain_no_tokens_or_emails()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (email, _, token, cookieA) = await client.RegisterWithCookieAsync();
        var sid = RefreshTestData.SessionIdOf(token);
        var cookieB = (await client.RefreshAsync(cookieA)).RefreshCookieValue();
        await client.RefreshAsync(cookieA);
        clock.Advance(TimeSpan.FromSeconds(20));
        await client.RefreshAsync(cookieA);

        var rows = await WithDbAsync(factory, db => db.Set<AuditEvent>().AsNoTracking().Where(a => a.SessionId == sid).ToListAsync());

        Assert.Contains(rows, r => r.EventType == "auth.refresh.superseded");
        Assert.Contains(rows, r => r.EventType == "auth.refresh.reuse_detected");
        var all = string.Join("\n", rows.Select(r => r.Data + "|" + r.IpAddress + "|" + r.UserAgent));
        foreach (var secret in new[] { cookieA, cookieB, token, email })
        {
            Assert.DoesNotContain(secret, all, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Refresh_rate_limit_allows_30_per_minute_then_429_and_429_beats_csrf_and_413()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Refresh:PermitLimit"] = "30",
            ["Auth:RateLimits:Refresh:Window"] = "00:01:00",
        });
        var client = factory.CreateManualCookieClient();
        var noCsrf = factory.CreateClientWithoutCsrfHeader();

        var big = new StringContent(new string('x', 9000), Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await noCsrf.PostAsync(RefreshTestData.RefreshRoute, big)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await noCsrf.PostWithCookieAsync(RefreshTestData.RefreshRoute, Unknown)).StatusCode);

        for (var i = 0; i < 28; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(Unknown)).StatusCode);
        }

        var limited = await client.RefreshAsync(Unknown);
        Assert.Equal((HttpStatusCode)429, limited.StatusCode);
        Assert.Equal("rate_limited", (await limited.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.False(limited.Headers.Contains("Set-Cookie"));
        Assert.True(limited.Headers.CacheControl?.NoStore);
        Assert.NotNull(limited.Headers.RetryAfter);
        Assert.Equal((HttpStatusCode)429, (await noCsrf.PostWithCookieAsync(RefreshTestData.RefreshRoute, Unknown)).StatusCode);
        var big2 = new StringContent(new string('x', 9000), Encoding.UTF8, "application/json");
        Assert.Equal((HttpStatusCode)429, (await noCsrf.PostAsync(RefreshTestData.RefreshRoute, big2)).StatusCode);
        Assert.Equal((HttpStatusCode)429, (await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, Unknown)).StatusCode);
    }

    [Fact]
    public async Task Invalid_token_bodies_are_identical_apart_from_trace_id_and_do_not_echo_input()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var bodies = new List<string>();
        foreach (var cookie in new string?[] { null, "", "junk", Unknown, new string('Z', 5000) })
        {
            var response = await client.RefreshAsync(cookie);
            var raw = await response.Content.ReadAsStringAsync();
            bodies.Add(Regex.Replace(raw, "\"traceId\":\"[^\"]*\"", "\"traceId\":\"-\""));
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.Contains("traceId", raw);
            Assert.DoesNotContain("junk", raw);
        }

        Assert.Single(bodies.Distinct());
    }

    [Fact]
    public async Task Refresh_get_is_rejected_and_a_text_plain_body_is_ignored()
    {
        var client = postgres.Factory.CreateManualCookieClient();
        var (_, _, _, cookie) = await client.RegisterWithCookieAsync();

        var get = new HttpRequestMessage(HttpMethod.Get, RefreshTestData.RefreshRoute);
        // Fallback policy answers before method matching: 401 (documented, not 405). Must never be 200/500.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(get)).StatusCode);

        var request = Raw(RefreshTestData.RefreshRoute, $"{RefreshTokenCookie.Name}={cookie}");
        request.Content = new StringContent("{\"refreshToken\":\"" + Unknown + "\"}", Encoding.UTF8, "text/plain");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Sliding_idle_is_capped_at_absolute_expiry_and_the_session_dies_at_it()
    {
        var (factory, clock) = ClockedHost();
        await using var hostScope = factory;
        var client = factory.CreateManualCookieClient();
        var (_, _, token, cookie) = await client.RegisterWithCookieAsync();
        var sid = RefreshTestData.SessionIdOf(token);
        var abs = (await factory.SessionAsync(sid)).AbsoluteExpiresAt;

        clock.SetUtcNow(abs - TimeSpan.FromSeconds(1));
        var last = await client.RefreshAsync(cookie);
        Assert.Equal(HttpStatusCode.OK, last.StatusCode);
        Assert.Equal(abs, (await factory.SessionAsync(sid)).IdleExpiresAt);
        clock.SetUtcNow(abs);
        var dead = await client.RefreshAsync(last.RefreshCookieValue());
        Assert.Equal(ProblemCodes.SessionExpired, (await dead.ReadJsonAsync()).GetProperty("code").GetString());
    }
}
