using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// Independent QA probes for S4 (login, lockout, enumeration safety, headers, cookies, audit hygiene, route
/// behaviour). Black-box over HTTP against a real Postgres, with direct DB reads only to verify state.
/// </summary>
[Collection(PostgresCollection.Name)]
public partial class S4QaProbeTests(PostgresFixture postgres)
{
    private static string Normalize(string body) => TraceIdRegex().Replace(body, "\"traceId\":\"X\"");

    [GeneratedRegex("\"traceId\":\"[^\"]*\"")]
    private static partial Regex TraceIdRegex();

    private static HttpRequestMessage Json(string route, string json, string? ip = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        if (ip is not null)
        {
            request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, ip);
        }

        return request;
    }

    private async Task<ParentUser> UserAsync(string email)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var normalized = email.ToUpperInvariant();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.AsNoTracking()
            .SingleAsync(u => u.NormalizedEmail == normalized);
    }

    // ---- enumeration safety --------------------------------------------------------------------------------

    [Fact]
    public async Task Login_failures_are_byte_identical_for_every_kind_of_bad_credential()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, _, _) = await client.RegisterParentAsync();
        var oversizedEmail = new string('a', 5000) + "@example.test";
        var oversizedPassword = new string('p', 6000);
        var cases = new (string Email, string Password)[]
        {
            (TestData.UniqueEmail(), "Wrong-password-1234"),            // unknown
            (email, "Wrong-password-1234"),                              // known, wrong
            (email.ToUpperInvariant(), "Wrong-password-1234"),           // known, different case
            ("not-an-email", "Wrong-password-1234"),                     // malformed
            ("a b@example.test", "Wrong-password-1234"),                 // whitespace inside
            ("ünï@exämple.test", "Wrong-password-1234"),                 // non-ASCII
            (oversizedEmail, "Wrong-password-1234"),                     // oversized email
            (TestData.UniqueEmail(), oversizedPassword),                 // unknown + oversized password
            (email, oversizedPassword),                                  // known + oversized password
            (email + "\u0000", "Wrong-password-1234"),                   // NUL
            ("'; DROP TABLE users;--@example.test", "x' OR '1'='1"),    // injection-shaped
        };

        var bodies = new List<string>();
        var headerSets = new List<string>();
        foreach (var (e, p) in cases)
        {
            var response = await client.LoginAsync(e, p);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.False(response.Headers.Contains("Set-Cookie"));
            Assert.True(response.Headers.CacheControl?.NoStore);
            bodies.Add(Normalize(await response.Content.ReadAsStringAsync()));
            headerSets.Add(string.Join("|", response.Headers.Select(h => h.Key).Where(k => k != "Date").OrderBy(k => k))
                + "|" + response.Content.Headers.ContentType);
        }

        Assert.Single(bodies.Distinct());
        Assert.Single(headerSets.Distinct());
        Assert.DoesNotContain(email, bodies[0], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Unknown_email_never_reaches_423_however_many_attempts()
    {
        var client = postgres.Factory.CreateApiClient();
        var unknown = TestData.UniqueEmail();
        for (var i = 0; i < 14; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(unknown, "Wrong-password-1234")).StatusCode);
        }
    }

    // ---- lockout -------------------------------------------------------------------------------------------

    [Fact]
    public async Task Lockout_423_body_header_and_retryAfter_are_consistent_and_no_cookie()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        HttpResponseMessage? last = null;
        for (var i = 1; i <= 10; i++)
        {
            last = await client.LoginAsync(email, "Wrong-password-1234");
            Assert.Equal(i < 10 ? HttpStatusCode.Unauthorized : (HttpStatusCode)423, last.StatusCode);
        }

        var body = await last!.ReadJsonAsync();
        Assert.Equal("account_locked", body.GetProperty("code").GetString());
        var retryAfter = body.GetProperty("retryAfter").GetInt32();
        Assert.InRange(retryAfter, 890, 900);
        Assert.Equal(retryAfter.ToString(), Assert.Single(last!.Headers.GetValues("Retry-After")));
        Assert.False(last!.Headers.Contains("Set-Cookie"));
        Assert.True(last!.Headers.CacheControl?.NoStore);

        // A correct password while locked never confirms the password and mints nothing.
        var correct = await client.LoginAsync(email, password);
        Assert.Equal((HttpStatusCode)423, correct.StatusCode);
        Assert.False(correct.Headers.Contains("Set-Cookie"));
        Assert.DoesNotContain("accessToken", await correct.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Wrong attempts during lockout do not extend it past the original window.
        var user = await UserAsync(email);
        Assert.True(user.LockoutEnd > DateTimeOffset.UtcNow.AddMinutes(14));
        Assert.True(user.LockoutEnd < DateTimeOffset.UtcNow.AddMinutes(16));
    }

    [Fact]
    public async Task Nine_failures_then_success_resets_the_counter_so_nine_more_do_not_lock()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        for (var i = 0; i < 9; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, password)).StatusCode);
        Assert.Equal(0, (await UserAsync(email)).AccessFailedCount);
        for (var i = 0; i < 9; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, password)).StatusCode);
    }

    [Fact]
    public async Task After_lockout_expires_login_works_and_the_counter_starts_from_zero()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        for (var i = 0; i < 10; i++)
        {
            await client.LoginAsync(email, "Wrong-password-1234");
        }

        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var normalized = email.ToUpperInvariant();
            await db.Users.Where(u => u.NormalizedEmail == normalized)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEnd, DateTimeOffset.UtcNow.AddSeconds(-1)));
        }

        // One wrong guess after expiry is a plain 401 (count restarted), then success.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, password)).StatusCode);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(40)]
    public async Task Concurrent_wrong_guesses_never_500_and_end_locked(int parallel)
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();

        var tasks = Enumerable.Range(0, parallel).Select(async i =>
        {
            using var request = Json(TestData.LoginRoute, JsonSerializer.Serialize(new { email, password = "Wrong-password-1234" }), $"198.51.100.{i + 1}");
            return (await client.SendAsync(request)).StatusCode;
        });
        var statuses = await Task.WhenAll(tasks);

        var summary = string.Join(",", statuses.GroupBy(s => (int)s).OrderBy(g => g.Key).Select(g => $"{g.Key}x{g.Count()}"));
        var errorLog = string.Join("\n", postgres.Factory.Logs.Records.Where(r => r.Level >= Microsoft.Extensions.Logging.LogLevel.Error && r.Text.Contains("exception=")).Take(1).Select(r => r.Text[..Math.Min(700, r.Text.Length)]));
        Assert.True(statuses.All(s => s is HttpStatusCode.Unauthorized or (HttpStatusCode)423), "Statuses: " + summary + "\n" + errorLog);
        var user = await UserAsync(email);
        if (parallel >= 10)
        {
            Assert.True(user.LockoutEnd > DateTimeOffset.UtcNow, "Not locked. Statuses: " + summary + " count=" + user.AccessFailedCount);
            Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
        }
        else
        {
            Assert.Equal(parallel, user.AccessFailedCount); // no lost increments
        }
    }

    [Fact]
    public async Task Concurrent_burst_still_ends_in_lockout_even_if_some_requests_fail()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, _, _) = await client.RegisterParentAsync();
        var tasks = Enumerable.Range(0, 40).Select(async i =>
        {
            using var request = Json(TestData.LoginRoute, JsonSerializer.Serialize(new { email, password = "Wrong-password-1234" }), $"198.51.101.{i + 1}");
            return (await client.SendAsync(request)).StatusCode;
        });
        var statuses = await Task.WhenAll(tasks);
        var user = await UserAsync(email);
        var summary = string.Join(",", statuses.GroupBy(s => (int)s).OrderBy(g => g.Key).Select(g => $"{g.Key}x{g.Count()}"));
        Assert.True(user.LockoutEnd > DateTimeOffset.UtcNow, $"Not locked after 40 wrong guesses: {summary} count={user.AccessFailedCount}");
    }

    // ---- CSRF / CORS / routes ------------------------------------------------------------------------------

    [Theory]
    [InlineData("fs-dashboard", HttpStatusCode.OK)]
    [InlineData("FS-DASHBOARD", HttpStatusCode.Forbidden)]
    [InlineData("fs-dashboard ", HttpStatusCode.Forbidden)] // TestServer does not trim; strict either way
    [InlineData("fs-dashboard, fs-dashboard", HttpStatusCode.Forbidden)]
    [InlineData("", HttpStatusCode.Forbidden)]
    [InlineData("XMLHttpRequest", HttpStatusCode.Forbidden)]
    public async Task Csrf_header_value_matrix(string value, HttpStatusCode expected)
    {
        var (email, password, _) = await postgres.Factory.CreateApiClient().RegisterParentAsync();
        var client = postgres.Factory.CreateClientWithoutCsrfHeader();
        using var request = Json(TestData.LoginRoute, JsonSerializer.Serialize(new { email, password }));
        request.Headers.TryAddWithoutValidation("x-requested-with", value);

        Assert.Equal(expected, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Csrf_failure_sets_no_cookie_and_is_a_problem_with_no_store()
    {
        var client = postgres.Factory.CreateClientWithoutCsrfHeader();
        var response = await client.SendAsync(Json(TestData.LoginRoute, """{"email":"a@example.test","password":"x"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("csrf_header_missing", (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Theory]
    [InlineData("https://dashboard.test/")]
    [InlineData("HTTPS://DASHBOARD.TEST")]
    [InlineData("https://dashboard.test:443")]
    [InlineData("https://sub.dashboard.test")]
    [InlineData("https://dashboard.test ")]
    [InlineData("*")]
    public async Task Preflight_origin_variants_do_not_widen_the_allowlist(string origin)
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, TestData.LoginRoute);
        request.Headers.TryAddWithoutValidation("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", "x-requested-with");
        var response = await postgres.Factory.CreateClientWithoutCsrfHeader().SendAsync(request);

        var allow = response.Headers.TryGetValues("Access-Control-Allow-Origin", out var v) ? v.Single() : null;
        Assert.True(allow is null || allow == "https://dashboard.test" || string.Equals(allow, origin, StringComparison.OrdinalIgnoreCase) && origin.ToLowerInvariant() == "https://dashboard.test",
            $"Allow-Origin was '{allow}' for '{origin}'");
        Assert.NotEqual("*", allow);
    }

    [Theory]
    [InlineData("PUT", "x-requested-with")]
    [InlineData("DELETE", "x-requested-with")]
    [InlineData("POST", "x-evil-header")]
    public async Task Preflight_for_other_methods_or_headers_is_not_granted(string method, string headers)
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, TestData.LoginRoute);
        request.Headers.Add("Origin", ApiFactory.AllowedOrigin);
        request.Headers.Add("Access-Control-Request-Method", method);
        request.Headers.Add("Access-Control-Request-Headers", headers);
        var response = await postgres.Factory.CreateClientWithoutCsrfHeader().SendAsync(request);

        // ASP.NET echoes Allow-Origin on a partially-matching preflight but withholds Allow-Methods/Headers, which
        // is what makes the browser refuse. Assert the browser-relevant part.
        var allowedMethods = response.Headers.TryGetValues("Access-Control-Allow-Methods", out var m) ? string.Join(",", m) : "";
        var allowedHeaders = response.Headers.TryGetValues("Access-Control-Allow-Headers", out var h) ? string.Join(",", h) : "";
        if (method != "POST")
        {
            Assert.DoesNotContain(method, allowedMethods.Split(',', StringSplitOptions.TrimEntries), StringComparer.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("x-evil-header", allowedHeaders, StringComparison.OrdinalIgnoreCase);

    }

    [Fact]
    public async Task Route_behaviour_405_415_404_and_no_store()
    {
        var client = postgres.Factory.CreateApiClient();
        var (_, _, token) = await client.RegisterParentAsync();

        var getLogin = await client.GetAsync(TestData.LoginRoute);
        // Observed: the fallback policy applies to the 405 endpoint, so an anonymous wrong-method call is 401.
        Assert.True(getLogin.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.Unauthorized, getLogin.StatusCode.ToString());
        Assert.True(getLogin.Headers.CacheControl?.NoStore);
        Assert.False(getLogin.Headers.Contains("Set-Cookie"));

        var postMe = await client.PostAsync(TestData.MeRoute, new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.True(postMe.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.Unauthorized, postMe.StatusCode.ToString());
        Assert.True(postMe.Headers.CacheControl?.NoStore);

        var text = await client.PostAsync(TestData.LoginRoute, new StringContent("""{"email":"a@example.test","password":"x"}""", Encoding.UTF8, "text/plain"));
        // Observed (matches the registration tests): routing answers with a synthetic 415 endpoint that falls back to ParentMfa => bare 401.
        Assert.Equal(HttpStatusCode.Unauthorized, text.StatusCode);
        Assert.False(text.Headers.Contains("Set-Cookie"));

        var form = await client.PostAsync(TestData.LoginRoute, new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = "a@example.test", ["password"] = "x" }));
        Assert.Equal(HttpStatusCode.Unauthorized, form.StatusCode);

        // Unmatched routes: the fallback policy (ParentMfa) applies, so anonymous callers get a bare 401 and a
        // pwd-only token gets 403 mfa_required; only a full MFA token reaches the 404. No existence is leaked.
        var unknownAuth = await client.GetAsync("/api/auth/does-not-exist");
        Assert.Equal(HttpStatusCode.Unauthorized, unknownAuth.StatusCode);
        Assert.True(unknownAuth.Headers.CacheControl?.NoStore);
        var pwdOnly = await client.GetWithBearerAsync("/api/devices", token);
        Assert.Equal(HttpStatusCode.Forbidden, pwdOnly.StatusCode);
        Assert.Equal("mfa_required", (await pwdOnly.ReadJsonAsync()).GetProperty("code").GetString());
        var mfa = new TokenForge().Create();
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetWithBearerAsync("/api/devices", mfa)).StatusCode);
        var unknownAuthMfa = await client.GetWithBearerAsync("/api/auth/does-not-exist", mfa);
        Assert.Equal(HttpStatusCode.NotFound, unknownAuthMfa.StatusCode);
        Assert.True(unknownAuthMfa.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Me_responses_are_no_store_for_200_and_401_and_never_leak_secrets()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, _, token) = await client.RegisterParentAsync();

        var ok = await client.GetWithBearerAsync(TestData.MeRoute, token);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.True(ok.Headers.CacheControl?.NoStore);
        var text = await ok.Content.ReadAsStringAsync();
        Assert.DoesNotContain("passwordHash", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("totpSecret", text, StringComparison.OrdinalIgnoreCase);
        var body = JsonDocument.Parse(text).RootElement;
        Assert.Equal(email, body.GetProperty("email").GetString());
        Assert.Equal("owner", body.GetProperty("family").GetProperty("role").GetString());
        Assert.True(body.GetProperty("mfaEnrollmentRequired").GetBoolean());

        var bad = await client.GetWithBearerAsync(TestData.MeRoute, token[..^3] + "AAA");
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        Assert.True(bad.Headers.CacheControl?.NoStore);
        Assert.Equal(0, bad.Content.Headers.ContentLength ?? 0);
    }

    [Fact]
    public async Task Tampered_payload_with_original_signature_is_401()
    {
        var client = postgres.Factory.CreateApiClient();
        var (_, _, token) = await client.RegisterParentAsync();
        var parts = token.Split('.');
        var payload = Encoding.UTF8.GetString(Base64Url(parts[1]));
        var forgedPayload = payload.Replace("\"amr\":[\"pwd\"]", "\"amr\":[\"pwd\",\"mfa\"]");
        Assert.NotEqual(payload, forgedPayload);
        var forged = $"{parts[0]}.{Convert.ToBase64String(Encoding.UTF8.GetBytes(forgedPayload)).TrimEnd('=').Replace('+', '-').Replace('/', '_')}.{parts[2]}";

        var response = await client.GetWithBearerAsync("/__test/mfa-probe", forged);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private static byte[] Base64Url(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }

    // ---- cookies --------------------------------------------------------------------------------------------

    [Fact]
    public async Task Register_and_login_each_set_exactly_one_secure_cookie_and_never_put_the_token_in_the_body()
    {
        var client = postgres.Factory.CreateApiClient();
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        foreach (var response in new[] { await client.RegisterAsync(email, password), await client.LoginAsync(email, password) })
        {
            var cookies = response.Headers.GetValues("Set-Cookie").ToArray();
            var cookie = Assert.Single(cookies);
            Assert.StartsWith("__Secure-fs_rt=", cookie, StringComparison.Ordinal);
            var value = response.RefreshCookieValue();
            Assert.DoesNotContain(value, await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            Assert.False(response.Headers.Contains("Location") && response.Headers.Location!.ToString().Contains(value, StringComparison.Ordinal));
            var attrs = cookie.Split(';').Skip(1).Select(a => a.Trim().ToLowerInvariant()).ToArray();
            Assert.Contains("httponly", attrs);
            Assert.Contains("secure", attrs);
            Assert.Contains("samesite=strict", attrs);
            Assert.Contains("path=/api/auth", attrs);
            Assert.Contains("max-age=3600", attrs);
        }
    }

    // ---- audit hygiene --------------------------------------------------------------------------------------

    [Fact]
    public async Task Audit_rows_contain_no_email_password_token_or_client_info_by_default()
    {
        var client = postgres.Factory.CreateApiClient();
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        var register = await client.RegisterAsync(email, password);
        var cookie1 = register.RefreshCookieValue();
        var access1 = (await register.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        var login = await client.SendAsync(WithClient(Json(TestData.LoginRoute, JsonSerializer.Serialize(new { email, password })), "203.0.113.9"));
        var cookie2 = login.RefreshCookieValue();
        var unknown = TestData.UniqueEmail();
        await client.LoginAsync(unknown, "Wrong-password-1234");
        for (var i = 0; i < 10; i++)
        {
            await client.LoginAsync(email, "Wrong-password-9876");
        }

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await UserAsync(email);
        var rows = await db.Set<AuditEvent>().AsNoTracking().Where(a => a.ActorUserId == user.Id || a.ActorUserId == null).ToListAsync();
        var mine = rows.Where(a => a.ActorUserId == user.Id).ToList();
        Assert.NotEmpty(mine);
        var all = JsonSerializer.Serialize(rows);
        foreach (var secret in new[] { email, email[..email.IndexOf('@')], unknown, password, "Wrong-password-9876", "Wrong-password-1234", cookie1, cookie2, access1 })
        {
            Assert.DoesNotContain(secret, all, StringComparison.OrdinalIgnoreCase);
        }

        Assert.All(rows, r => Assert.Null(r.IpAddress));
        Assert.All(rows, r => Assert.Null(r.UserAgent));
    }

    [Fact]
    public async Task With_client_info_enabled_audit_rows_still_hold_no_email_password_or_token()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?> { ["Audit:RecordClientInfo"] = "true" });
        var client = factory.CreateApiClient();
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        var register = await client.SendAsync(WithClient(Json(TestData.RegisterRoute, JsonSerializer.Serialize(new { email, password })), "203.0.113.50"));
        var cookie = register.RefreshCookieValue();
        var access = (await register.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        for (var i = 0; i < 10; i++)
        {
            await client.SendAsync(WithClient(Json(TestData.LoginRoute, JsonSerializer.Serialize(new { email, password = "Wrong-password-9876" })), "203.0.113.50"));
        }

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = email.ToUpperInvariant();
        var userId = await db.Users.Where(u => u.NormalizedEmail == normalized).Select(u => u.Id).SingleAsync();
        var rows = await db.Set<AuditEvent>().AsNoTracking().Where(a => a.ActorUserId == userId).ToListAsync();
        Assert.Contains(rows, r => r.IpAddress is not null); // the switch really is on
        var all = string.Join('\n', rows.Select(r => $"{r.EventType}|{r.Data}|{r.UserAgent}|{r.IpAddress}"));
        foreach (var secret in new[] { email, email[..email.IndexOf('@')], password, "Wrong-password-9876", cookie, access })
        {
            Assert.DoesNotContain(secret, all, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static HttpRequestMessage WithClient(HttpRequestMessage request, string ip)
    {
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, ip);
        request.Headers.TryAddWithoutValidation("User-Agent", "QaProbe/1.0");
        return request;
    }

    // ---- rate limit precedence ------------------------------------------------------------------------------

    [Fact]
    public async Task Login_rate_limit_default_is_10_per_minute_429_beats_413_and_csrf()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Login:PermitLimit"] = "10",
            ["Auth:RateLimits:Login:Window"] = "00:01:00",
            ["Auth:RateLimits:Login:SegmentsPerWindow"] = "6",
        });
        var client = factory.CreateApiClient();
        const string ip = "198.51.100.200";
        for (var i = 1; i <= 10; i++)
        {
            Assert.NotEqual(HttpStatusCode.TooManyRequests, (await client.SendAsync(Json(TestData.LoginRoute, """{"email":"a@example.test","password":"x"}""", ip))).StatusCode);
        }

        var eleventh = await client.SendAsync(Json(TestData.LoginRoute, """{"email":"a@example.test","password":"x"}""", ip));
        Assert.Equal(HttpStatusCode.TooManyRequests, eleventh.StatusCode);
        Assert.True(int.Parse(Assert.Single(eleventh.Headers.GetValues("Retry-After"))) >= 1);
        Assert.True(eleventh.Headers.CacheControl?.NoStore);

        // 429 also wins over an oversized body and a missing CSRF header.
        using var oversized = Json(TestData.LoginRoute, new string(' ', 20000), ip);
        oversized.Headers.Remove(Api.Modules.Identity.Endpoints.CsrfProtection.HeaderName);
        var noCsrf = factory.CreateClientWithoutCsrfHeader();
        Assert.Equal(HttpStatusCode.TooManyRequests, (await noCsrf.SendAsync(oversized)).StatusCode);

        // A different client is unaffected.
        Assert.NotEqual(HttpStatusCode.TooManyRequests, (await client.SendAsync(Json(TestData.LoginRoute, """{"email":"a@example.test","password":"x"}""", "198.51.100.201"))).StatusCode);
    }

    // ---- registration then /api/me --------------------------------------------------------------------------

    [Fact]
    public async Task Register_then_me_immediately_and_cookie_session_matches_token()
    {
        var client = postgres.Factory.CreateApiClient();
        var email = TestData.UniqueEmail();
        var register = await client.RegisterAsync(email, TestData.StrongPassword());
        Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        Assert.Equal("/api/me", register.Headers.Location?.ToString());
        var token = (await register.ReadJsonAsync()).GetProperty("accessToken").GetString()!;

        var me = await client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        var claims = TokenForge.DecodeSegment(token, 1);
        var body = await me.ReadJsonAsync();
        Assert.Equal(claims.GetProperty("sub").GetString(), body.GetProperty("userId").GetString());
        Assert.Equal(claims.GetProperty("fid").GetString(), body.GetProperty("family").GetProperty("id").GetString());
        Assert.False(body.GetProperty("mfa").GetProperty("enabled").GetBoolean());
        Assert.Equal(0, body.GetProperty("mfa").GetProperty("recoveryCodesRemaining").GetInt32());
        Assert.False(claims.TryGetProperty("email", out _));
    }
}
