using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// Independent QA probes for S6/S7 (TOTP enrollment, <c>login/mfa</c>, recovery codes, MFA reset). Adversarial,
/// HTTP-level checks that complement the developer suites: input matrices, malformed bodies, token tampering,
/// window edges, cross-user use, unreadable secrets, cookie flags, and secrecy of the whole audit row.
/// </summary>
[Collection(PostgresCollection.Name)]
public class S6S7QaProbeTests(PostgresFixture postgres)
{
    private static Task<HttpResponseMessage> Raw(MfaTestHost host, HttpMethod method, string route, string? body, string? mediaType = "application/json", string? bearer = null)
    {
        var request = new HttpRequestMessage(method, route);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, mediaType ?? "application/json");
            if (mediaType is null)
            {
                request.Content.Headers.ContentType = null;
            }
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        return host.Client.SendAsync(request);
    }

    private static Task ResetCounterAsync(MfaTestHost host, Guid userId) =>
        host.DbAsync(db => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.AccessFailedCount, 0).SetProperty(u => u.LockoutEnd, (DateTimeOffset?)null)));

    // ----- full flow, cookie flags, no-store -----

    [Fact]
    public async Task Full_flow_register_setup_confirm_logout_login_login_mfa_with_cookie_flags_and_no_store()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var logout = await host.Client.PostWithCookieAsync(RefreshTestData.LogoutRoute, parent.Cookie);
        Assert.True(logout.IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.RefreshAsync(parent.Cookie)).StatusCode);

        var mfaToken = await host.ChallengeAsync(parent);
        var response = await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var cookie = response.RefreshCookieHeader()!.ToLowerInvariant();
        Assert.Contains("httponly", cookie);
        Assert.Contains("secure", cookie);
        Assert.Contains("samesite=strict", cookie);
        Assert.Contains("path=/api/auth", cookie);
        Assert.Contains("max-age=", cookie);
        Assert.StartsWith("__secure-fs_rt=", cookie);
        var body = await response.ReadJsonAsync();
        Assert.False(body.TryGetProperty("refreshToken", out _));
        Assert.DoesNotContain(response.RefreshCookieValue(), body.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Confirm_response_cookie_flags_and_no_store_and_setup_no_store()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (_, _, password, token, _) = await host.RegisterAsync();
        var setup = await host.SetupAsync(token, password);
        Assert.True(setup.Headers.CacheControl?.NoStore);
        var secret = (await setup.ReadJsonAsync()).GetProperty("secret").GetString()!;
        var confirm = await host.ConfirmAsync(token, host.CurrentCode(secret));
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        Assert.True(confirm.Headers.CacheControl?.NoStore);
        var cookie = confirm.RefreshCookieHeader()!.ToLowerInvariant();
        Assert.Contains("httponly", cookie);
        Assert.Contains("secure", cookie);
        Assert.Contains("samesite=strict", cookie);
        Assert.Contains("path=/api/auth", cookie);
        // every error shape is no-store as well
        Assert.True((await host.SetupAsync(token, "nope")).Headers.CacheControl?.NoStore);
        Assert.True((await host.LoginMfaAsync("junk", "123456")).Headers.CacheControl?.NoStore);
        Assert.True((await Raw(host, HttpMethod.Post, MfaTestHost.LoginMfaRoute, "{")).Headers.CacheControl?.NoStore);
    }

    // ----- input matrices -----

    [Fact]
    public async Task Hostile_totp_code_formats_on_login_mfa_are_401_counted_never_500_never_success()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var hostile = new[]
        {
            "12345", "1234567", " ", "      ", "abcdef", "12-3456", "１２３４５６", "١٢٣٤٥٦", "१२३४५६", "123456\n", "\t123456",
            "+12345", "1.2345", "0x1234", "12345\0", "１23456", "123456 ", "12 34 5", "​123456", "123456 ",
        };
        foreach (var input in hostile)
        {
            await ResetCounterAsync(host, parent.UserId);
            var mfaToken = await host.ChallengeAsync(parent);
            var correct = host.CurrentCode(parent.Secret);
            // make the hostile input look like the correct code where the format allows it
            var candidate = input.Length >= 6 && input.Contains("123456") ? input.Replace("123456", correct) : input;
            var response = await host.LoginMfaAsync(mfaToken, candidate);
            var code = await MfaTestHost.CodeOf(response);
            if (candidate == correct || candidate.Replace(" ", "") == correct)
            {
                continue;
            }

            Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"input [{Escape(input)}] -> {(int)response.StatusCode}");
            Assert.Equal(ProblemCodes.InvalidMfaCode, code);
        }
    }

    private static string Escape(string s) => string.Concat(s.Select(c => c < 32 || c > 126 ? $"\\u{(int)c:x4}" : c.ToString()));

    [Fact]
    public async Task Correct_code_with_unicode_digit_substitutes_or_control_characters_is_rejected_but_grouping_spaces_work()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var correct = host.CurrentCode(parent.Secret);
        var arabic = new string(correct.Select(c => (char)('٠' + (c - '0'))).ToArray());
        var fullwidth = new string(correct.Select(c => (char)('０' + (c - '0'))).ToArray());
        foreach (var bad in new[] { arabic, fullwidth, correct + "\n", "\t" + correct, correct + "\0" })
        {
            await ResetCounterAsync(host, parent.UserId);
            var mfaToken = await host.ChallengeAsync(parent);
            var response = await host.LoginMfaAsync(mfaToken, bad);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        await ResetCounterAsync(host, parent.UserId);
        var ok = await host.LoginMfaAsync(await host.ChallengeAsync(parent), correct[..3] + " " + correct[3..]);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
    }

    [Fact]
    public async Task Totp_window_edges_over_http_and_the_late_code_effect_of_the_replay_rule()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        host.NextStep(); // enrollment consumed the step before this one; step -1 must be newer than that
        var now = host.Clock.GetUtcNow();
        string At(int steps) => MfaTestHost.CodeAt(parent.Secret, now.AddSeconds(steps * 30));

        foreach (var steps in new[] { -2, 2 })
        {
            await ResetCounterAsync(host, parent.UserId);
            var token = await host.ChallengeAsync(parent);
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(token, At(steps))).StatusCode);
        }

        await ResetCounterAsync(host, parent.UserId);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), At(-1))).StatusCode);
        // current step is newer than the used one (-1), so it is accepted once
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), At(0))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), At(1))).StatusCode);
        // replay rule: nothing at or before the +1 step is accepted any more
        foreach (var steps in new[] { -1, 0, 1 })
        {
            await ResetCounterAsync(host, parent.UserId);
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), At(steps))).StatusCode);
        }
    }

    [Fact]
    public async Task A_totp_code_used_at_login_cannot_regenerate_codes_in_the_same_step()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var code = host.CurrentCode(parent.Secret);
        var login = await host.LoginMfaAsync(await host.ChallengeAsync(parent), code);
        var token = (await login.ReadJsonAsync()).GetProperty("accessToken").GetString()!;

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.RegenerateAsync(token, code)).StatusCode);
        host.NextStep();
        Assert.Equal(HttpStatusCode.OK, (await host.RegenerateAsync(token, host.CurrentCode(parent.Secret))).StatusCode);
    }

    // ----- recovery code normalization -----

    [Fact]
    public async Task Recovery_code_alternative_spellings_work_once_and_lookalike_unicode_never_does()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var codes = parent.RecoveryCodes;

        var lower = codes[0].ToLowerInvariant();
        var spaced = codes[1].Replace('-', ' ');
        var compact = codes[2].Replace("-", "");
        var crockford = codes[3].Replace('1', 'l').Replace('0', 'o');
        var crockford2 = codes[4].Replace('1', 'I').Replace('0', 'O');
        foreach (var spelling in new[] { lower, spaced, compact, crockford, crockford2 })
        {
            var r = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: spelling);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        }

        // each is spent, in any spelling
        foreach (var spelling in new[] { codes[0], lower, compact.ToLowerInvariant() })
        {
            await ResetCounterAsync(host, parent.UserId);
            var r = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: spelling);
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        }

        var fullwidth = new string(codes[5].Replace("-", "").Select(c => c is >= 'A' and <= 'Z' ? (char)('Ａ' + (c - 'A')) : c is >= '0' and <= '9' ? (char)('０' + (c - '0')) : c).ToArray());
        var hostile = new[] { fullwidth, codes[5] + "X", codes[5][..^1], new string('A', 65), codes[5] + "\n", "U" + codes[5].Replace("-", "")[1..], string.Concat(Enumerable.Repeat("-", 40)) };
        foreach (var bad in hostile)
        {
            await ResetCounterAsync(host, parent.UserId);
            var r = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: bad);
            Assert.True(r.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.BadRequest, $"[{Escape(bad)}] -> {(int)r.StatusCode}");
        }

        // after all that, an untouched code still works
        await ResetCounterAsync(host, parent.UserId);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: codes[5])).StatusCode);
        Assert.Equal(4, (await host.RecoveryCodeRowsAsync(parent.UserId)).Count(c => c.UsedAt is null));
    }

    // ----- mfaToken abuse -----

    [Fact]
    public async Task Tampered_truncated_padded_or_huge_mfa_tokens_are_challenge_expired_and_count_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var real = await host.ChallengeAsync(parent);
        var code = host.CurrentCode(parent.Secret);
        var flipped = real[..10] + (real[10] == 'A' ? 'B' : 'A') + real[11..];
        var variants = new[]
        {
            flipped, real[..^1], real + "A", real + "=", " " + real, real + " ", real.ToLowerInvariant() == real ? real.ToUpperInvariant() : real.ToLowerInvariant(),
            new string('A', 43), "../../etc/passwd", "<script>", real + "\n", "%00", "null",
        };
        foreach (var variant in variants)
        {
            var response = await host.LoginMfaAsync(variant, code);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(ProblemCodes.MfaChallengeExpired, await MfaTestHost.CodeOf(response));
        }

        // beyond the small body limit it is 413 (ADR checklist: CSRF / body row), never a 5xx
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await host.LoginMfaAsync(new string('A', 10_000), code)).StatusCode);

        var challenge = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Equal(0, challenge.FailedAttempts);
        Assert.Null(challenge.ConsumedAt);
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        // the real token still works after all that noise
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(real, code)).StatusCode);
    }

    [Fact]
    public async Task Non_canonical_base64url_spelling_of_the_mfa_token_is_not_accepted()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var real = await host.ChallengeAsync(parent);
        // The last of 43 base64url characters carries 4 data bits and 2 padding bits; sibling spellings decode to the
        // same 32 bytes. A strict parser rejects them (malleability).
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var siblings = Alphabet.Where(c => c != real[^1] && (Alphabet.IndexOf(c) >> 2) == (Alphabet.IndexOf(real[^1]) >> 2)).Select(c => real[..^1] + c).ToList();
        var accepted = 0;
        foreach (var sibling in siblings)
        {
            var r = await host.LoginMfaAsync(sibling, host.WrongCode(parent.Secret));
            if (r.StatusCode == HttpStatusCode.Unauthorized && await MfaTestHost.CodeOf(r) == ProblemCodes.InvalidMfaCode)
            {
                accepted++; // found a live challenge: the sibling spelling was accepted as the same token
            }
        }

        Assert.Equal(0, accepted);
    }

    [Fact]
    public async Task Another_users_code_on_my_challenge_fails_and_counts_against_the_challenge_owner_only()
    {
        await using var host = MfaTestHost.Create(postgres);
        var a = await host.EnrollAsync();
        var b = await host.EnrollAsync();
        var tokenB = await host.ChallengeAsync(b);

        var r = await host.LoginMfaAsync(tokenB, host.CurrentCode(a.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(r));
        Assert.Equal(0, (await host.UserAsync(a.UserId)).AccessFailedCount);
        Assert.Equal(1, (await host.UserAsync(b.UserId)).AccessFailedCount);
        // B's recovery code does not open A's challenge either
        var tokenA = await host.ChallengeAsync(a);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.LoginMfaAsync(tokenA, recoveryCode: b.RecoveryCodes[0])).StatusCode);
    }

    // ----- malformed bodies and methods -----

    [Theory]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"str\"")]
    [InlineData("123")]
    [InlineData("{\"code\":123456}")]
    [InlineData("{\"code\":[\"1\"]}")]
    [InlineData("{\"code\":{\"a\":1}}")]
    [InlineData("{\"code\":null}")]
    [InlineData("{\"mfaToken\":123,\"code\":\"123456\"}")]
    [InlineData("{\"mfaToken\":\"x\",\"code\":\"123456\",\"code\":\"654321\"}")]
    [InlineData("")]
    public async Task Malformed_bodies_never_5xx_on_any_mfa_route(string body)
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var pre = await host.RegisterAsync();
        foreach (var (route, bearer) in new (string, string?)[]
                 {
                     (MfaTestHost.LoginMfaRoute, null), (MfaTestHost.SetupRoute, pre.AccessToken),
                     (MfaTestHost.ConfirmRoute, pre.AccessToken), (MfaTestHost.RegenerateRoute, parent.AccessToken),
                 })
        {
            var response = await Raw(host, HttpMethod.Post, route, body, bearer: bearer);
            Assert.True((int)response.StatusCode is >= 400 and < 500, $"{route} body [{body}] -> {(int)response.StatusCode}");
            Assert.True(response.Headers.CacheControl?.NoStore);
        }
    }

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/xml")]
    [InlineData("application/x-www-form-urlencoded")]
    public async Task Wrong_content_types_are_4xx_not_5xx(string mediaType)
    {
        await using var host = MfaTestHost.Create(postgres);
        var pre = await host.RegisterAsync();
        foreach (var (route, bearer) in new (string, string?)[] { (MfaTestHost.LoginMfaRoute, null), (MfaTestHost.SetupRoute, pre.AccessToken), (MfaTestHost.ConfirmRoute, pre.AccessToken) })
        {
            var response = await Raw(host, HttpMethod.Post, route, "{\"code\":\"123456\"}", mediaType, bearer);
            Assert.True((int)response.StatusCode is >= 400 and < 500, $"{route} {mediaType} -> {(int)response.StatusCode}");
        }

        var noType = await Raw(host, HttpMethod.Post, MfaTestHost.LoginMfaRoute, "{}", null);
        Assert.True((int)noType.StatusCode is >= 400 and < 500);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData("PATCH")]
    public async Task Other_methods_on_mfa_routes_are_4xx(string method)
    {
        await using var host = MfaTestHost.Create(postgres);
        var pre = await host.RegisterAsync();
        foreach (var route in new[] { MfaTestHost.LoginMfaRoute, MfaTestHost.SetupRoute, MfaTestHost.ConfirmRoute, MfaTestHost.RegenerateRoute })
        {
            var response = await Raw(host, new HttpMethod(method), route, null, bearer: pre.AccessToken);
            Assert.True((int)response.StatusCode is >= 400 and < 500, $"{method} {route} -> {(int)response.StatusCode}");
        }
    }

    [Fact]
    public async Task Anonymous_calls_to_bearer_routes_are_401_and_a_garbage_bearer_is_401()
    {
        await using var host = MfaTestHost.Create(postgres);
        foreach (var route in new[] { MfaTestHost.SetupRoute, MfaTestHost.ConfirmRoute, MfaTestHost.RegenerateRoute })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.PostAsync(route, new { code = "123456", currentPassword = "x" })).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.PostAsync(route, new { code = "123456", currentPassword = "x" }, "garbage.token.value")).StatusCode);
        }
    }

    // ----- error-body consistency -----

    [Fact]
    public async Task Error_bodies_have_a_code_and_trace_id_and_never_echo_input()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var pre = await host.RegisterAsync();
        await host.StartSetupAsync(pre.AccessToken, pre.Password);
        const string Marker = "ZZ-ECHO-MARKER-9917";
        var responses = new List<HttpResponseMessage>
        {
            await host.LoginMfaAsync(Marker, "123456"),
            await host.LoginMfaAsync(await host.ChallengeAsync(parent), "654321"),
            await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: Marker),
            await host.SetupAsync(pre.AccessToken, Marker),
            await host.ConfirmAsync(pre.AccessToken, "999999"),
            await host.RegenerateAsync(pre.AccessToken, "123456"),
            await host.RegenerateAsync(parent.AccessToken, "999999"),
            await Raw(host, HttpMethod.Post, MfaTestHost.LoginMfaRoute, "{\"mfaToken\":\"" + Marker + "\",\"code\":\"" + new string('9', 40) + "\"}"),
        };
        foreach (var response in responses)
        {
            var text = await response.Content.ReadAsStringAsync();
            Assert.DoesNotContain(Marker, text, StringComparison.Ordinal);
            Assert.DoesNotContain("654321", text, StringComparison.Ordinal);
            var json = JsonDocument.Parse(text).RootElement;
            Assert.True(json.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String, text);
            Assert.True(json.TryGetProperty("traceId", out _), text);
            Assert.False(json.TryGetProperty("stackTrace", out _));
            Assert.DoesNotContain("Exception", text, StringComparison.Ordinal);
            Assert.DoesNotContain("Npgsql", text, StringComparison.Ordinal);
        }

        // identical messages for the same code on the bearer endpoints, apart from the trace id
        var wrongConfirm = await (await host.ConfirmAsync(pre.AccessToken, "999999")).ReadJsonAsync();
        var wrongRegen = await (await host.RegenerateAsync(parent.AccessToken, "999999")).ReadJsonAsync();
        static string Shape(JsonElement e) => string.Join(",", e.EnumerateObject().Where(p => p.Name is not ("traceId" or "instance")).OrderBy(p => p.Name).Select(p => p.Name + "=" + p.Value));
        Assert.Equal(Shape(wrongConfirm), Shape(wrongRegen));
    }

    [Fact]
    public async Task Lockout_423_has_code_retry_after_body_and_header_and_a_correct_code_cannot_pass_it()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        HttpResponseMessage? last = null;
        for (var i = 0; i < 10; i++)
        {
            // fresh challenge each 5 attempts to avoid the per-challenge cap
            var token = await host.ChallengeAsync(parent);
            last = await host.LoginMfaAsync(token, host.WrongCode(parent.Secret));
            if (last.StatusCode == HttpStatusCode.Locked)
            {
                break;
            }
        }

        // the password step is still allowed while locked? The account is locked, so login itself is 423 as well.
        Assert.Equal(HttpStatusCode.Locked, last!.StatusCode);
        var body = await last.ReadJsonAsync();
        Assert.Equal(ProblemCodes.AccountLocked, body.GetProperty("code").GetString());
        var retryAfter = body.GetProperty("retryAfter").GetInt32();
        Assert.InRange(retryAfter, 1, 24 * 3600);
        Assert.Equal(retryAfter.ToString(), Assert.Single(last.Headers.GetValues("Retry-After")));
        Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted));

        // a live challenge issued before the lock, with the correct code, is 423 and not a session
        var locked = await host.LoginMfaAsync(await FreshChallengeIgnoringLockAsync(host, parent), host.CurrentCode(parent.Secret));
        Assert.Equal(HttpStatusCode.Locked, locked.StatusCode);
        Assert.Null(locked.RefreshCookieHeader());
    }

    private static async Task<string> FreshChallengeIgnoringLockAsync(MfaTestHost host, EnrolledParent parent)
    {
        // insert a live challenge straight into the table (login is refused while locked)
        var token = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.True(OpaqueToken.TryHash(token, out var hash));
        await host.DbAsync(async db =>
        {
            db.Add(new FamilySafety.Api.Modules.Identity.Domain.MfaChallenge
            {
                Id = Guid.CreateVersion7(),
                UserId = parent.UserId,
                TokenHash = hash,
                CreatedAt = host.Clock.GetUtcNow(),
                ExpiresAt = host.Clock.GetUtcNow().AddMinutes(5),
            });
            await db.SaveChangesAsync();
            return 0;
        });
        return token;
    }

    // ----- sessions after enrollment -----

    [Fact]
    public async Task Old_pre_enrollment_token_after_enrollment_cannot_confirm_regenerate_or_start_over()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var old = parent.PreEnrollmentAccessToken;

        Assert.Equal(HttpStatusCode.Forbidden, (await host.RegenerateAsync(old, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.ConfirmAsync(old, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await host.SetupAsync(old, parent.Password)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.RefreshAsync(parent.PreEnrollmentCookie)).StatusCode);
    }

    [Fact]
    public async Task Regenerate_and_setup_with_a_logged_out_sessions_access_token_observed()
    {
        // ADR-0001 accepts that an access token outlives its revoked session by up to 10 minutes. QA defect S6S7-1
        // (fixed): regenerate now requires a live sid like confirm, so a logged-out session's token cannot mint a
        // new recovery-code set. Setup keeps the window the ADR accepts (password re-entry is its guard).
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var rowsBefore = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray();
        Assert.True((await host.Client.PostWithCookieAsync(RefreshTestData.LogoutRoute, parent.Cookie)).IsSuccessStatusCode);

        var regenerate = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, regenerate.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(regenerate));
        Assert.Equal(rowsBefore, (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray());
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));

        // The old recovery codes still work: nothing was replaced.
        var recovery = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: parent.RecoveryCodes[0]);
        Assert.Equal(HttpStatusCode.OK, recovery.StatusCode);

        // Setup (accepted window): the token still passes the Parent policy, and the enrolled account answers 409
        // after the password check, so no pending secret is written.
        var setup = await host.SetupAsync(parent.AccessToken, parent.Password);
        Assert.Equal(HttpStatusCode.Conflict, setup.StatusCode);
        Assert.Null((await host.UserAsync(parent.UserId)).TotpPendingSecretProtected);
    }

    // ----- unreadable secret -----

    [Fact]
    public async Task Unreadable_stored_secret_fails_closed_everywhere_but_recovery_codes_still_sign_in()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        await host.DbAsync(db => db.Users.Where(u => u.Id == parent.UserId).ExecuteUpdateAsync(s => s.SetProperty(u => u.TotpSecretProtected, "not-a-ciphertext")));

        var code = host.CurrentCode(parent.Secret);
        var bad = await host.LoginMfaAsync(await host.ChallengeAsync(parent), code);
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(bad));
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);

        var recovery = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: parent.RecoveryCodes[0]);
        Assert.Equal(HttpStatusCode.OK, recovery.StatusCode);
        var token = (await recovery.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.RegenerateAsync(token, code)).StatusCode);

        var logs = host.Logs.AllText();
        Assert.DoesNotContain(parent.Secret, logs, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-ciphertext", logs, StringComparison.Ordinal);
    }

    // ----- secrecy of the whole audit row, stored secret form -----

    [Fact]
    public async Task No_audit_column_holds_emails_secrets_codes_or_tokens_and_the_stored_secret_is_ciphertext()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        await host.LoginMfaAsync(mfaToken, host.WrongCode(parent.Secret));
        await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret));
        await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: parent.RecoveryCodes[0]);

        var rows = await host.DbAsync(db => db.Set<AuditEvent>().AsNoTracking().Where(a => a.ActorUserId == parent.UserId).ToListAsync());
        Assert.NotEmpty(rows);
        var everything = string.Join('\n', rows.Select(r => string.Join('|', r.EventType, r.Severity, r.Outcome, r.ActorType, r.IpAddress, r.UserAgent, r.Data)));
        var secrets = new List<string> { parent.Email, parent.Password, parent.Secret, mfaToken, parent.Cookie, parent.AccessToken };
        secrets.AddRange(parent.RecoveryCodes);
        secrets.AddRange(parent.RecoveryCodes.Select(c => c.Replace("-", "")));
        foreach (var s in secrets)
        {
            Assert.DoesNotContain(s, everything, StringComparison.OrdinalIgnoreCase);
        }

        var user = await host.UserAsync(parent.UserId);
        Assert.NotEqual(parent.Secret, user.TotpSecretProtected);
        Assert.DoesNotContain(parent.Secret, user.TotpSecretProtected!, StringComparison.OrdinalIgnoreCase);
        Assert.Null(user.TotpPendingSecretProtected);
        var rawRows = await host.RecoveryCodeRowsAsync(parent.UserId);
        Assert.All(rawRows, r => Assert.Equal(32, r.CodeHash.Length));
    }

    [Fact]
    public async Task Cors_preflight_for_login_mfa_is_answered_for_the_allowed_origin_only()
    {
        await using var host = MfaTestHost.Create(postgres);
        foreach (var (origin, expectHeader) in new[] { (ApiFactory.AllowedOrigin, true), ("https://evil.test", false) })
        {
            var request = new HttpRequestMessage(HttpMethod.Options, MfaTestHost.LoginMfaRoute);
            request.Headers.Add("Origin", origin);
            request.Headers.Add("Access-Control-Request-Method", "POST");
            request.Headers.Add("Access-Control-Request-Headers", "content-type,x-requested-with");
            var response = await host.Client.SendAsync(request);
            Assert.True((int)response.StatusCode < 500);
            Assert.Equal(expectHeader, response.Headers.Contains("Access-Control-Allow-Origin"));
        }
    }

    [Fact]
    public void A_key_ring_path_that_is_a_file_fails_startup_without_leaking_the_path()
    {
        // QA S6S7-2 (fixed): a key ring that cannot be written used to be found only at first use (observed 500 on
        // setup). Startup now fails fast with a path-free message (KeyRingDirectoryValidator).
        var file = Path.GetTempFileName();
        try
        {
            var ex = Assert.ThrowsAny<Exception>(() => MfaTestHost.Create(postgres, new Dictionary<string, string?> { ["Auth:DataProtection:KeysPath"] = file }));
            var messages = FamilySafety.Api.Tests.Host.StartupValidationTests.AllMessages(ex);

            Assert.Contains(KeyRingDirectoryValidator.PathIsFileMessage, messages, StringComparison.Ordinal);
            Assert.DoesNotContain(file, messages, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Path.GetFileName(file), messages, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
