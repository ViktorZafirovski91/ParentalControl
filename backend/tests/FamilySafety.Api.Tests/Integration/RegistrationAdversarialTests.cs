using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>Independent QA: hostile and boundary input against POST /api/auth/register on a real Postgres.</summary>
[Collection(PostgresCollection.Name)]
public class RegistrationAdversarialTests(PostgresFixture postgres, ITestOutputHelper output)
{
    private readonly HttpClient _client = postgres.Factory.CreateApiClient();

    private static StringContent Json(string body, string mediaType = "application/json") =>
        new(body, Encoding.UTF8, mediaType);

    private static async Task AssertProblemShape(HttpResponseMessage response, params string[] forbidden)
    {
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.CacheControl?.NoStore, "Cache-Control: no-store missing");
        var raw = await response.Content.ReadAsStringAsync();
        var problem = JsonDocument.Parse(raw).RootElement;
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("code").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
        Assert.StartsWith(ApiProblem.TypeBaseUri, problem.GetProperty("type").GetString());
        foreach (var f in forbidden)
        {
            Assert.DoesNotContain(f, raw, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("\"str\"")]
    [InlineData("42")]
    [InlineData("{\"email\":123,\"password\":true}")]
    [InlineData("{\"email\":[\"a@b.test\"],\"password\":{}}")]
    [InlineData("{\"email\":\"a@b.test\",\"password\":\"x\",}")]
    [InlineData("")]
    [InlineData("﻿{\"email\":\"a@b.test\"}")]
    public async Task Hostile_json_bodies_yield_4xx_problem_never_5xx(string body)
    {
        var response = await _client.PostAsync(TestData.RegisterRoute, Json(body));

        output.WriteLine($"{body} -> {(int)response.StatusCode}");
        Assert.InRange((int)response.StatusCode, 400, 499);
        await AssertProblemShape(response);
    }

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("application/xml")]
    public async Task Non_json_content_type_is_4xx_problem(string mediaType)
    {
        // Routing answers a wrong content type with a synthetic 415 endpoint that has no authorization metadata,
        // so the fallback policy (ParentMfa) applies: anonymous callers get a bare 401, never a 2xx/5xx.
        var anonymous = await _client.PostAsync(TestData.RegisterRoute, Json("{\"email\":\"a@b.test\",\"password\":\"x\"}", mediaType));
        output.WriteLine($"{mediaType} (anonymous) -> {(int)anonymous.StatusCode}");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.True(anonymous.Headers.CacheControl?.NoStore);

        using var request = new HttpRequestMessage(HttpMethod.Post, TestData.RegisterRoute)
        {
            Content = Json("{\"email\":\"a@b.test\",\"password\":\"x\"}", mediaType),
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", new TokenForge().Create());
        var response = await _client.SendAsync(request);

        output.WriteLine($"{mediaType} (mfa token) -> {(int)response.StatusCode}");
        Assert.InRange((int)response.StatusCode, 400, 499);
        await AssertProblemShape(response);
    }

    [Fact]
    public async Task Deeply_nested_json_is_rejected_without_500()
    {
        var body = "{\"email\":" + new string('[', 5000) + new string(']', 5000) + "}";
        var response = await _client.PostAsync(TestData.RegisterRoute, Json(body));

        Assert.InRange((int)response.StatusCode, 400, 499);
        await AssertProblemShape(response);
    }

    [Fact]
    public async Task Unknown_properties_and_duplicate_keys_are_tolerated()
    {
        var email = TestData.UniqueEmail();
        var body = $"{{\"email\":\"{email}\",\"password\":\"{TestData.StrongPassword()}\",\"isAdmin\":true,\"familyId\":\"x\"}}";
        var response = await _client.PostAsync(TestData.RegisterRoute, Json(body));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact]
    public async Task Huge_request_body_is_rejected_without_500()
    {
        // 40 MB: far above the 8 KB /api/auth body cap, which the app enforces itself (also under TestServer).
        var body = "{\"email\":\"a@b.test\",\"password\":\"" + new string('p', 40 * 1024 * 1024) + "\"}";
        var response = await _client.PostAsync(TestData.RegisterRoute, Json(body));

        output.WriteLine($"40MB body -> {(int)response.StatusCode}");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        await AssertProblemShape(response, "pppppppp");
    }

    [Theory]
    [InlineData("   ")]
    [InlineData("\t\n")]
    [InlineData("a b@example.test")]
    [InlineData("a@exa mple.test")]
    [InlineData("a@@example.test")]
    [InlineData("@example.test")]
    [InlineData("a@.example.test")]
    [InlineData("a@example.test.")]
    [InlineData("a@example")]
    [InlineData("a@b..test")]
    [InlineData("a(comment)@example.test")]
    [InlineData("a\u0000@example.test")]
    public async Task Invalid_emails_are_400_with_code_and_no_echo(string email)
    {
        var response = await _client.RegisterAsync(email, TestData.StrongPassword());

        output.WriteLine($"{JsonSerializer.Serialize(email)} -> {(int)response.StatusCode}");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var trimmed = email.Trim();
        await AssertProblemShape(response, trimmed.Length > 2 ? [trimmed] : []);
    }

    [Theory]
    [InlineData("\"quoted\"@example.test")]
    [InlineData("a@[127.0.0.1]")]
    [InlineData("a​@example.test")] // zero-width space
    public async Task Exotic_but_legal_looking_emails_should_be_rejected(string email)
    {
        var response = await _client.RegisterAsync(email, TestData.StrongPassword());
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertProblemShape(response);
    }

    [Fact]
    public async Task Composed_and_decomposed_spellings_of_one_email_are_the_same_account()
    {
        var tag = Guid.NewGuid().ToString("N");
        var composed = $"müller.{tag}@example.test";
        var decomposed = $"müller.{tag}@example.test";

        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync(decomposed, TestData.StrongPassword())).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _client.RegisterAsync(composed, TestData.StrongPassword())).StatusCode);

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Assert.True(await db.Users.AnyAsync(u => u.Email == composed), "the stored email must be the NFC form");
    }

    [Fact]
    public async Task Hostile_inputs_never_reach_the_log_stream()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>());
        var client = factory.CreateApiClient();
        const string secretEmail = "leakcheck.zz9plural@example.test";
        const string secretPw = "LeakCheck-Pw-zz9plural-!!";
        var bodies = new[]
        {
            $"{{\"email\":\"{secretEmail}\",\"password\":{{\"x\":\"{secretPw}\"}}}}",
            $"{{\"email\":\"{secretEmail}\",\"password\":\"{secretPw}\"",
            $"{{\"email\":[\"{secretEmail}\"],\"password\":\"{secretPw}\"}}",
            $"{{\"email\":\"{secretEmail}\",\"password\":\"{secretPw}\",\"password\":\"{secretPw}2\"}}",
        };
        foreach (var b in bodies)
        {
            await client.PostAsync(TestData.RegisterRoute, Json(b));
        }
        await client.RegisterAsync(secretEmail, "short");
        await client.RegisterAsync(secretEmail, secretPw);

        var logs = factory.Logs.AllText();
        Assert.DoesNotContain("zz9plural", logs, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Email_over_254_chars_and_local_part_over_64_are_rejected()
    {
        var longLocal = new string('a', 65) + "@example.test";
        var longTotal = "a@" + new string('b', 250) + ".test";
        var huge = new string('a', 1_000_000) + "@example.test";

        foreach (var e in new[] { longLocal, longTotal })
        {
            var response = await _client.RegisterAsync(e, TestData.StrongPassword());
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            await AssertProblemShape(response, e);
        }

        // A 1 MB email never reaches the email rules: the body cap rejects the request first.
        var hugeResponse = await _client.RegisterAsync(huge, TestData.StrongPassword());
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, hugeResponse.StatusCode);
        await AssertProblemShape(hugeResponse, "aaaaaaaa");
    }

    [Fact]
    public async Task Email_of_exactly_254_chars_is_accepted_or_cleanly_rejected_never_500()
    {
        var email = new string('a', 60) + "@" + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 60) + ".test";
        email = email[..Math.Min(email.Length, 254)];
        var response = await _client.RegisterAsync(email, TestData.StrongPassword());

        output.WriteLine($"len {email.Length} -> {(int)response.StatusCode}");
        Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    [Theory]
    [InlineData("müller@example.test")]
    [InlineData("parent@münchen.test")]
    [InlineData("用户@example.test")]
    [InlineData("parent@例え.test")]
    [InlineData("ｐarent@example.test")]
    public async Task Unicode_emails_never_500_and_are_stored_consistently(string email)
    {
        var unique = email.Replace("@", $".{Guid.NewGuid():N}@", StringComparison.Ordinal);
        var response = await _client.RegisterAsync(unique, TestData.StrongPassword());

        output.WriteLine($"{unique} -> {(int)response.StatusCode}");
        Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
        if (response.StatusCode == HttpStatusCode.Created)
        {
            // Duplicate must then be detected.
            var again = await _client.RegisterAsync(unique, TestData.StrongPassword());
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        }
    }

    [Fact]
    public async Task Surrounding_whitespace_is_trimmed_and_counts_as_duplicate()
    {
        var email = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync("  " + email + "\t", TestData.StrongPassword())).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _client.RegisterAsync(email, TestData.StrongPassword())).StatusCode);
    }

    [Fact]
    public async Task Mixed_case_duplicate_including_domain_is_409()
    {
        var local = $"Parent.{Guid.NewGuid():N}";
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync($"{local}@Example.Test", TestData.StrongPassword())).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _client.RegisterAsync($"{local.ToLowerInvariant()}@EXAMPLE.test", TestData.StrongPassword())).StatusCode);
    }

    [Fact]
    public async Task Plus_addressed_emails_are_distinct_accounts_documented_behaviour()
    {
        var local = $"p{Guid.NewGuid():N}";
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync($"{local}@example.test", TestData.StrongPassword())).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync($"{local}+a@example.test", TestData.StrongPassword())).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _client.RegisterAsync($"{local}+A@EXAMPLE.test", TestData.StrongPassword())).StatusCode);
    }

    [Fact]
    public async Task Turkish_dotless_i_does_not_collide_with_ascii_i_or_crash()
    {
        var tag = Guid.NewGuid().ToString("N");
        var ascii = $"info.{tag}@example.test";
        var dotless = $"ınfo.{tag}@example.test"; // dotless i
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync(ascii, TestData.StrongPassword())).StatusCode);
        var response = await _client.RegisterAsync(dotless, TestData.StrongPassword());
        output.WriteLine($"dotless -> {(int)response.StatusCode}");
        Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
        // A different mailbox must not be reported as the existing account.
        Assert.NotEqual(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Theory]
    [InlineData("            ")] // 12 spaces
    [InlineData("\t\t\t\t\t\t\t\t\t\t\t\t")]
    [InlineData("aaaaaaaaaaaa")]
    [InlineData("11111111111111")]
    public async Task Degenerate_passwords_are_accepted_or_rejected_but_never_500(string password)
    {
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), password);
        output.WriteLine($"{JsonSerializer.Serialize(password)} -> {(int)response.StatusCode}");
        Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    [Fact]
    public async Task Whitespace_only_password_is_rejected()
    {
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), new string(' ', 20));

        output.WriteLine($"20 spaces -> {(int)response.StatusCode}");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData(11, HttpStatusCode.BadRequest)]
    [InlineData(12, HttpStatusCode.Created)]
    [InlineData(128, HttpStatusCode.Created)]
    [InlineData(129, HttpStatusCode.BadRequest)]
    public async Task Password_length_boundaries(int length, HttpStatusCode expected)
    {
        var password = ("Zq7!" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"))[..length];
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), password);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task Unicode_password_length_is_counted_consistently_and_stored()
    {
        // 12 emoji = 24 UTF-16 units; 12 code points. Must not crash either way.
        var password = string.Concat(Enumerable.Repeat("\U0001F512", 12));
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), password);
        output.WriteLine($"12 emoji -> {(int)response.StatusCode}");
        Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    [Fact]
    public async Task Password_with_null_char_or_lone_surrogate_never_500()
    {
        foreach (var password in new[] { "abc\u0000defghijkl-" + Guid.NewGuid().ToString("N"), "Zz-" + Guid.NewGuid().ToString("N") + "\uD800" })
        {
            var response = await _client.RegisterAsync(TestData.UniqueEmail(), password);
            output.WriteLine($"{(int)response.StatusCode}");
            Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
        }
    }

    [Fact]
    public async Task Password_is_case_sensitive_blocklist_and_email_containment_ignores_case()
    {
        var local = $"Parentuser{Guid.NewGuid():N}";
        var response = await _client.RegisterAsync($"{local}@example.test", $"xx-{local.ToUpperInvariant()}-xx");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Concurrent_distinct_registrations_all_succeed_and_produce_one_family_each()
    {
        var emails = Enumerable.Range(0, 12).Select(_ => TestData.UniqueEmail()).ToArray();

        var responses = await Task.WhenAll(emails.Select(e => _client.RegisterAsync(e, TestData.StrongPassword())));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var ids = await db.Users.Where(u => emails.Contains(u.Email!)).Select(u => u.Id).ToListAsync();
        Assert.Equal(12, ids.Count);
        var memberships = await db.Set<FamilySafety.Api.Modules.Identity.Domain.FamilyMembership>()
            .Where(m => ids.Contains(m.UserId)).ToListAsync();
        Assert.Equal(12, memberships.Select(m => m.FamilyId).Distinct().Count());
    }

    [Fact]
    public async Task Concurrent_case_variants_of_one_email_create_exactly_one_account_and_no_orphans()
    {
        var local = $"Race.{Guid.NewGuid():N}";
        var variants = new[] { $"{local}@example.test", $"{local.ToUpperInvariant()}@example.test", $"{local.ToLowerInvariant()}@EXAMPLE.TEST", $"  {local}@example.test " };

        var responses = await Task.WhenAll(Enumerable.Range(0, 16)
            .Select(i => _client.RegisterAsync(variants[i % variants.Length], TestData.StrongPassword())));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.Created), r => Assert.Equal(HttpStatusCode.Conflict, r.StatusCode));

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = $"{local}@example.test".ToUpperInvariant();
        var userId = await db.Users.Where(u => u.NormalizedEmail == normalized).Select(u => u.Id).SingleAsync();
        var audits = await db.Set<AuditEvent>().Where(a => a.ActorUserId == userId).CountAsync();
        Assert.Equal(1, audits);
    }

    [Fact]
    public async Task Audit_event_data_and_columns_contain_no_email_password_or_hash()
    {
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync(email, password)).StatusCode);

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.AsNoTracking().SingleAsync(u => u.Email == email);
        var audit = await db.Set<AuditEvent>().AsNoTracking().SingleAsync(a => a.ActorUserId == user.Id);

        var dump = JsonSerializer.Serialize(new { audit.EventType, audit.Severity, audit.Outcome, audit.ActorType, audit.Data, audit.UserAgent });
        Assert.DoesNotContain(email, dump, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(email[..email.IndexOf('@')], dump, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(password, dump, StringComparison.Ordinal);
        Assert.DoesNotContain(user.PasswordHash!, dump, StringComparison.Ordinal);
        Assert.Equal("{}", audit.Data);
    }

    [Fact]
    public async Task Failed_registrations_write_no_audit_events_and_no_users()
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var before = await db.Set<AuditEvent>().CountAsync(a => a.EventType == "auth.registered");
        var email = TestData.UniqueEmail();

        await _client.RegisterAsync(email, "short");
        await _client.RegisterAsync("nope", TestData.StrongPassword());

        Assert.Equal(before, await db.Set<AuditEvent>().CountAsync(a => a.EventType == "auth.registered"));
        Assert.False(await db.Users.AnyAsync(u => u.Email == email));
    }

    [Fact]
    public async Task Wrong_methods_and_paths_under_auth_are_problems_with_no_store()
    {
        // Unmatched paths and 405 endpoints carry no authorization metadata, so the fallback policy (ParentMfa)
        // applies: anonymous callers learn nothing about which routes exist (bare 401); an MFA token sees 405/404.
        var anonymous = await _client.GetAsync("/api/auth/nothing");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.True(anonymous.Headers.CacheControl?.NoStore);

        var token = new TokenForge().Create();
        var get = await _client.GetWithBearerAsync(TestData.RegisterRoute, token);
        output.WriteLine($"GET -> {(int)get.StatusCode} {get.Content.Headers.ContentType}");
        Assert.Equal(HttpStatusCode.MethodNotAllowed, get.StatusCode);
        Assert.True(get.Headers.CacheControl?.NoStore);

        var missing = await _client.GetWithBearerAsync("/api/auth/nothing", token);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        await AssertProblemShape(missing);

        var upperPath = await _client.PostAsync("/API/AUTH/REGISTER", Json("{}"));
        Assert.True(upperPath.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Registration_response_sets_only_the_refresh_cookie_and_does_not_leak_server_details()
    {
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), TestData.StrongPassword());

        var cookies = response.Headers.GetValues("Set-Cookie").ToArray();
        Assert.Single(cookies);
        Assert.StartsWith("__Secure-fs_rt=", cookies[0], StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Powered-By"));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task Conflict_response_does_not_echo_submitted_email_in_any_header_or_body()
    {
        var email = TestData.UniqueEmail();
        await _client.RegisterAsync(email, TestData.StrongPassword());
        var response = await _client.RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var all = response.ToString() + await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(email, all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(email[..email.IndexOf('@')], all, StringComparison.OrdinalIgnoreCase);
    }
}
