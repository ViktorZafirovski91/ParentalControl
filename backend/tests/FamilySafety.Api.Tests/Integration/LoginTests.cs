using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>ADR-0001 H1 password step, ADR-0002 pre-enrollment and MFA-user paths, on a real Postgres.</summary>
[Collection(PostgresCollection.Name)]
public class LoginTests(PostgresFixture postgres)
{
    private readonly HttpClient _client = postgres.Factory.CreateApiClient();

    private async Task<ParentUser> UserAsync(string email)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var normalized = email.ToUpperInvariant();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.AsNoTracking().SingleAsync(u => u.NormalizedEmail == normalized);
    }

    private async Task<List<AuditEvent>> AuditAsync(Guid userId, string eventType)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuditEvent>().AsNoTracking()
            .Where(a => a.ActorUserId == userId && a.EventType == eventType).ToListAsync();
    }

    /// <summary>ADR-0003 harness: before S6, an MFA user is seeded with TwoFactorEnabled and a protected secret.</summary>
    private async Task SeedMfaAsync(string email)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ParentUser>>();
        var protector = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>().CreateProtector("FamilySafety.Identity.Totp.v1");
        var user = (await users.FindByEmailAsync(email))!;
        user.TwoFactorEnabled = true;
        user.TotpSecretProtected = protector.Protect("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        user.TotpEnabledAt = DateTimeOffset.UtcNow;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
    }

    [Fact]
    public async Task Abandoned_enrollment_login_returns_a_new_pre_enrollment_session()
    {
        var (email, password, _) = await _client.RegisterParentAsync();

        var response = await _client.LoginAsync(email, password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.Equal("Bearer", body.GetProperty("tokenType").GetString());
        Assert.Equal(600, body.GetProperty("expiresIn").GetInt32());
        Assert.False(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.True(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        Assert.False(body.TryGetProperty("refreshToken", out _));

        var token = body.GetProperty("accessToken").GetString()!;
        var claims = TokenForge.DecodeSegment(token, 1);
        Assert.Equal(new[] { "pwd" }, claims.GetProperty("amr").EnumerateArray().Select(a => a.GetString()).ToArray());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(claims.GetProperty("exp").GetInt64()),
            body.GetProperty("accessTokenExpiresAt").GetDateTimeOffset());

        var user = await UserAsync(email);
        var sessionId = Guid.Parse(claims.GetProperty("sid").GetString()!);
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var session = await db.Set<AuthSession>().AsNoTracking().SingleAsync(s => s.Id == sessionId);
        Assert.Equal(user.Id, session.UserId);
        Assert.Null(session.MfaSatisfiedAt);
        Assert.Equal(session.CreatedAt + TimeSpan.FromHours(1), session.AbsoluteExpiresAt);
        Assert.True(session.IdleExpiresAt <= session.AbsoluteExpiresAt);
        Assert.Equal(2, await db.Set<AuthSession>().CountAsync(s => s.UserId == user.Id)); // registration + login

        var refresh = response.RefreshCookieValue();
        var stored = await db.Set<RefreshToken>().AsNoTracking().SingleAsync(r => r.SessionId == sessionId);
        Assert.Equal(SHA256.HashData(Base64Url.DecodeFromChars(refresh)), stored.TokenHash);

        var audit = Assert.Single(await AuditAsync(user.Id, "auth.login.succeeded"));
        Assert.Equal(sessionId, audit.SessionId);
        Assert.Equal(session.FamilyId, audit.FamilyId);
    }

    [Fact]
    public async Task Refresh_cookie_has_the_adr_flags_and_max_age_until_absolute_expiry()
    {
        var (email, password, _) = await _client.RegisterParentAsync();

        var response = await _client.LoginAsync(email, password);

        var header = response.RefreshCookieHeader()!;
        var attributes = header.Split(';').Skip(1).Select(a => a.Trim().ToLowerInvariant()).ToArray();
        Assert.Contains("httponly", attributes);
        Assert.Contains("secure", attributes);
        Assert.Contains("samesite=strict", attributes);
        Assert.Contains("path=/api/auth", attributes);
        Assert.Contains("max-age=3600", attributes);
        Assert.DoesNotContain(attributes, a => a.StartsWith("domain=", StringComparison.Ordinal));
        Assert.Equal(43, response.RefreshCookieValue().Length); // 32 bytes, base64url without padding
    }

    [Fact]
    public async Task Register_issues_a_pre_enrollment_session_with_cookie_in_the_same_transaction()
    {
        var email = TestData.UniqueEmail();

        var response = await _client.RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await response.ReadJsonAsync();
        var sessionId = Guid.Parse(TokenForge.DecodeSegment(body.GetProperty("accessToken").GetString()!, 1).GetProperty("sid").GetString()!);
        var user = await UserAsync(email);
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var session = await db.Set<AuthSession>().AsNoTracking().SingleAsync(s => s.UserId == user.Id);
        Assert.Equal(sessionId, session.Id);
        Assert.Equal(session.CreatedAt + TimeSpan.FromHours(1), session.AbsoluteExpiresAt);
        Assert.Null(session.IpAddress);
        Assert.Null(session.UserAgent);
        Assert.Contains("max-age=3600", response.RefreshCookieHeader()!, StringComparison.OrdinalIgnoreCase);
        var registered = Assert.Single(await AuditAsync(user.Id, "auth.registered"));
        Assert.Equal(sessionId, registered.SessionId);
        Assert.Equal(SHA256.HashData(Base64Url.DecodeFromChars(response.RefreshCookieValue())),
            (await db.Set<RefreshToken>().AsNoTracking().SingleAsync(r => r.SessionId == sessionId)).TokenHash);
    }

    [Fact]
    public async Task Unknown_email_wrong_password_and_malformed_email_give_identical_401_bodies()
    {
        var (email, _, _) = await _client.RegisterParentAsync();

        var wrongPassword = await _client.LoginAsync(email, TestData.StrongPassword());
        var unknown = await _client.LoginAsync(TestData.UniqueEmail(), TestData.StrongPassword());
        var malformed = await _client.LoginAsync("not-an-email", TestData.StrongPassword());

        foreach (var response in new[] { wrongPassword, unknown, malformed })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.True(response.Headers.CacheControl?.NoStore);
            Assert.Null(response.RefreshCookieHeader());
        }

        var bodies = new[] { wrongPassword, unknown, malformed }.Select(r => WithoutTraceId(r)).ToArray();
        Assert.Equal(bodies[0], bodies[1]);
        Assert.Equal(bodies[0], bodies[2]);
        Assert.Contains("\"code\":\"invalid_credentials\"", bodies[0], StringComparison.Ordinal);
        Assert.Equal(wrongPassword.Content.Headers.ContentType?.ToString(), unknown.Content.Headers.ContentType?.ToString());

        var user = await UserAsync(email);
        var failed = Assert.Single(await AuditAsync(user.Id, "auth.login.failed"));
        Assert.Contains("bad_password", failed.Data, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_account_failures_are_audited_without_the_email()
    {
        var email = TestData.UniqueEmail();
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var before = await db.Set<AuditEvent>().CountAsync(a => a.EventType == "auth.login.failed" && a.ActorUserId == null);

        await _client.LoginAsync(email, TestData.StrongPassword());

        var events = await db.Set<AuditEvent>().AsNoTracking()
            .Where(a => a.EventType == "auth.login.failed" && a.ActorUserId == null).ToListAsync();
        Assert.Equal(before + 1, events.Count);
        Assert.All(events, e => Assert.DoesNotContain("@", e.Data, StringComparison.Ordinal));
        Assert.Contains(events, e => e.Data.Contains("unknown_account", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Mfa_user_gets_mfa_required_without_cookie_or_session_never_500()
    {
        var (email, password, _) = await _client.RegisterParentAsync();
        await SeedMfaAsync(email);
        var user = await UserAsync(email);

        var response = await _client.LoginAsync(email, password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        var body = await response.ReadJsonAsync();
        Assert.Equal("mfa_required", body.GetProperty("status").GetString());
        Assert.False(body.TryGetProperty("accessToken", out _));
        Assert.Equal(new[] { "totp", "recovery_code" }, body.GetProperty("methods").EnumerateArray().Select(m => m.GetString()).ToArray());
        var mfaToken = body.GetProperty("mfaToken").GetString()!;

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var challenge = await db.Set<MfaChallenge>().AsNoTracking().SingleAsync(c => c.UserId == user.Id);
        Assert.Equal(SHA256.HashData(Base64Url.DecodeFromChars(mfaToken)), challenge.TokenHash);
        Assert.Equal(challenge.CreatedAt + TimeSpan.FromMinutes(5), challenge.ExpiresAt);
        // Postgres stores microseconds; the response carries the in-memory value.
        Assert.InRange(body.GetProperty("mfaTokenExpiresAt").GetDateTimeOffset() - challenge.ExpiresAt, TimeSpan.Zero, TimeSpan.FromMilliseconds(1));
        Assert.Equal(0, challenge.FailedAttempts);
        // Only the registration session exists: the MFA step has not been completed.
        Assert.Equal(1, await db.Set<AuthSession>().CountAsync(s => s.UserId == user.Id));
        Assert.Empty(await AuditAsync(user.Id, "auth.login.succeeded"));
    }

    [Fact]
    public async Task Correct_password_for_an_mfa_user_does_not_reset_the_access_failed_count()
    {
        var (email, password, _) = await _client.RegisterParentAsync();
        await SeedMfaAsync(email);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(1, (await UserAsync(email)).AccessFailedCount);

        Assert.Equal(HttpStatusCode.OK, (await _client.LoginAsync(email, password)).StatusCode);

        Assert.Equal(1, (await UserAsync(email)).AccessFailedCount);
    }

    [Fact]
    public async Task Full_authentication_of_a_pre_enrollment_user_resets_the_access_failed_count()
    {
        var (email, password, _) = await _client.RegisterParentAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(1, (await UserAsync(email)).AccessFailedCount);

        Assert.Equal(HttpStatusCode.OK, (await _client.LoginAsync(email, password)).StatusCode);

        Assert.Equal(0, (await UserAsync(email)).AccessFailedCount);
    }

    [Fact]
    public async Task Tenth_failure_locks_with_423_and_audit_and_a_correct_password_is_then_423()
    {
        var (email, password, _) = await _client.RegisterParentAsync();

        for (var i = 1; i <= 9; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await _client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
            Assert.Equal(i, (await UserAsync(email)).AccessFailedCount);
        }

        var tenth = await _client.LoginAsync(email, "Wrong-password-1234");

        Assert.Equal((HttpStatusCode)423, tenth.StatusCode);
        Assert.True(tenth.Headers.CacheControl?.NoStore);
        var problem = await tenth.ReadJsonAsync();
        Assert.Equal(ProblemCodes.AccountLocked, problem.GetProperty("code").GetString());
        var retryAfter = problem.GetProperty("retryAfter").GetInt32();
        Assert.InRange(retryAfter, 14 * 60, 15 * 60);
        Assert.Equal(TimeSpan.FromSeconds(retryAfter), tenth.Headers.RetryAfter?.Delta);

        var user = await UserAsync(email);
        Assert.NotNull(user.LockoutEnd);
        var lockout = Assert.Single(await AuditAsync(user.Id, "auth.lockout.started"));
        Assert.Equal("warning", lockout.Severity);

        var correct = await _client.LoginAsync(email, password);

        Assert.Equal((HttpStatusCode)423, correct.StatusCode);
        Assert.Null(correct.RefreshCookieHeader());
        Assert.Equal(ProblemCodes.AccountLocked, (await correct.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Contains(await AuditAsync(user.Id, "auth.login.failed"), e => e.Data.Contains("\"locked\"", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Me_returns_the_parent_with_a_pwd_only_token()
    {
        var (email, _, token) = await _client.RegisterParentAsync();
        var user = await UserAsync(email);

        var response = await _client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var me = await response.ReadJsonAsync();
        Assert.Equal(user.Id, me.GetProperty("userId").GetGuid());
        Assert.Equal(email, me.GetProperty("email").GetString());
        Assert.Equal("owner", me.GetProperty("family").GetProperty("role").GetString());
        Assert.Equal(TokenForge.DecodeSegment(token, 1).GetProperty("fid").GetString(), me.GetProperty("family").GetProperty("id").GetString());
        Assert.False(me.GetProperty("mfa").GetProperty("enabled").GetBoolean());
        Assert.Equal(JsonValueKind.Null, me.GetProperty("mfa").GetProperty("enabledAt").ValueKind);
        Assert.Equal(0, me.GetProperty("mfa").GetProperty("recoveryCodesRemaining").GetInt32());
        Assert.True(me.GetProperty("mfaEnrollmentRequired").GetBoolean());
    }

    [Fact]
    public async Task Pwd_only_token_from_registration_is_403_mfa_required_on_a_parent_mfa_endpoint()
    {
        var (_, _, token) = await _client.RegisterParentAsync();

        var response = await _client.GetWithBearerAsync(MfaProbeStartupFilter.Route, token);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaRequired, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("admin")]
    [InlineData("Owner")]
    public async Task Me_rejects_a_signed_token_with_an_unknown_family_role(string? role)
    {
        var token = new TokenForge { Amr = ["pwd"], FamilyRole = role }.Create();

        var response = await _client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    public static TheoryData<string, string?> RejectedBearers() => new()
    {
        { "no token", null },
        { "garbage", "not-a-jwt" },
        { "wrong key", new TokenForge { Amr = ["pwd"], Secret = TestSigningKeys.OtherSecret }.Create() },
        { "expired", new TokenForge { Amr = ["pwd"], IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-20), Expires = DateTimeOffset.UtcNow.AddMinutes(-5) }.Create() },
    };

    [Theory]
    [MemberData(nameof(RejectedBearers))]
    public async Task Me_rejects_missing_or_invalid_bearers_with_a_bare_401(string because, string? token)
    {
        var response = await _client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, because);
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Null(challenge.Parameter); // no error / error_description (IncludeErrorDetails = false)
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Me_for_a_token_whose_account_no_longer_exists_is_401_session_expired()
    {
        var token = new TokenForge { Amr = ["pwd"] }.Create(); // valid signature, random user id

        var response = await _client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.SessionExpired, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.SessionExpired, problem.GetProperty("type").GetString());
    }

    [Fact]
    public async Task Me_after_the_membership_is_removed_is_401_session_expired()
    {
        var (email, _, token) = await _client.RegisterParentAsync();
        var user = await UserAsync(email);
        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<FamilyMembership>()
                .Where(m => m.UserId == user.Id).ExecuteDeleteAsync();
        }

        var response = await _client.GetWithBearerAsync(TestData.MeRoute, token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    private static string WithoutTraceId(HttpResponseMessage response)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(response.Content.ReadAsStringAsync().GetAwaiter().GetResult())!.AsObject();
        Assert.True(json.Remove("traceId"));
        return json.ToJsonString();
    }
}
