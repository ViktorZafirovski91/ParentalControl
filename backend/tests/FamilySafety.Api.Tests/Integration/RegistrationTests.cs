using System.Net;
using System.Net.Http.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace FamilySafety.Api.Tests.Integration;

[Collection(PostgresCollection.Name)]
public class RegistrationTests(PostgresFixture postgres)
{
    private readonly HttpClient _client = postgres.Factory.CreateApiClient();

    [Fact]
    public async Task Register_creates_parent_family_owner_membership_and_audit_event()
    {
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();

        var response = await _client.RegisterAsync(email, password);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("/api/me", response.Headers.Location?.OriginalString);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = await response.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        Assert.False(body.GetProperty("mfaSatisfied").GetBoolean());
        Assert.True(body.GetProperty("mfaEnrollmentRequired").GetBoolean());
        Assert.NotNull(response.RefreshCookieHeader());

        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.AsNoTracking().SingleAsync(u => u.Email == email);
        Assert.Equal(email, user.UserName);
        Assert.Equal(7, user.Id.Version);
        Assert.False(user.TwoFactorEnabled);
        Assert.True(user.LockoutEnabled);
        Assert.NotEqual(password, user.PasswordHash);

        var membership = await db.Set<FamilyMembership>().AsNoTracking().SingleAsync(m => m.UserId == user.Id);
        Assert.Equal(FamilyRole.Owner, membership.Role);
        Assert.True(await db.Set<Family>().AnyAsync(f => f.Id == membership.FamilyId));

        var audit = await db.Set<AuditEvent>().AsNoTracking().SingleAsync(e => e.ActorUserId == user.Id);
        Assert.Equal("auth.registered", audit.EventType);
        Assert.Equal("success", audit.Outcome);
        Assert.Equal("parent", audit.ActorType);
        Assert.Equal(membership.FamilyId, audit.FamilyId);
        Assert.DoesNotContain("@", audit.Data, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Register_stamps_all_rows_with_the_injected_clock()
    {
        var now = new DateTimeOffset(2026, 11, 27, 7, 15, 0, TimeSpan.Zero);
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.AddSingleton<TimeProvider>(new FakeTimeProvider(now))));
        var email = TestData.UniqueEmail();

        var response = await factory.CreateClient().RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var user = await db.Users.AsNoTracking().SingleAsync(u => u.Email == email);
        var membership = await db.Set<FamilyMembership>().AsNoTracking().SingleAsync(m => m.UserId == user.Id);
        var family = await db.Set<Family>().AsNoTracking().SingleAsync(f => f.Id == membership.FamilyId);
        var audit = await db.Set<AuditEvent>().AsNoTracking().SingleAsync(e => e.ActorUserId == user.Id);

        Assert.Equal(now, user.CreatedAt);
        Assert.Equal(now, family.CreatedAt);
        Assert.Equal(now, membership.CreatedAt);
        Assert.Equal(now, audit.OccurredAt);
    }

    [Fact]
    public async Task Register_with_an_existing_email_in_any_case_returns_409()
    {
        var email = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await _client.RegisterAsync(email, TestData.StrongPassword())).StatusCode);

        var response = await _client.RegisterAsync(email.ToUpperInvariant(), TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.EmailAlreadyRegistered, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.EmailAlreadyRegistered, problem.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
        Assert.DoesNotContain(email, problem.GetRawText(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, await CountUsersAsync(email));
    }

    [Fact]
    public async Task Concurrent_registrations_for_one_email_create_exactly_one_account()
    {
        var email = TestData.UniqueEmail();

        var responses = await Task.WhenAll(Enumerable.Range(0, 8)
            .Select(_ => _client.RegisterAsync(email, TestData.StrongPassword())));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.All(responses.Where(r => r.StatusCode != HttpStatusCode.Created),
            r => Assert.Equal(HttpStatusCode.Conflict, r.StatusCode));
        Assert.Equal(1, await CountUsersAsync(email));
    }

    [Fact]
    public async Task Unique_index_violation_maps_to_409_and_leaves_no_partial_rows()
    {
        // Removing Identity's user validator forces the duplicate past the application check, so the
        // Postgres unique index (SQLSTATE 23505) is what rejects it: the path a real race takes.
        // Own host (and own log capture), so the log assertion below cannot be satisfied by another test.
        await using var host = postgres.CreateFactory(new Dictionary<string, string?>());
        await using var factory = host.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.RemoveAll<IUserValidator<ParentUser>>()));
        var client = factory.CreateClient();
        var email = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await client.RegisterAsync(email, TestData.StrongPassword())).StatusCode);

        var response = await client.RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(ProblemCodes.EmailAlreadyRegistered, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Equal(1, await CountUsersAsync(email));
        Assert.Contains(host.Logs.Records, r => r.EventId.Id == 1004);
    }

    [Theory]
    [InlineData("short-pw", "PasswordTooShort")]
    [InlineData("q1w2e3r4t5y6", "PasswordTooCommon")]
    [InlineData("{local}-is-my-password", "PasswordContainsEmail")]
    public async Task Weak_passwords_return_validation_problem_with_identity_codes(string passwordTemplate, string expectedCode)
    {
        var email = TestData.UniqueEmail();
        var password = passwordTemplate.Replace("{local}", email[..email.IndexOf('@')], StringComparison.Ordinal);

        var response = await _client.RegisterAsync(email, password);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.ValidationFailed, problem.GetProperty("code").GetString());
        var codes = problem.GetProperty("errors").GetProperty("password").EnumerateArray().Select(e => e.GetString()).ToArray();
        Assert.Contains(expectedCode, codes);
        Assert.DoesNotContain(password, problem.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain(email, problem.GetRawText(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, await CountUsersAsync(email));
    }

    [Theory]
    [InlineData("not-an-email")]
    [InlineData("parent@localhost")]
    [InlineData("Parent <parent@example.test>")]
    public async Task Malformed_emails_return_validation_problem(string email)
    {
        var response = await _client.RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var errors = (await response.ReadJsonAsync()).GetProperty("errors");
        Assert.Equal("InvalidEmail", errors.GetProperty("email")[0].GetString());
    }

    [Fact]
    public async Task Failure_after_user_creation_rolls_back_everything_and_hides_details()
    {
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.AddScoped<IAuditLog, ThrowingAuditLog>()));
        var email = TestData.UniqueEmail();

        var response = await factory.CreateClient().RegisterAsync(email, TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore, "Cache-Control: no-store missing on the 500 response");
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.InternalError, problem.GetProperty("code").GetString());
        Assert.False(problem.TryGetProperty("exception", out _));
        Assert.DoesNotContain(ThrowingAuditLog.Message, problem.GetRawText(), StringComparison.Ordinal);
        Assert.Equal(0, await CountUsersAsync(email));
    }

    [Fact]
    public async Task When_enabled_audit_event_records_the_ip_and_user_agent_truncated_to_256_characters()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?> { ["Audit:RecordClientInfo"] = "true" });
        var email = TestData.UniqueEmail();
        var userAgent = "FamilySafetyTests/1.0 " + new string('a', 400);
        using var request = RegisterRequest(email, userAgent, remoteIp: "203.0.113.44");

        Assert.Equal(HttpStatusCode.Created, (await factory.CreateApiClient().SendAsync(request)).StatusCode);

        var audit = await AuditEventForAsync(factory, email);
        Assert.Equal(userAgent[..AuditEvent.UserAgentMaxLength], audit.UserAgent);
        Assert.Equal(IPAddress.Parse("203.0.113.44"), audit.IpAddress);
    }

    [Fact]
    public async Task Client_info_is_not_stored_by_default()
    {
        // The shared host sets no Audit options, so this is the shipped default (off until the legal review).
        var email = TestData.UniqueEmail();
        using var request = RegisterRequest(email, "FamilySafetyTests/1.0", remoteIp: "203.0.113.45");

        Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(request)).StatusCode);

        var audit = await AuditEventForAsync(postgres.Factory, email);
        Assert.Null(audit.UserAgent);
        Assert.Null(audit.IpAddress);
    }

    [Fact]
    public async Task Client_info_is_not_stored_when_explicitly_disabled()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?> { ["Audit:RecordClientInfo"] = "false" });
        var email = TestData.UniqueEmail();
        using var request = RegisterRequest(email, "FamilySafetyTests/1.0", remoteIp: "203.0.113.46");

        Assert.Equal(HttpStatusCode.Created, (await factory.CreateApiClient().SendAsync(request)).StatusCode);

        var audit = await AuditEventForAsync(factory, email);
        Assert.Null(audit.UserAgent);
        Assert.Null(audit.IpAddress);
    }

    private static HttpRequestMessage RegisterRequest(string email, string userAgent, string remoteIp)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, TestData.RegisterRoute)
        {
            Content = JsonContent.Create(new { email, password = TestData.StrongPassword() }),
        };
        request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, remoteIp);
        return request;
    }

    private async Task<int> CountUsersAsync(string email)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var normalized = email.ToUpperInvariant();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.CountAsync(u => u.NormalizedEmail == normalized);
    }

    private static async Task<AuditEvent> AuditEventForAsync(ApiFactory factory, string email)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var userId = await db.Users.Where(u => u.Email == email).Select(u => u.Id).SingleAsync();
        return await db.Set<AuditEvent>().AsNoTracking().SingleAsync(e => e.ActorUserId == userId);
    }

    private sealed class ThrowingAuditLog : IAuditLog
    {
        public const string Message = "Simulated audit store failure";

        public void Record(AuditEntry entry) => throw new InvalidOperationException(Message);

        public Task RecordAndSaveAsync(AuditEntry entry, CancellationToken cancellationToken) =>
            throw new InvalidOperationException(Message);
    }
}
