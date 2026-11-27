using System.Net;
using System.Net.Http.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// ADR-0001 M4 CSRF header on register/login (small bodies, so the 413 cap never masks the result) and M1 /
/// ADR-0004 client info: audit and session IP come from the single resolver, only when enabled.
/// </summary>
[Collection(PostgresCollection.Name)]
public class AuthCsrfAndClientInfoTests(PostgresFixture postgres)
{
    public static TheoryData<string?[]> BadCsrfHeaders() => new()
    {
        new string?[] { },
        new string?[] { "" },
        new string?[] { "XMLHttpRequest" },
        new string?[] { "FS-DASHBOARD" },
        new string?[] { "fs-dashboard " },
        new string?[] { "fs-dashboard", "fs-dashboard" },
    };

    private static HttpRequestMessage Post(string route, object body, string?[] csrfValues)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route) { Content = JsonContent.Create(body) };
        if (csrfValues.Length > 0)
        {
            request.Headers.TryAddWithoutValidation(CsrfProtection.HeaderName, csrfValues!);
        }

        return request;
    }

    private async Task AssertCsrfRejectedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal(ProblemCodes.CsrfHeaderMissing, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Theory]
    [MemberData(nameof(BadCsrfHeaders))]
    public async Task Register_without_the_exact_csrf_header_is_403_and_creates_nothing(string?[] values)
    {
        var email = TestData.UniqueEmail();

        var response = await postgres.Factory.CreateClientWithoutCsrfHeader()
            .SendAsync(Post(TestData.RegisterRoute, new { email, password = TestData.StrongPassword() }, values));

        await AssertCsrfRejectedAsync(response);
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var normalized = email.ToUpperInvariant();
        Assert.False(await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.AnyAsync(u => u.NormalizedEmail == normalized));
    }

    [Theory]
    [MemberData(nameof(BadCsrfHeaders))]
    public async Task Login_without_the_exact_csrf_header_is_403_and_changes_no_state(string?[] values)
    {
        var (email, password, _) = await postgres.Factory.CreateApiClient().RegisterParentAsync();
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = email.ToUpperInvariant();
        var userId = await db.Users.Where(u => u.NormalizedEmail == normalized).Select(u => u.Id).SingleAsync();
        var client = postgres.Factory.CreateClientWithoutCsrfHeader();

        var right = await client.SendAsync(Post(TestData.LoginRoute, new { email, password }, values));
        var wrong = await client.SendAsync(Post(TestData.LoginRoute, new { email, password = "Wrong-password-1234" }, values));

        await AssertCsrfRejectedAsync(right);
        await AssertCsrfRejectedAsync(wrong);
        Assert.Equal(1, await db.Set<AuthSession>().CountAsync(s => s.UserId == userId)); // registration only
        Assert.Equal(0, await db.Users.Where(u => u.Id == userId).Select(u => u.AccessFailedCount).SingleAsync());
        Assert.False(await db.Set<AuditEvent>().AnyAsync(a => a.ActorUserId == userId && a.EventType.StartsWith("auth.login")));
    }

    [Fact]
    public async Task Sessions_store_no_client_info_by_default()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        using var request = new HttpRequestMessage(HttpMethod.Post, TestData.LoginRoute) { Content = JsonContent.Create(new { email, password }) };
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, "203.0.113.61");
        request.Headers.TryAddWithoutValidation("User-Agent", "FamilySafetyTests/1.0");

        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);

        var sessions = await SessionsAsync(postgres.Factory, email);
        Assert.All(sessions, s => Assert.Null(s.IpAddress));
        Assert.All(sessions, s => Assert.Null(s.UserAgent));
    }

    [Fact]
    public async Task When_enabled_session_and_audit_use_the_forwarded_address_only_from_a_listed_proxy()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>
        {
            ["Audit:RecordClientInfo"] = "true",
            ["Network:ForwardedHeaders:Mode"] = "TrustedProxies",
            ["Network:ForwardedHeaders:KnownProxies:0"] = "10.0.0.5",
        });
        var client = factory.CreateApiClient();

        var viaProxy = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(Register(viaProxy, "10.0.0.5", "192.0.2.99, 198.51.100.23"))).StatusCode);
        var spoofed = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(Register(spoofed, "203.0.113.70", "198.51.100.24"))).StatusCode);
        var mapped = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(Register(mapped, "::ffff:203.0.113.71", null))).StatusCode);

        Assert.Equal(IPAddress.Parse("198.51.100.23"), (await SessionsAsync(factory, viaProxy)).Single().IpAddress);
        Assert.Equal(IPAddress.Parse("198.51.100.23"), (await RegisteredAuditAsync(factory, viaProxy)).IpAddress);
        Assert.Equal(IPAddress.Parse("203.0.113.70"), (await SessionsAsync(factory, spoofed)).Single().IpAddress);
        Assert.Equal(IPAddress.Parse("203.0.113.70"), (await RegisteredAuditAsync(factory, spoofed)).IpAddress);
        Assert.Equal(IPAddress.Parse("203.0.113.71"), (await SessionsAsync(factory, mapped)).Single().IpAddress);
        Assert.Equal("FamilySafetyTests/1.0", (await SessionsAsync(factory, viaProxy)).Single().UserAgent);
    }

    private static HttpRequestMessage Register(string email, string remoteIp, string? forwardedFor)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, TestData.RegisterRoute)
        {
            Content = JsonContent.Create(new { email, password = TestData.StrongPassword() }),
        };
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, remoteIp);
        request.Headers.TryAddWithoutValidation("User-Agent", "FamilySafetyTests/1.0");
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        return request;
    }

    private static async Task<List<AuthSession>> SessionsAsync(ApiFactory factory, string email)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = email.ToUpperInvariant();
        var userId = await db.Users.Where(u => u.NormalizedEmail == normalized).Select(u => u.Id).SingleAsync();
        return await db.Set<AuthSession>().AsNoTracking().Where(s => s.UserId == userId).ToListAsync();
    }

    private static async Task<AuditEvent> RegisteredAuditAsync(ApiFactory factory, string email)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var normalized = email.ToUpperInvariant();
        var userId = await db.Users.Where(u => u.NormalizedEmail == normalized).Select(u => u.Id).SingleAsync();
        return await db.Set<AuditEvent>().AsNoTracking().SingleAsync(a => a.ActorUserId == userId && a.EventType == "auth.registered");
    }
}
