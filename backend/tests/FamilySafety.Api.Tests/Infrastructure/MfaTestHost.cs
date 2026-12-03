using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using OtpNet;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>A parent who completed TOTP enrollment through the real endpoints.</summary>
public sealed record EnrolledParent(
    Guid UserId,
    string Email,
    string Password,
    string Secret,
    string AccessToken,
    string Cookie,
    IReadOnlyList<string> RecoveryCodes,
    string PreEnrollmentAccessToken,
    string PreEnrollmentCookie);

/// <summary>
/// S6/S7 test host: its own <see cref="ApiFactory"/> (fresh rate limiters, captured logs) with a
/// <see cref="FakeTimeProvider"/> so TOTP steps, challenge expiry, and pending-secret expiry are deterministic.
/// The clock starts 5 s into the current real TOTP step: JWT lifetimes are validated on the system clock
/// (ADR-0003), so the fake clock stays near real time and tests only advance it by minutes.
/// </summary>
public sealed class MfaTestHost : IAsyncDisposable
{
    public const string SetupRoute = "/api/auth/mfa/totp/setup";
    public const string ConfirmRoute = "/api/auth/mfa/totp/confirm";
    public const string LoginMfaRoute = "/api/auth/login/mfa";
    public const string RegenerateRoute = "/api/auth/mfa/recovery-codes/regenerate";

    /// <summary>The support operator id the reset tests configure (ADR-0005 decision 4); an opaque test value.</summary>
    public const string TestOperatorId = "op_testops01";

    /// <summary>Configuration that allow-lists <see cref="TestOperatorId"/> in <c>Support:OperatorIds</c>.</summary>
    public static Dictionary<string, string?> WithTestOperator() => new() { ["Support:OperatorIds:0"] = TestOperatorId };

    private MfaTestHost(PostgresFixture postgres, Dictionary<string, string?>? configuration, Action<IServiceCollection>? services)
    {
        Postgres = postgres;
        var now = DateTimeOffset.UtcNow;
        Clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TotpCodes.StepAt(now) * TotpCodes.PeriodSeconds + 5));
        Root = postgres.CreateFactory(configuration ?? []);
        Factory = Root.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddSingleton<TimeProvider>(Clock);
            services?.Invoke(s);
        }));
        Client = Factory.CreateManualCookieClient();
    }

    public PostgresFixture Postgres { get; }

    public FakeTimeProvider Clock { get; }

    public ApiFactory Root { get; }

    public WebApplicationFactory<Program> Factory { get; }

    /// <summary>Sends the CSRF header, keeps no cookies (tests pass cookies explicitly).</summary>
    public HttpClient Client { get; }

    public CapturingLoggerProvider Logs => Root.Logs;

    public static MfaTestHost Create(
        PostgresFixture postgres, Dictionary<string, string?>? configuration = null, Action<IServiceCollection>? services = null) =>
        new(postgres, configuration, services);

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync();
        await Root.DisposeAsync();
    }

    // ----- codes -----

    public static string CodeAt(string base32Secret, DateTimeOffset instant) =>
        new Totp(Base32Encoding.ToBytes(base32Secret)).ComputeTotp(instant.UtcDateTime);

    public string CurrentCode(string base32Secret) => CodeAt(base32Secret, Clock.GetUtcNow());

    /// <summary>Moves to the next TOTP step, so a fresh (non-replayed) code exists.</summary>
    public void NextStep() => Clock.Advance(TimeSpan.FromSeconds(TotpCodes.PeriodSeconds));

    /// <summary>A six-digit code that is valid in none of the window steps around now.</summary>
    public string WrongCode(string base32Secret)
    {
        var now = Clock.GetUtcNow();
        var valid = Enumerable.Range(-1, 3).Select(i => CodeAt(base32Secret, now.AddSeconds(i * TotpCodes.PeriodSeconds))).ToHashSet();
        return Enumerable.Range(0, 1000).Select(i => i.ToString("000000")).First(c => !valid.Contains(c));
    }

    // ----- requests -----

    public Task<HttpResponseMessage> PostAsync(string route, object? body, string? bearer = null, string? cookie = null, HttpClient? client = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route);
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        if (cookie is not null)
        {
            request.Headers.Add("Cookie", $"{RefreshTokenCookie.Name}={cookie}");
        }

        return (client ?? Client).SendAsync(request);
    }

    public Task<HttpResponseMessage> SetupAsync(string accessToken, string password) =>
        PostAsync(SetupRoute, new { currentPassword = password }, accessToken);

    public Task<HttpResponseMessage> ConfirmAsync(string accessToken, string code) =>
        PostAsync(ConfirmRoute, new { code }, accessToken);

    public Task<HttpResponseMessage> LoginMfaAsync(string? mfaToken, string? code = null, string? recoveryCode = null, string? cookie = null) =>
        PostAsync(LoginMfaRoute, new { mfaToken, code, recoveryCode }, cookie: cookie);

    public Task<HttpResponseMessage> RegenerateAsync(string accessToken, string code) =>
        PostAsync(RegenerateRoute, new { code }, accessToken);

    // ----- flows -----

    public async Task<(Guid UserId, string Email, string Password, string AccessToken, string Cookie)> RegisterAsync()
    {
        var (email, password, accessToken, cookie) = await Client.RegisterWithCookieAsync();
        return (UserIdOf(accessToken), email, password, accessToken, cookie);
    }

    /// <summary>Setup with the password; returns the base32 secret.</summary>
    public async Task<string> StartSetupAsync(string accessToken, string password)
    {
        var response = await SetupAsync(accessToken, password);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        return (await response.ReadJsonAsync()).GetProperty("secret").GetString()!;
    }

    /// <summary>Register, setup, and confirm through the real endpoints, then move to the next TOTP step.</summary>
    public async Task<EnrolledParent> EnrollAsync()
    {
        var (userId, email, password, accessToken, cookie) = await RegisterAsync();
        var secret = await StartSetupAsync(accessToken, password);
        var confirm = await ConfirmAsync(accessToken, CurrentCode(secret));
        Assert.Equal(System.Net.HttpStatusCode.OK, confirm.StatusCode);
        var body = await confirm.ReadJsonAsync();
        NextStep();
        return new EnrolledParent(
            userId, email, password, secret,
            body.GetProperty("accessToken").GetString()!,
            confirm.RefreshCookieValue(),
            body.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToArray(),
            accessToken, cookie);
    }

    /// <summary>Password step of login for an enrolled parent; returns the mfaToken.</summary>
    public async Task<string> ChallengeAsync(EnrolledParent parent)
    {
        var response = await Client.LoginAsync(parent.Email, parent.Password);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadJsonAsync();
        Assert.Equal("mfa_required", body.GetProperty("status").GetString());
        return body.GetProperty("mfaToken").GetString()!;
    }

    // ----- database reads -----

    public async Task<T> DbAsync<T>(Func<AppDbContext, Task<T>> work)
    {
        await using var scope = Factory.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    public Task<ParentUser> UserAsync(Guid userId) => DbAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Id == userId));

    public Task<List<AuthSession>> SessionsAsync(Guid userId) =>
        DbAsync(db => db.Set<AuthSession>().AsNoTracking().Where(s => s.UserId == userId).ToListAsync());

    public Task<List<MfaChallenge>> ChallengesAsync(Guid userId) =>
        DbAsync(db => db.Set<MfaChallenge>().AsNoTracking().Where(c => c.UserId == userId).OrderBy(c => c.CreatedAt).ToListAsync());

    public Task<List<RecoveryCode>> RecoveryCodeRowsAsync(Guid userId) =>
        DbAsync(db => db.Set<RecoveryCode>().AsNoTracking().Where(c => c.UserId == userId).ToListAsync());

    internal Task<List<AuditEvent>> AuditAsync(Guid userId, string? eventType = null) =>
        DbAsync(db => db.Set<AuditEvent>().AsNoTracking()
            .Where(a => a.ActorUserId == userId && (eventType == null || a.EventType == eventType))
            .OrderBy(a => a.OccurredAt).ToListAsync());

    public static Guid UserIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sub").GetString()!);

    public static string[] AmrOf(string accessToken) =>
        TokenForge.DecodeSegment(accessToken, 1).GetProperty("amr").EnumerateArray().Select(a => a.GetString()!).ToArray();

    /// <summary>Runs the <see cref="MfaReset"/> service as <paramref name="operatorId"/> (default <see cref="TestOperatorId"/>).</summary>
    public async Task<MfaResetResult> ResetMfaAsync(Guid userId, string ticketId, string operatorId = TestOperatorId)
    {
        await using var scope = Factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<MfaReset>().ResetAsync(userId, ticketId, operatorId, CancellationToken.None);
    }

    public static async Task<string?> CodeOf(HttpResponseMessage response) =>
        response.Content.Headers.ContentLength == 0 ? null
        : (await response.ReadJsonAsync()).TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String ? code.GetString() : null;
}
