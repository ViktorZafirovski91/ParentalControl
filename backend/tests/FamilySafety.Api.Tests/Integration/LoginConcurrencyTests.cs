using System.Net;
using System.Net.Http.Json;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Persistence;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// Review fix D1 / S4-M1: credential attempts are serialized per user under a row lock, so parallel wrong
/// guesses are all counted, never 500, and start exactly one lockout. Also the fail-closed contention path, the
/// one-hash-verify-per-attempt rule, and the over-long-password rule.
/// </summary>
[Collection(PostgresCollection.Name)]
public class LoginConcurrencyTests(PostgresFixture postgres)
{
    private async Task<(Guid Id, int Count, DateTimeOffset? LockoutEnd)> UserStateAsync(string email)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var normalized = email.ToUpperInvariant();
        var user = await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.AsNoTracking()
            .SingleAsync(u => u.NormalizedEmail == normalized);
        return (user.Id, user.AccessFailedCount, user.LockoutEnd);
    }

    private async Task<List<AuditEvent>> AuditAsync(Guid userId, string eventType)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuditEvent>().AsNoTracking()
            .Where(a => a.ActorUserId == userId && a.EventType == eventType).ToListAsync();
    }

    [Fact]
    public async Task Twenty_parallel_wrong_passwords_count_exactly_ten_then_423_with_one_lockout_event()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();

        var statuses = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(_ => client.LoginAsync(email, "Wrong-password-1234"))
            .Select(async t => (await t).StatusCode));

        Assert.DoesNotContain(HttpStatusCode.InternalServerError, statuses);
        // Serialized: 9 plain failures, the 10th starts the lockout, the other 10 find the account locked.
        Assert.Equal(9, statuses.Count(s => s == HttpStatusCode.Unauthorized));
        Assert.Equal(11, statuses.Count(s => s == (HttpStatusCode)423));

        var (userId, count, lockoutEnd) = await UserStateAsync(email);
        Assert.True(lockoutEnd > DateTimeOffset.UtcNow);
        Assert.Equal(0, count); // Identity semantics: the counter restarts when the lockout starts
        Assert.Single(await AuditAsync(userId, "auth.lockout.started"));
        var failed = await AuditAsync(userId, "auth.login.failed");
        Assert.Equal(9, failed.Count(e => e.Data.Contains("bad_password", StringComparison.Ordinal)));
        Assert.Equal(10, failed.Count(e => e.Data.Contains("\"locked\"", StringComparison.Ordinal)));

        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
    }

    [Fact]
    public async Task A_correct_login_during_a_parallel_guessing_burst_never_500s()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();

        var wrong = Enumerable.Range(0, 5).Select(_ => client.LoginAsync(email, "Wrong-password-1234"));
        var right = Enumerable.Range(0, 3).Select(_ => client.LoginAsync(email, password));
        var responses = await Task.WhenAll(wrong.Concat(right));

        Assert.All(responses, r => Assert.Contains(r.StatusCode, new[] { HttpStatusCode.OK, HttpStatusCode.Unauthorized }));
        Assert.Equal(3, responses.Count(r => r.StatusCode == HttpStatusCode.OK));

        // Attempts are serialized, so the final counter equals the wrong guesses committed after the last
        // success, in the order their audit rows were written under the lock.
        var (userId, count, _) = await UserStateAsync(email);
        var lastSuccess = (await AuditAsync(userId, "auth.login.succeeded")).Max(e => e.OccurredAt);
        var failuresAfter = (await AuditAsync(userId, "auth.login.failed")).Count(e => e.OccurredAt > lastSuccess);
        Assert.Equal(failuresAfter, count);
        Assert.InRange(count, 0, 5);
    }

    [Fact]
    public async Task Lock_contention_fails_closed_as_401_with_audit_and_no_session()
    {
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = TimeSpan.FromMilliseconds(200))));
        var client = factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        var (userId, _, _) = await UserStateAsync(email);

        // Another transaction holds the user's row lock for the whole attempt.
        await using var connection = new NpgsqlConnection(postgres.ConnectionString);
        await connection.OpenAsync();
        await using var blocker = await connection.BeginTransactionAsync();
        await using (var command = new NpgsqlCommand("SELECT 1 FROM identity.users WHERE \"Id\" = @id FOR UPDATE", connection, blocker))
        {
            command.Parameters.AddWithValue("id", userId);
            await command.ExecuteNonQueryAsync();
        }

        var response = await client.LoginAsync(email, password);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidCredentials, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        Assert.Null(response.RefreshCookieHeader());
        await blocker.RollbackAsync();

        Assert.Contains(await AuditAsync(userId, "auth.login.failed"), e => e.Data.Contains(AuthAuditEvents.LoginFailedReasons.Contended, StringComparison.Ordinal));
        Assert.Empty(await AuditAsync(userId, "auth.login.succeeded"));
    }

    [Fact]
    public async Task Unknown_email_and_wrong_password_each_verify_exactly_one_hash()
    {
        var counter = new CountingPasswordHasher();
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(_ => counter))));
        var client = factory.CreateApiClient();
        var (email, _, _) = await client.RegisterParentAsync();

        counter.Reset();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(TestData.UniqueEmail(), "Wrong-password-1234")).StatusCode);
        Assert.Equal(1, counter.Verifications);

        counter.Reset();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(1, counter.Verifications);

        counter.Reset();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync("not-an-email", "Wrong-password-1234")).StatusCode);
        Assert.Equal(1, counter.Verifications);
        Assert.True(counter.DummyHashUsedTheInjectedHasher, "the dummy hash must come from the injected hasher");
    }

    [Fact]
    public async Task Password_longer_than_the_maximum_is_invalid_credentials_without_counting()
    {
        var client = postgres.Factory.CreateApiClient();
        var (email, _, _) = await client.RegisterParentAsync();

        var response = await client.LoginAsync(email, new string('x', 129));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidCredentials, (await response.ReadJsonAsync()).GetProperty("code").GetString());
        var (userId, count, _) = await UserStateAsync(email);
        Assert.Equal(0, count);
        var audit = Assert.Single(await AuditAsync(userId, "auth.login.failed"));
        Assert.Contains(AuthAuditEvents.LoginFailedReasons.PasswordTooLong, audit.Data, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Lockout_follows_the_injected_clock()
    {
        // Far from real time, so the test fails if anything consults the system clock instead of the injected one.
        var start = DateTimeOffset.UtcNow.AddDays(-30);
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(start);
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(clock)));
        var client = factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        for (var i = 0; i < 10; i++)
        {
            await client.LoginAsync(email, "Wrong-password-1234");
        }

        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
        var (_, _, lockoutEnd) = await UserStateAsync(email);
        Assert.NotNull(lockoutEnd);
        Assert.InRange(lockoutEnd!.Value - (start + TimeSpan.FromMinutes(15)), -TimeSpan.FromMilliseconds(1), TimeSpan.FromMilliseconds(1)); // Postgres stores microseconds

        clock.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromSeconds(1));

        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, password)).StatusCode);
    }

    [Fact]
    public async Task No_connection_or_transaction_is_held_while_the_password_is_hashed()
    {
        var probes = new List<(System.Data.ConnectionState State, bool InTransaction)>();
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(sp =>
                new ConnectionProbeHasher(sp.GetRequiredService<AppDbContext>(), probes)))));
        var client = factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        lock (probes)
        {
            probes.Clear();
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, password)).StatusCode);

        lock (probes)
        {
            Assert.Equal(2, probes.Count);
            Assert.All(probes, p =>
            {
                Assert.Equal(System.Data.ConnectionState.Closed, p.State);
                Assert.False(p.InTransaction);
            });
        }
    }

    [Fact]
    public async Task A_user_with_lockout_disabled_is_still_locked_and_a_warning_is_logged()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>());
        var client = factory.CreateApiClient();
        var (email, password, _) = await client.RegisterParentAsync();
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var normalized = email.ToUpperInvariant();
            await scope.ServiceProvider.GetRequiredService<AppDbContext>().Users.Where(u => u.NormalizedEmail == normalized)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEnabled, false));
        }

        for (var i = 0; i < 9; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        }

        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1015);
    }

    /// <summary>Records whether the request's DbContext holds a connection or transaction during verification.</summary>
    private sealed class ConnectionProbeHasher(AppDbContext db, List<(System.Data.ConnectionState, bool)> probes) : IPasswordHasher<ParentUser>
    {
        private readonly PasswordHasher<ParentUser> _inner = new();

        public string HashPassword(ParentUser user, string password) => _inner.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(ParentUser user, string hashedPassword, string providedPassword)
        {
            if (user.Id != Guid.Empty)
            {
                lock (probes)
                {
                    probes.Add((db.Database.GetDbConnection().State, db.Database.CurrentTransaction is not null));
                }
            }

            return _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }

    /// <summary>Wraps the real hasher and counts verifications (the decorator is shared across scopes on purpose).</summary>
    private sealed class CountingPasswordHasher : IPasswordHasher<ParentUser>
    {
        private readonly PasswordHasher<ParentUser> _inner = new();
        private int _verifications;

        public int Verifications => _verifications;

        public bool DummyHashUsedTheInjectedHasher { get; private set; }

        public void Reset() => Interlocked.Exchange(ref _verifications, 0);

        public string HashPassword(ParentUser user, string password)
        {
            if (user.Id == Guid.Empty)
            {
                DummyHashUsedTheInjectedHasher = true; // the dummy user has no id
            }

            return _inner.HashPassword(user, password);
        }

        public PasswordVerificationResult VerifyHashedPassword(ParentUser user, string hashedPassword, string providedPassword)
        {
            Interlocked.Increment(ref _verifications);
            return _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }
}
