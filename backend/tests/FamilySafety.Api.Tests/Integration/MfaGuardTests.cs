using System.Data.Common;
using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// ADR-0002 "Attempt guard rule" on every S6/S7 verifying step (setup, confirm, <c>login/mfa</c>, regenerate):
/// shared account counter, 423 without increment, fail-closed contention (including statements after the lock
/// and the in-scope revoke-all), 20-parallel bursts, the credential snapshot, and same-commit rollback.
/// </summary>
[Collection(PostgresCollection.Name)]
public class MfaGuardTests(PostgresFixture postgres)
{
    private static readonly TimeSpan ShortLock = TimeSpan.FromMilliseconds(200);

    private MfaTestHost ShortLockHost(params IInterceptor[] interceptors) => MfaTestHost.Create(postgres, services: s =>
    {
        s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = ShortLock);
        if (interceptors.Length > 0)
        {
            s.ConfigureDbContext<AppDbContext>(o => o.AddInterceptors(interceptors));
        }
    });

    private static Task LockAccountAsync(MfaTestHost host, Guid userId, int count) =>
        host.DbAsync(db => db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.LockoutEnd, host.Clock.GetUtcNow() + TimeSpan.FromMinutes(15))
            .SetProperty(u => u.AccessFailedCount, count)));

    // ----- shared counter -----

    [Fact]
    public async Task Six_wrong_passwords_and_four_wrong_codes_lock_the_account_once()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);
        for (var i = 0; i < 6; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(parent.Email, "Wrong-password-1234")).StatusCode);
        }

        var wrong = host.WrongCode(parent.Secret);
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add((await host.LoginMfaAsync(mfaToken, wrong)).StatusCode);
        }

        Assert.Equal(new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, (HttpStatusCode)423 }, statuses);
        Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted));
        Assert.Equal((HttpStatusCode)423, (await host.Client.LoginAsync(parent.Email, parent.Password)).StatusCode);
    }

    [Fact]
    public async Task Setup_and_regenerate_successes_do_not_reset_the_counter()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, token, _) = await host.RegisterAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(email, "Wrong-password-1234")).StatusCode);
        await host.StartSetupAsync(token, password);
        Assert.Equal(1, (await host.UserAsync(userId)).AccessFailedCount);

        var parent = await host.EnrollAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Client.LoginAsync(parent.Email, "Wrong-password-1234")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret))).StatusCode);
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }

    // ----- already locked: 423, nothing counted, on all four steps -----

    [Fact]
    public async Task A_locked_account_gets_423_with_no_increment_on_every_mfa_step()
    {
        await using var host = MfaTestHost.Create(postgres);

        var (userA, _, passwordA, tokenA, _) = await host.RegisterAsync();
        await LockAccountAsync(host, userA, 3);
        var setup = await host.SetupAsync(tokenA, passwordA);

        var (userB, _, passwordB, tokenB, _) = await host.RegisterAsync();
        var secretB = await host.StartSetupAsync(tokenB, passwordB);
        await LockAccountAsync(host, userB, 3);
        var confirm = await host.ConfirmAsync(tokenB, host.CurrentCode(secretB));

        var c = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(c);
        await LockAccountAsync(host, c.UserId, 3);
        var loginMfa = await host.LoginMfaAsync(mfaToken, host.CurrentCode(c.Secret));
        var regenerate = await host.RegenerateAsync(c.AccessToken, host.CurrentCode(c.Secret));

        foreach (var response in new[] { setup, confirm, loginMfa, regenerate })
        {
            Assert.Equal((HttpStatusCode)423, response.StatusCode);
            var body = await response.ReadJsonAsync();
            Assert.Equal(ProblemCodes.AccountLocked, body.GetProperty("code").GetString());
            Assert.True(body.GetProperty("retryAfter").GetInt32() > 0);
            Assert.NotNull(response.Headers.RetryAfter);
        }

        Assert.All(new[] { userA, userB, c.UserId }, id => Assert.Equal(3, host.UserAsync(id).Result.AccessFailedCount));
        Assert.Null((await host.UserAsync(userA)).TotpPendingSecretProtected);
        Assert.False((await host.UserAsync(userB)).TwoFactorEnabled);
        Assert.Equal(0, Assert.Single(await host.ChallengesAsync(c.UserId)).FailedAttempts);
        Assert.Null(Assert.Single(await host.ChallengesAsync(c.UserId)).ConsumedAt);
        Assert.Empty(await host.AuditAsync(c.UserId, AuthAuditEvents.LockoutStarted));
        Assert.Equal(2, (await host.AuditAsync(c.UserId, AuthAuditEvents.MfaChallengeFailed)).Count(e => e.Reason() == "locked"));
        Assert.Equal("locked", Assert.Single(await host.AuditAsync(userA, AuthAuditEvents.LoginFailed)).Reason());
    }

    // ----- contention: row lock held elsewhere -----

    [Fact]
    public async Task Contention_fails_closed_on_every_mfa_step_with_the_endpoint_code_and_no_state_change()
    {
        await using var host = ShortLockHost();
        var (userA, _, passwordA, tokenA, _) = await host.RegisterAsync();
        var (userB, _, passwordB, tokenB, _) = await host.RegisterAsync();
        var secretB = await host.StartSetupAsync(tokenB, passwordB);
        var c = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(c);
        Assert.Equal(4, (await (await host.LoginMfaAsync(mfaToken, host.WrongCode(c.Secret))).ReadJsonAsync()).GetProperty("attemptsRemaining").GetInt32());
        var codesBefore = (await host.RecoveryCodeRowsAsync(c.UserId)).Select(r => r.Id).Order().ToArray();

        HttpResponseMessage setup, confirm, loginMfa, regenerate;
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userA))
        {
            setup = await host.SetupAsync(tokenA, passwordA);
        }

        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", userB))
        {
            confirm = await host.ConfirmAsync(tokenB, host.CurrentCode(secretB));
        }

        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.users", c.UserId))
        {
            loginMfa = await host.LoginMfaAsync(mfaToken, host.CurrentCode(c.Secret));
            regenerate = await host.RegenerateAsync(c.AccessToken, host.CurrentCode(c.Secret));
        }

        Assert.Equal(ProblemCodes.InvalidCredentials, await MfaTestHost.CodeOf(setup));
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(confirm));
        var loginBody = await loginMfa.ReadJsonAsync();
        Assert.Equal(ProblemCodes.InvalidMfaCode, loginBody.GetProperty("code").GetString());
        Assert.Equal(4, loginBody.GetProperty("attemptsRemaining").GetInt32()); // unchanged
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(regenerate));
        Assert.All(new[] { setup, confirm, loginMfa, regenerate }, r => Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode));
        Assert.Null(loginMfa.RefreshCookieHeader());

        // No state change.
        Assert.Null((await host.UserAsync(userA)).TotpPendingSecretProtected);
        Assert.Equal(0, (await host.UserAsync(userA)).AccessFailedCount);
        Assert.False((await host.UserAsync(userB)).TwoFactorEnabled);
        Assert.Null((await host.SessionsAsync(userB)).Single().RevokedAt);
        var challenge = Assert.Single(await host.ChallengesAsync(c.UserId));
        Assert.Equal(1, challenge.FailedAttempts);
        Assert.Null(challenge.ConsumedAt);
        Assert.Equal(1, (await host.UserAsync(c.UserId)).AccessFailedCount);
        Assert.Equal(codesBefore, (await host.RecoveryCodeRowsAsync(c.UserId)).Select(r => r.Id).Order().ToArray());

        // Audit "contended" on each step's failure event, written after the rollback.
        Assert.Equal("contended", Assert.Single(await host.AuditAsync(userA, AuthAuditEvents.LoginFailed)).Reason());
        Assert.Equal("contended", Assert.Single(await host.AuditAsync(userB, AuthAuditEvents.MfaChallengeFailed)).Reason());
        Assert.Equal(2, (await host.AuditAsync(c.UserId, AuthAuditEvents.MfaChallengeFailed)).Count(e => e.Reason() == "contended"));
    }

    [Fact]
    public async Task A_session_row_lock_during_the_confirm_revoke_all_is_contended_and_rolls_everything_back()
    {
        await using var host = ShortLockHost();
        var (userId, _, password, token, cookie) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);

        HttpResponseMessage response;
        await using (await RowLockBlocker.LockAsync(postgres.ConnectionString, "identity.auth_sessions", RefreshTestData.SessionIdOf(token)))
        {
            response = await host.ConfirmAsync(token, host.CurrentCode(secret));
        }

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(response));
        var user = await host.UserAsync(userId);
        Assert.False(user.TwoFactorEnabled);
        Assert.NotNull(user.TotpPendingSecretProtected);
        Assert.Empty(await host.RecoveryCodeRowsAsync(userId));
        Assert.Null(Assert.Single(await host.SessionsAsync(userId)).RevokedAt);
        Assert.Empty(await host.AuditAsync(userId, AuthAuditEvents.SessionsRevokedAll));
        Assert.Equal(HttpStatusCode.OK, (await host.Client.RefreshAsync(cookie)).StatusCode);
        Assert.DoesNotContain(host.Logs.Records, r => r.EventId.Id == 1021 && r.Text.Contains(userId.ToString()));
    }

    [Fact]
    public async Task A_lock_timeout_on_the_final_save_after_the_revoke_rolls_the_confirm_back()
    {
        var failSave = new LockTimeoutOnSessionInsert();
        await using var host = ShortLockHost(failSave);
        var (userId, _, password, token, cookie) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        failSave.Armed = true;

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));
        failSave.Armed = false;

        Assert.True(failSave.Fired);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(response));
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
        Assert.Null(Assert.Single(await host.SessionsAsync(userId)).RevokedAt); // the revoke rolled back with it
        Assert.Equal(HttpStatusCode.OK, (await host.Client.RefreshAsync(cookie)).StatusCode);
        Assert.Equal("contended", Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed)).Reason());
    }

    [Fact]
    public async Task Mfa_enabled_between_the_confirm_pre_check_and_the_lock_is_409_decided_under_the_lock()
    {
        // The live-sid re-check would normally catch a racing confirm (the winner revokes every session); this
        // hook enables MFA without revoking, so only the under-lock re-check and the conditional update stand.
        var hook = new BeforeUserRowLockHook();
        await using var host = ShortLockHost(hook);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        hook.Arm(() => ExecuteSqlAsync("UPDATE identity.users SET \"TwoFactorEnabled\" = true WHERE \"Id\" = @id", userId));

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.True(hook.Fired);
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaAlreadyEnabled, await MfaTestHost.CodeOf(response));
        var user = await host.UserAsync(userId);
        Assert.Null(user.TotpSecretProtected);
        Assert.Empty(await host.RecoveryCodeRowsAsync(userId));
        Assert.Null(Assert.Single(await host.SessionsAsync(userId)).RevokedAt);
    }

    [Fact]
    public async Task A_session_revoked_between_the_regenerate_pre_check_and_the_lock_is_session_expired_under_the_lock()
    {
        // ADR-0002 "Recovery codes": the live sid is re-checked under the lock. The hook revokes the session after
        // the pre-check passed (as a logout-all committing while this request queued would), so only the
        // under-lock re-check stands between a revoked session and a fresh set of recovery codes.
        var hook = new BeforeUserRowLockHook();
        await using var host = ShortLockHost(hook);
        var parent = await host.EnrollAsync();
        var sessionId = RefreshTestData.SessionIdOf(parent.AccessToken);
        var rowsBefore = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray();
        var stepBefore = (await host.UserAsync(parent.UserId)).TotpLastUsedStep;
        hook.Arm(() => ExecuteSqlAsync(
            "UPDATE identity.auth_sessions SET \"RevokedAt\" = now(), \"RevokedReason\" = 'logout_all' WHERE \"Id\" = @id", sessionId));

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.True(hook.Fired);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(ProblemCodes.SessionExpired, await MfaTestHost.CodeOf(response));
        Assert.Equal(rowsBefore, (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray());
        var user = await host.UserAsync(parent.UserId);
        Assert.Equal(stepBefore, user.TotpLastUsedStep); // the code was not consumed
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
    }

    private async Task ExecuteSqlAsync(string sql, Guid id)
    {
        await using var connection = new NpgsqlConnection(postgres.ConnectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("id", id);
        await command.ExecuteNonQueryAsync();
    }

    // ----- 20 parallel wrong credentials: never 500, exactly one lockout -----

    /// <summary>
    /// The 20 requests queue on one user row lock. With the 2 s default a slow runner can time a queued request out
    /// (a legitimate <c>contended</c> 401 that would skew the exact counts), so the bursts wait up to 10 s per lock.
    /// The counted-failure assertions are unchanged: they hold only if every request is decided under the lock.
    /// </summary>
    private MfaTestHost BurstHost() => MfaTestHost.Create(postgres, services: s =>
        s.Configure<AccountAttemptOptions>(o => o.RowLockTimeout = BurstLockTimeout));

    private static readonly TimeSpan BurstLockTimeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Twenty_parallel_wrong_setup_passwords_lock_once()
    {
        await using var host = BurstHost();
        var (userId, _, _, token, _) = await host.RegisterAsync();

        var statuses = await Task.WhenAll(Enumerable.Range(0, 20).Select(async _ => (await host.SetupAsync(token, "Wrong-password-1234")).StatusCode));

        AssertSerializedBurst(statuses);
        Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted));
        var failed = await host.AuditAsync(userId, AuthAuditEvents.LoginFailed);
        Assert.Equal(9, failed.Count(e => e.Reason() == "bad_password"));
        Assert.Equal(10, failed.Count(e => e.Reason() == "locked"));
    }

    [Fact]
    public async Task Twenty_parallel_wrong_confirm_codes_lock_once()
    {
        await using var host = BurstHost();
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);
        var wrong = host.WrongCode(secret);

        var statuses = await Task.WhenAll(Enumerable.Range(0, 20).Select(async _ => (await host.ConfirmAsync(token, wrong)).StatusCode));

        AssertSerializedBurst(statuses);
        await AssertOneLockoutAndTenCountedCodesAsync(host, userId);
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
    }

    [Fact]
    public async Task Twenty_parallel_wrong_regenerate_codes_lock_once()
    {
        await using var host = BurstHost();
        var parent = await host.EnrollAsync();
        var wrong = host.WrongCode(parent.Secret);

        var statuses = await Task.WhenAll(Enumerable.Range(0, 20).Select(async _ => (await host.RegenerateAsync(parent.AccessToken, wrong)).StatusCode));

        AssertSerializedBurst(statuses);
        await AssertOneLockoutAndTenCountedCodesAsync(host, parent.UserId);
    }

    [Fact]
    public async Task Twenty_parallel_wrong_login_mfa_codes_over_three_challenges_count_exactly_ten_and_lock_once()
    {
        await using var host = BurstHost();
        var parent = await host.EnrollAsync();
        var tokens = new[] { await host.ChallengeAsync(parent), await host.ChallengeAsync(parent), await host.ChallengeAsync(parent) };
        var wrong = host.WrongCode(parent.Secret);

        var responses = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => host.LoginMfaAsync(tokens[i % 3], wrong)));
        var codes = await Task.WhenAll(responses.Select(MfaTestHost.CodeOf));

        Assert.DoesNotContain(responses, r => r.StatusCode == HttpStatusCode.InternalServerError);
        Assert.All(codes, c => Assert.Contains(c, new[] { ProblemCodes.InvalidMfaCode, ProblemCodes.AccountLocked, ProblemCodes.MfaChallengeExpired }));
        Assert.Equal(9, codes.Count(c => c == ProblemCodes.InvalidMfaCode));
        Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.LockoutStarted));
        Assert.Equal(10, (await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed)).Count(e => e.Reason() == "bad_code"));
        Assert.Equal(10, (await host.ChallengesAsync(parent.UserId)).Sum(c => c.FailedAttempts));
        Assert.True((await host.UserAsync(parent.UserId)).LockoutEnd > host.Clock.GetUtcNow());
    }

    private static void AssertSerializedBurst(HttpStatusCode[] statuses)
    {
        Assert.DoesNotContain(HttpStatusCode.InternalServerError, statuses);
        Assert.Equal(9, statuses.Count(s => s == HttpStatusCode.Unauthorized));
        Assert.Equal(11, statuses.Count(s => s == (HttpStatusCode)423));
    }

    private static async Task AssertOneLockoutAndTenCountedCodesAsync(MfaTestHost host, Guid userId)
    {
        Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LockoutStarted));
        var failed = await host.AuditAsync(userId, AuthAuditEvents.MfaChallengeFailed);
        Assert.Equal(10, failed.Count(e => e.Reason() == "bad_code")); // 9 plain + the one that started the lockout
        Assert.Equal(10, failed.Count(e => e.Reason() == "locked"));
        Assert.True((await host.UserAsync(userId)).LockoutEnd > host.Clock.GetUtcNow());
    }

    // ----- setup: credential snapshot (verify before the lock) -----

    [Fact]
    public async Task Setup_re_verifies_once_when_the_password_changes_between_verify_and_lock()
    {
        var hasher = new MutatingPasswordHasher(postgres.ConnectionString, MutatingPasswordHasher.Mode.ChangePasswordOnce);
        await using var host = MfaTestHost.Create(postgres, services: s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(_ => hasher)));
        var (userId, _, password, token, _) = await host.RegisterAsync();
        hasher.Target = userId;

        var response = await host.SetupAsync(token, password);

        Assert.Equal(ProblemCodes.InvalidCredentials, await MfaTestHost.CodeOf(response));
        Assert.Equal(2, hasher.Verifications); // round 1 against the old hash, round 2 against the new one
        Assert.Equal(1, (await host.UserAsync(userId)).AccessFailedCount);
        Assert.Equal("bad_password", Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed)).Reason());
        Assert.Equal(HttpStatusCode.OK, (await host.SetupAsync(token, MutatingPasswordHasher.NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Setup_fails_closed_as_contended_when_the_credential_changes_every_round()
    {
        var hasher = new MutatingPasswordHasher(postgres.ConnectionString, MutatingPasswordHasher.Mode.ChangeStampEveryRound);
        await using var host = MfaTestHost.Create(postgres, services: s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(_ => hasher)));
        var (userId, _, password, token, _) = await host.RegisterAsync();
        hasher.Target = userId;

        var response = await host.SetupAsync(token, password);

        Assert.Equal(ProblemCodes.InvalidCredentials, await MfaTestHost.CodeOf(response));
        Assert.Equal(2, hasher.Verifications);
        var user = await host.UserAsync(userId);
        Assert.Equal(0, user.AccessFailedCount);
        Assert.Null(user.TotpPendingSecretProtected);
        Assert.Equal("contended", Assert.Single(await host.AuditAsync(userId, AuthAuditEvents.LoginFailed)).Reason());
    }

    [Fact]
    public async Task No_connection_or_transaction_is_held_while_the_setup_password_is_hashed()
    {
        var probes = new List<(System.Data.ConnectionState State, bool InTransaction)>();
        await using var host = MfaTestHost.Create(postgres, services: s =>
            s.Replace(ServiceDescriptor.Scoped<IPasswordHasher<ParentUser>>(sp => new ConnectionProbeHasher(sp.GetRequiredService<AppDbContext>(), probes))));
        var (_, _, password, token, _) = await host.RegisterAsync();
        lock (probes)
        {
            probes.Clear();
        }

        Assert.Equal(HttpStatusCode.OK, (await host.SetupAsync(token, password)).StatusCode);

        lock (probes)
        {
            var probe = Assert.Single(probes);
            Assert.False(probe.InTransaction);
        }
    }

    // ----- test doubles -----

    /// <summary>Runs a hook once, just before the guard's <c>SELECT ... FOR UPDATE</c> on the user row.</summary>
    private sealed class BeforeUserRowLockHook : DbCommandInterceptor
    {
        private Func<Task>? _hook;

        public bool Fired { get; private set; }

        public void Arm(Func<Task> hook) => _hook = hook;

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains("FROM identity.users", StringComparison.Ordinal)
                && command.CommandText.Contains("FOR UPDATE", StringComparison.Ordinal)
                && Interlocked.Exchange(ref _hook, null) is { } hook)
            {
                await hook();
                Fired = true;
            }

            return result;
        }
    }

    /// <summary>Throws PostgreSQL 55P03 on the INSERT of the new session (part of the final SaveChanges after the revoke-all).</summary>
    private sealed class LockTimeoutOnSessionInsert : DbCommandInterceptor
    {
        public volatile bool Armed;

        public bool Fired { get; private set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
        {
            if (Armed && command.CommandText.Contains("INSERT INTO identity.auth_sessions", StringComparison.Ordinal))
            {
                Fired = true;
                throw new PostgresException("canceling statement due to lock timeout", "ERROR", "ERROR", PostgresErrorCodes.LockNotAvailable);
            }

            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (Armed && command.CommandText.Contains("INSERT INTO identity.auth_sessions", StringComparison.Ordinal))
            {
                Fired = true;
                throw new PostgresException("canceling statement due to lock timeout", "ERROR", "ERROR", PostgresErrorCodes.LockNotAvailable);
            }

            return ValueTask.FromResult(result);
        }
    }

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
}
