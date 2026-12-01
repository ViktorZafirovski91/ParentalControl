using System.Data;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Npgsql;

namespace FamilySafety.Api.Modules.Identity.Lockout;

/// <summary>Not bound from configuration; tests shorten the wait to exercise the fail-closed path.</summary>
public sealed class AccountAttemptOptions
{
    public static readonly TimeSpan MinRowLockTimeout = TimeSpan.FromMilliseconds(1);
    public static readonly TimeSpan MaxRowLockTimeout = TimeSpan.FromSeconds(30);

    public const string InvalidTimeoutMessage =
        "AccountAttemptOptions.RowLockTimeout must be between 1 ms and 30 s (0 would mean wait forever in PostgreSQL).";

    /// <summary>
    /// How long an attempt waits for the per-user row lock before failing closed. The lock is held only for a few
    /// statements (never for password hashing), so a short wait is enough. Must be at least 1 ms: PostgreSQL
    /// treats <c>lock_timeout = 0</c> as "wait forever".
    /// </summary>
    public TimeSpan RowLockTimeout { get; set; } = TimeSpan.FromSeconds(2);
}

/// <summary>The row lock could not be taken (or a statement under it timed out). Callers fail closed.</summary>
public sealed class AccountAttemptContendedException(Exception? inner = null)
    : Exception("The account is busy with concurrent attempts.", inner);

public sealed record AttemptFailure(bool LockoutStarted, int RetryAfterSeconds);

/// <summary>
/// Serializes the state changes of credential attempts per account (ADR-0001 H1, lockout scope X2): password
/// logins now, MFA/recovery code attempts in S7, password re-entry and code checks in S6.
/// <para>
/// Protocol: the caller verifies the secret <b>before</b> calling <see cref="BeginAsync"/> (no connection or lock
/// is held during PBKDF2), passing a <see cref="CredentialSnapshot"/> of what it verified against. The guard
/// then opens a transaction, takes <c>SELECT ... FOR UPDATE</c> on the user row with a bounded
/// <c>lock_timeout</c>, re-reads the user, and refuses (returns null) if the credential changed in between, so a
/// stale verification is never applied. Under the lock the caller checks lockout and counts or resets with
/// single atomic UPDATEs. Lockout is evaluated against the injected <see cref="TimeProvider"/>.
/// </para>
/// Parents are always lockable: a user row with <c>LockoutEnabled = false</c> is treated as enabled.
/// </summary>
public sealed class AccountAttemptGuard(
    AppDbContext db,
    TimeProvider timeProvider,
    IOptions<IdentityOptions> identityOptions,
    IOptions<AccountAttemptOptions> attemptOptions,
    ILogger<AccountAttemptGuard> logger)
{
    /// <summary>
    /// Begins an attempt scope for a user tracked by <paramref name="db"/>. Returns null when the user's credential
    /// no longer matches <paramref name="verified"/> (the caller may re-verify once). Pass
    /// <see cref="CancellationToken.None"/> once a secret has been verified, so an aborted request is still counted.
    /// </summary>
    /// <exception cref="AccountAttemptContendedException">The lock was not granted within the timeout.</exception>
    public async Task<AccountAttemptScope?> BeginAsync(ParentUser user, CredentialSnapshot verified, CancellationToken cancellationToken)
    {
        var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        try
        {
            var timeout = $"{Math.Max(1, (long)attemptOptions.Value.RowLockTimeout.TotalMilliseconds)}ms";
            await db.Database.ExecuteSqlInterpolatedAsync($"SELECT set_config('lock_timeout', {timeout}, true)", cancellationToken);
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT 1 FROM identity.users WHERE \"Id\" = {user.Id} FOR UPDATE", cancellationToken);
            await db.Entry(user).ReloadAsync(cancellationToken);

            if (!verified.Matches(user))
            {
                await transaction.DisposeAsync();
                return null;
            }

            if (!user.LockoutEnabled)
            {
                IdentityLog.LockoutDisabledIgnored(logger, user.Id);
            }

            return new AccountAttemptScope(db, transaction, user, timeProvider, identityOptions.Value.Lockout);
        }
        catch (Exception ex) when (AccountAttemptScope.IsLockTimeout(ex))
        {
            await transaction.DisposeAsync();
            throw new AccountAttemptContendedException(ex);
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }
}

/// <summary>The credential state a secret was verified against (password hash and security stamp).</summary>
public sealed record CredentialSnapshot(string? PasswordHash, string? SecurityStamp)
{
    public static CredentialSnapshot Of(ParentUser user) => new(user.PasswordHash, user.SecurityStamp);

    public bool Matches(ParentUser user) =>
        string.Equals(PasswordHash, user.PasswordHash, StringComparison.Ordinal)
        && string.Equals(SecurityStamp, user.SecurityStamp, StringComparison.Ordinal);

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Secret(nameof(PasswordHash), PasswordHash).Secret(nameof(SecurityStamp), SecurityStamp);
        return true;
    }
}

/// <summary>An open attempt on one locked user row. Dispose without <see cref="CommitAsync"/> rolls back.</summary>
public sealed class AccountAttemptScope(
    AppDbContext db,
    IDbContextTransaction transaction,
    ParentUser user,
    TimeProvider timeProvider,
    LockoutOptions lockout) : IAsyncDisposable
{
    /// <summary>The user as re-read under the row lock.</summary>
    public ParentUser User => user;

    /// <summary>Parents are always lockable, so <c>LockoutEnabled</c> is deliberately not consulted.</summary>
    public bool IsLockedOut => user.LockoutEnd is { } end && end > timeProvider.GetUtcNow();

    public int RetryAfterSeconds => SecondsUntil(user.LockoutEnd);

    /// <summary>
    /// Counts one failed attempt atomically. The failure that reaches the limit sets the lockout end and resets the
    /// counter (Identity semantics), and is reported as <see cref="AttemptFailure.LockoutStarted"/> exactly once.
    /// </summary>
    public async Task<AttemptFailure> RecordFailureAsync(CancellationToken cancellationToken)
    {
        var max = lockout.MaxFailedAccessAttempts;
        var lockoutEnd = timeProvider.GetUtcNow() + lockout.DefaultLockoutTimeSpan;
        var startsLockout = user.AccessFailedCount + 1 >= max;
        var stamp = Guid.NewGuid().ToString();

        // One statement, under the row lock: no lost increments and no stale-entity overwrite.
        await MapLockTimeoutAsync(() => db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.AccessFailedCount, u => u.AccessFailedCount + 1 >= max ? 0 : u.AccessFailedCount + 1)
            .SetProperty(u => u.LockoutEnd, u => u.AccessFailedCount + 1 >= max ? lockoutEnd : u.LockoutEnd)
            .SetProperty(u => u.ConcurrencyStamp, stamp), cancellationToken));
        await db.Entry(user).ReloadAsync(cancellationToken);

        return new AttemptFailure(startsLockout, startsLockout ? SecondsUntil(lockoutEnd) : 0);
    }

    /// <summary>Resets the counter at full authentication (H1: never while an MFA step is pending).</summary>
    public async Task ResetFailuresAsync(CancellationToken cancellationToken)
    {
        if (user.AccessFailedCount == 0)
        {
            return;
        }

        var stamp = Guid.NewGuid().ToString();
        await MapLockTimeoutAsync(() => db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.AccessFailedCount, 0)
            .SetProperty(u => u.ConcurrencyStamp, stamp), cancellationToken));
        await db.Entry(user).ReloadAsync(cancellationToken);
    }

    /// <summary>Replaces the stored hash under the lock (for example after <c>SuccessRehashNeeded</c>).</summary>
    public async Task UpdatePasswordHashAsync(string newHash, CancellationToken cancellationToken)
    {
        var stamp = Guid.NewGuid().ToString();
        await MapLockTimeoutAsync(() => db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.PasswordHash, newHash)
            .SetProperty(u => u.ConcurrencyStamp, stamp), cancellationToken));
        await db.Entry(user).ReloadAsync(cancellationToken);
    }

    /// <summary>
    /// Runs other work (for example <c>SessionRevocation.RevokeAllSessionsAsync</c> in S6/S7) inside this scope's
    /// transaction. The scope's <c>lock_timeout</c> applies to every statement, so a lock wait on another row (a
    /// session row held by a concurrent refresh or logout) is reported as <see cref="AccountAttemptContendedException"/>
    /// and the caller fails closed, never with a 500.
    /// </summary>
    public async Task<T> ExecuteAsync<T>(Func<Task<T>> work)
    {
        try
        {
            return await work();
        }
        catch (Exception ex) when (IsLockTimeout(ex))
        {
            throw new AccountAttemptContendedException(ex);
        }
    }

    /// <inheritdoc cref="ExecuteAsync{T}(Func{Task{T}})"/>
    public Task ExecuteAsync(Func<Task> work) => ExecuteAsync(async () =>
    {
        await work();
        return 0;
    });

    /// <summary>Saves pending changes (session, audit) and commits, releasing the row lock.</summary>
    public async Task CommitAsync(CancellationToken cancellationToken)
    {
        await MapLockTimeoutAsync(() => db.SaveChangesAsync(cancellationToken));
        await MapLockTimeoutAsync(async () =>
        {
            await transaction.CommitAsync(cancellationToken);
            return 0;
        });
    }

    public ValueTask DisposeAsync() => transaction.DisposeAsync();

    /// <summary>
    /// PostgreSQL 55P03 (lock_not_available), raised directly or wrapped by EF at any depth. A lock timeout inside
    /// <c>SaveChanges</c> arrives twice wrapped: the execution strategy's "transient failure"
    /// <see cref="InvalidOperationException"/> around a <see cref="DbUpdateException"/> around the
    /// <see cref="PostgresException"/>.
    /// </summary>
    internal static bool IsLockTimeout(Exception ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            if (current is PostgresException { SqlState: PostgresErrorCodes.LockNotAvailable })
            {
                return true;
            }
        }

        return false;
    }

    // lock_timeout stays in force for the whole transaction, so any later statement that waits too long on
    // another lock is also reported as contention (fail closed) rather than as a 500.
    private static async Task MapLockTimeoutAsync<T>(Func<Task<T>> statement)
    {
        try
        {
            await statement();
        }
        catch (Exception ex) when (IsLockTimeout(ex))
        {
            throw new AccountAttemptContendedException(ex);
        }
    }

    private int SecondsUntil(DateTimeOffset? end)
    {
        var remaining = end is null ? TimeSpan.Zero : end.Value - timeProvider.GetUtcNow();
        return Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
    }
}
