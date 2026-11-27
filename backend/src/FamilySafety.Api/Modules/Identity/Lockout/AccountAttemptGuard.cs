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
    /// <summary>How long an attempt waits for the per-user row lock before failing closed.</summary>
    public TimeSpan RowLockTimeout { get; set; } = TimeSpan.FromSeconds(10);
}

/// <summary>The row lock could not be taken in time. Callers fail closed (never 500, never a free attempt).</summary>
public sealed class AccountAttemptContendedException(Exception inner)
    : Exception("The account is busy with concurrent attempts.", inner);

public sealed record AttemptFailure(bool LockoutStarted, int RetryAfterSeconds);

/// <summary>
/// Serializes credential attempts per account (ADR-0001 H1, lockout scope X2): password logins now, MFA/recovery
/// code attempts in S7, password re-entry and code checks in S6. Each attempt runs in a transaction holding
/// <c>SELECT ... FOR UPDATE</c> on the user row, re-reads the user under the lock, and changes the counter with a
/// single atomic UPDATE. Parallel guesses therefore queue instead of racing, every failure is counted, and the
/// lockout starts exactly once. Lockout is evaluated against the injected <see cref="TimeProvider"/>.
/// </summary>
public sealed class AccountAttemptGuard(
    AppDbContext db,
    TimeProvider timeProvider,
    IOptions<IdentityOptions> identityOptions,
    IOptions<AccountAttemptOptions> attemptOptions)
{
    /// <summary>Begins an attempt scope for a user tracked by <paramref name="db"/> (for example from UserManager).</summary>
    /// <exception cref="AccountAttemptContendedException">The lock was not granted within the timeout.</exception>
    public async Task<AccountAttemptScope> BeginAsync(ParentUser user, CancellationToken cancellationToken)
    {
        var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        try
        {
            var timeout = $"{(long)attemptOptions.Value.RowLockTimeout.TotalMilliseconds}ms";
            await db.Database.ExecuteSqlInterpolatedAsync($"SELECT set_config('lock_timeout', {timeout}, true)", cancellationToken);
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT 1 FROM identity.users WHERE \"Id\" = {user.Id} FOR UPDATE", cancellationToken);
            await db.Entry(user).ReloadAsync(cancellationToken);
            return new AccountAttemptScope(db, transaction, user, timeProvider, identityOptions.Value.Lockout);
        }
        catch (Exception ex) when (ex is PostgresException { SqlState: PostgresErrorCodes.LockNotAvailable }
                                   || ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.LockNotAvailable })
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

    public bool IsLockedOut => user.LockoutEnabled && user.LockoutEnd is { } end && end > timeProvider.GetUtcNow();

    public int RetryAfterSeconds => SecondsUntil(user.LockoutEnd);

    /// <summary>
    /// Counts one failed attempt atomically. The failure that reaches the limit sets the lockout end and resets the
    /// counter (Identity semantics), and is reported as <see cref="AttemptFailure.LockoutStarted"/> exactly once.
    /// </summary>
    public async Task<AttemptFailure> RecordFailureAsync(CancellationToken cancellationToken)
    {
        if (!user.LockoutEnabled)
        {
            return new AttemptFailure(false, 0);
        }

        var max = lockout.MaxFailedAccessAttempts;
        var lockoutEnd = timeProvider.GetUtcNow() + lockout.DefaultLockoutTimeSpan;
        var startsLockout = user.AccessFailedCount + 1 >= max;
        var stamp = Guid.NewGuid().ToString();

        // One statement, under the row lock: no lost increments and no stale-entity overwrite.
        await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.AccessFailedCount, u => u.AccessFailedCount + 1 >= max ? 0 : u.AccessFailedCount + 1)
            .SetProperty(u => u.LockoutEnd, u => u.AccessFailedCount + 1 >= max ? lockoutEnd : u.LockoutEnd)
            .SetProperty(u => u.ConcurrencyStamp, stamp), cancellationToken);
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
        await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.AccessFailedCount, 0)
            .SetProperty(u => u.ConcurrencyStamp, stamp), cancellationToken);
        await db.Entry(user).ReloadAsync(cancellationToken);
    }

    /// <summary>Saves pending changes (session, audit) and commits, releasing the row lock.</summary>
    public async Task CommitAsync(CancellationToken cancellationToken)
    {
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    public ValueTask DisposeAsync() => transaction.DisposeAsync();

    private int SecondsUntil(DateTimeOffset? end)
    {
        var remaining = end is null ? TimeSpan.Zero : end.Value - timeProvider.GetUtcNow();
        return Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
    }
}
