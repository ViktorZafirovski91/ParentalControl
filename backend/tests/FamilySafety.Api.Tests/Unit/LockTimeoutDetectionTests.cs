using FamilySafety.Api.Modules.Identity.Lockout;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// ADR-0001: a 55P03 from any statement of an attempt maps to contention, "whether raw or wrapped". Found in S6:
/// a lock timeout inside SaveChanges arrives as InvalidOperationException (execution strategy, transient) around
/// DbUpdateException around PostgresException, which the one-level check missed (500 instead of 401).
/// </summary>
public class LockTimeoutDetectionTests
{
    private static PostgresException LockTimeout() =>
        new("canceling statement due to lock timeout", "ERROR", "ERROR", PostgresErrorCodes.LockNotAvailable);

    [Fact]
    public void Raw_single_and_double_wrapped_lock_timeouts_are_detected()
    {
        Assert.True(AccountAttemptScope.IsLockTimeout(LockTimeout()));
        Assert.True(AccountAttemptScope.IsLockTimeout(new DbUpdateException("save", LockTimeout())));
        Assert.True(AccountAttemptScope.IsLockTimeout(
            new InvalidOperationException("transient", new DbUpdateException("save", LockTimeout()))));
    }

    [Fact]
    public void Other_database_errors_are_not_contention()
    {
        var unique = new PostgresException("duplicate key", "ERROR", "ERROR", PostgresErrorCodes.UniqueViolation);

        Assert.False(AccountAttemptScope.IsLockTimeout(unique));
        Assert.False(AccountAttemptScope.IsLockTimeout(new InvalidOperationException("x", new DbUpdateException("save", unique))));
        Assert.False(AccountAttemptScope.IsLockTimeout(new InvalidOperationException("no inner")));
    }
}
