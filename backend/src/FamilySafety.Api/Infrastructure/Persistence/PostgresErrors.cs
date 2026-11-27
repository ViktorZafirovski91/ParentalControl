using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace FamilySafety.Api.Infrastructure.Persistence;

public static class PostgresErrors
{
    /// <summary>True when the save failed on a unique constraint/index (SQLSTATE 23505), optionally a specific one.</summary>
    public static bool IsUniqueViolation(this DbUpdateException exception, string? constraintName = null) =>
        exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } pg
        && (constraintName is null || string.Equals(pg.ConstraintName, constraintName, StringComparison.Ordinal));
}
