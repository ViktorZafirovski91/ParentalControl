using Npgsql;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Holds <c>SELECT ... FOR UPDATE</c> on one row in an open transaction on a separate connection, so an attempt
/// that needs that row waits until its <c>lock_timeout</c> and hits 55P03 (ADR-0003 contention tests). Disposing
/// rolls the blocker back.
/// </summary>
public sealed class RowLockBlocker : IAsyncDisposable
{
    private readonly NpgsqlConnection _connection;
    private readonly NpgsqlTransaction _transaction;

    private RowLockBlocker(NpgsqlConnection connection, NpgsqlTransaction transaction)
    {
        _connection = connection;
        _transaction = transaction;
    }

    /// <param name="table">Schema-qualified table, for example <c>identity.users</c>.</param>
    public static async Task<RowLockBlocker> LockAsync(string connectionString, string table, Guid id)
    {
        var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        var transaction = await connection.BeginTransactionAsync();
        await using (var command = new NpgsqlCommand($"SELECT 1 FROM {table} WHERE \"Id\" = @id FOR UPDATE", connection, transaction))
        {
            command.Parameters.AddWithValue("id", id);
            await command.ExecuteNonQueryAsync();
        }

        return new RowLockBlocker(connection, transaction);
    }

    public async ValueTask DisposeAsync()
    {
        await _transaction.RollbackAsync();
        await _transaction.DisposeAsync();
        await _connection.DisposeAsync();
    }
}
