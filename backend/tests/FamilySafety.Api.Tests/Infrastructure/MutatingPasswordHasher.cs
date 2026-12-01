using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.AspNetCore.Identity;
using Npgsql;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>Changes the target user's credential over a separate connection while a password is verified.</summary>
public sealed class MutatingPasswordHasher(string connectionString, MutatingPasswordHasher.Mode mode) : IPasswordHasher<ParentUser>
{
    public const string NewPassword = "Changed-Kettle-Password-42";

    public enum Mode { ChangePasswordOnce, ChangeStampEveryRound }

    private readonly PasswordHasher<ParentUser> _inner = new();
    private int _verifications;
    private bool _changed;

    public Guid Target { get; set; }

    public int Verifications => _verifications;

    public string HashPassword(ParentUser user, string password) => _inner.HashPassword(user, password);

    public PasswordVerificationResult VerifyHashedPassword(ParentUser user, string hashedPassword, string providedPassword)
    {
        var result = _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
        if (Target == Guid.Empty || user.Id != Target)
        {
            return result;
        }

        Interlocked.Increment(ref _verifications);
        if (mode == Mode.ChangeStampEveryRound)
        {
            Execute("UPDATE identity.users SET \"SecurityStamp\" = @v WHERE \"Id\" = @id", Guid.NewGuid().ToString("N"));
        }
        else if (!_changed)
        {
            _changed = true;
            Execute("UPDATE identity.users SET \"PasswordHash\" = @v WHERE \"Id\" = @id", _inner.HashPassword(user, NewPassword));
        }

        return result;
    }

    private void Execute(string sql, string value)
    {
        using var connection = new NpgsqlConnection(connectionString);
        connection.Open();
        using var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("v", value);
        command.Parameters.AddWithValue("id", Target);
        command.ExecuteNonQuery();
    }
}
