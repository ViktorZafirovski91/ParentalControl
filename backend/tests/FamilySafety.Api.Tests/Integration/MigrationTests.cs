using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

[Collection(PostgresCollection.Name)]
public class MigrationTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Migrations_are_applied_and_match_the_model()
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        Assert.Contains("InitialIdentityAndAudit", string.Join(",", await db.Database.GetAppliedMigrationsAsync()), StringComparison.Ordinal);
        // Fails when an entity configuration changed without a new migration.
        Assert.False(db.Database.HasPendingModelChanges());
    }

    [Fact]
    public async Task Tables_live_in_their_module_schemas_without_roles_tables()
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var tables = await db.Database
            .SqlQueryRaw<string>(
                "SELECT table_schema || '.' || table_name AS \"Value\" FROM information_schema.tables " +
                "WHERE table_schema IN ('identity', 'audit', 'public') AND table_type = 'BASE TABLE'")
            .ToListAsync();

        string[] expected =
        [
            "audit.audit_events",
            "identity.auth_sessions",
            "identity.families",
            "identity.family_memberships",
            "identity.mfa_challenges",
            "identity.recovery_codes",
            "identity.refresh_tokens",
            "identity.user_claims",
            "identity.user_logins",
            "identity.user_tokens",
            "identity.users",
            "public.__EFMigrationsHistory",
        ];
        Assert.Equal(expected.Order(StringComparer.Ordinal), tables.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Normalized_email_is_unique_in_the_database()
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var isUnique = await db.Database
            .SqlQueryRaw<bool>(
                "SELECT indisunique AS \"Value\" FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid " +
                "WHERE c.relname = 'ux_users_normalized_email'")
            .SingleAsync();

        Assert.True(isUnique);
    }
}
