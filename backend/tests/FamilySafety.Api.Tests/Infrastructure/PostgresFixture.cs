using FamilySafety.Api.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Testcontainers.PostgreSql;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// One PostgreSQL container per test run (ADR-0003). The real migrations are applied once through the
/// application's own DbContext registration. Tests isolate by unique data, never by truncation.
/// </summary>
public sealed class PostgresFixture : IAsyncLifetime
{
    /// <summary>Matches docker-compose.yml so tests run on the same engine version as local development.</summary>
    public const string Image = "postgres:17";

    private PostgreSqlContainer? _container;

    public string ConnectionString => _container?.GetConnectionString()
        ?? throw new InvalidOperationException("The Postgres container has not been started.");

    /// <summary>Shared host for tests that do not need special configuration.</summary>
    public ApiFactory Factory { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        try
        {
            _container = new PostgreSqlBuilder(Image).Build();
            await _container.StartAsync();
        }
        catch (Exception ex)
        {
            // ADR-0003: fail loudly instead of skipping, so CI cannot go green without these tests.
            throw new InvalidOperationException(
                "API integration tests need Docker to start a PostgreSQL container (ADR-0003). " +
                "Start Docker Desktop (or the CI Docker service) and re-run the tests.", ex);
        }

        Factory = new ApiFactory(ConnectionString);
        await using var scope = Factory.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();
    }

    /// <summary>A separate host on the same database, for tests that need different configuration.</summary>
    public ApiFactory CreateFactory(IReadOnlyDictionary<string, string?> configuration) =>
        new(ConnectionString, configuration);

    public async Task DisposeAsync()
    {
        if (Factory is not null)
        {
            await Factory.DisposeAsync();
        }

        if (_container is not null)
        {
            await _container.DisposeAsync();
        }
    }
}

[CollectionDefinition(Name)]
public sealed class PostgresCollection : ICollectionFixture<PostgresFixture>
{
    public const string Name = "postgres";
}
