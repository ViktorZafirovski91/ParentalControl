using System.Text.Json;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Audit.Domain;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace FamilySafety.Api.Tests.Integration;

[Collection(PostgresCollection.Name)]
public class AuditLogTests(PostgresFixture postgres)
{
    private static readonly DateTimeOffset FixedNow = new(2026, 11, 27, 8, 30, 0, TimeSpan.Zero);

    [Fact]
    public async Task Record_persists_with_the_callers_save_and_uses_the_injected_clock()
    {
        await using var factory = postgres.Factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.AddSingleton<TimeProvider>(new FakeTimeProvider(FixedNow))));
        var actor = Guid.CreateVersion7();
        var family = Guid.CreateVersion7();
        var session = Guid.CreateVersion7();

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var audit = scope.ServiceProvider.GetRequiredService<IAuditLog>();
            audit.Record(new AuditEntry("auth.sessions.revoked_all", AuditOutcome.Success)
            {
                Severity = AuditSeverity.Warning,
                ActorType = AuditActorType.Parent,
                ActorUserId = actor,
                FamilyId = family,
                SessionId = session,
                Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = "logout_all", [AuditDataKeys.SessionsRevoked] = 1 },
            });
            await scope.ServiceProvider.GetRequiredService<AppDbContext>().SaveChangesAsync();
        }

        var stored = await SingleEventForActor(actor);
        Assert.Equal("auth.sessions.revoked_all", stored.EventType);
        Assert.Equal("warning", stored.Severity);
        Assert.Equal("success", stored.Outcome);
        Assert.Equal("parent", stored.ActorType);
        Assert.Equal(family, stored.FamilyId);
        Assert.Equal(session, stored.SessionId);
        Assert.Equal(FixedNow, stored.OccurredAt);
        Assert.Equal(2, stored.SchemaVersion); // S8b: schema-checked rows (ADR-0005 decision 4)
        Assert.Null(stored.IpAddress); // no HTTP request in this scope
        using var data = JsonDocument.Parse(stored.Data);
        Assert.Equal("logout_all", data.RootElement.GetProperty("reason").GetString());
        Assert.Equal(1, data.RootElement.GetProperty("sessionsRevoked").GetInt32());
    }

    [Fact]
    public async Task Record_commits_atomically_with_the_state_change()
    {
        var actor = Guid.CreateVersion7();
        var familyId = Guid.Empty;

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            await using var transaction = await db.Database.BeginTransactionAsync();
            var family = Family.Create(DateTimeOffset.UtcNow);
            familyId = family.Id;
            db.Add(family);
            scope.ServiceProvider.GetRequiredService<IAuditLog>()
                .Record(new AuditEntry("auth.registered", AuditOutcome.Success) { ActorUserId = actor, FamilyId = family.Id });
            await db.SaveChangesAsync();
            await transaction.RollbackAsync();
        }

        await using var verify = postgres.Factory.Services.CreateAsyncScope();
        var verifyDb = verify.ServiceProvider.GetRequiredService<AppDbContext>();
        Assert.False(await verifyDb.Set<Family>().AnyAsync(f => f.Id == familyId));
        Assert.False(await verifyDb.Set<AuditEvent>().AnyAsync(e => e.ActorUserId == actor));
    }

    [Fact]
    public async Task RecordAndSave_persists_standalone_outcomes()
    {
        var actor = Guid.CreateVersion7();

        await using (var scope = postgres.Factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IAuditLog>().RecordAndSaveAsync(
                new AuditEntry("auth.login.failed", AuditOutcome.Failure)
                {
                    ActorUserId = actor,
                    Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = "bad_password", [AuditDataKeys.Step] = "login" },
                },
                CancellationToken.None);
        }

        var stored = await SingleEventForActor(actor);
        Assert.Equal("failure", stored.Outcome);
        Assert.Equal("anonymous", stored.ActorType);
    }

    [Fact]
    public async Task RecordAndSave_refuses_to_commit_unrelated_pending_changes()
    {
        var actor = Guid.CreateVersion7();
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        db.Add(Family.Create(DateTimeOffset.UtcNow));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scope.ServiceProvider.GetRequiredService<IAuditLog>().RecordAndSaveAsync(
                new AuditEntry("auth.login.failed", AuditOutcome.Failure) { ActorUserId = actor },
                CancellationToken.None));

        await using var verify = postgres.Factory.Services.CreateAsyncScope();
        Assert.False(await verify.ServiceProvider.GetRequiredService<AppDbContext>()
            .Set<AuditEvent>().AnyAsync(e => e.ActorUserId == actor));
    }

    [Fact]
    public async Task Record_rejects_invalid_entries_without_adding_them()
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditLog>();

        Assert.Throws<ArgumentException>(() => audit.Record(new AuditEntry("auth.registered", AuditOutcome.Success)
        {
            Data = new Dictionary<string, object?> { ["email"] = "x" },
        }));
        Assert.False(scope.ServiceProvider.GetRequiredService<AppDbContext>().ChangeTracker.HasChanges());
    }

    private async Task<AuditEvent> SingleEventForActor(Guid actor)
    {
        await using var scope = postgres.Factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>()
            .Set<AuditEvent>().AsNoTracking().SingleAsync(e => e.ActorUserId == actor);
    }
}
