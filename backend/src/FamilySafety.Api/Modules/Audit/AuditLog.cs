using System.Text.Json;
using FamilySafety.Api.Infrastructure.Network;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit.Domain;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Audit;

/// <summary>Writes audit events into the request's <see cref="AppDbContext"/> unit of work.</summary>
internal sealed class AuditLog(
    AppDbContext db,
    TimeProvider timeProvider,
    IHttpContextAccessor httpContextAccessor,
    IOptions<AuditOptions> options,
    AuditSchemaRegistry schemas) : IAuditLog
{
    /// <summary>Version written to every new row (<see cref="AuditEvent.CurrentSchemaVersion"/>, 2 since S8b).</summary>
    public const int SchemaVersion = AuditEvent.CurrentSchemaVersion;

    public void Record(AuditEntry entry)
    {
        AuditEntryRules.Validate(entry);
        schemas.Validate(entry);
        db.Set<AuditEvent>().Add(ToEvent(entry));
    }

    public async Task RecordAndSaveAsync(AuditEntry entry, CancellationToken cancellationToken)
    {
        if (db.ChangeTracker.HasChanges())
        {
            throw new InvalidOperationException(
                $"{nameof(RecordAndSaveAsync)} must not be used while other changes are pending; use {nameof(Record)} so the event commits with them.");
        }

        Record(entry);
        await db.SaveChangesAsync(cancellationToken);
    }

    private AuditEvent ToEvent(AuditEntry entry)
    {
        var now = timeProvider.GetUtcNow();
        var http = options.Value.RecordClientInfo ? httpContextAccessor.HttpContext : null;
        var userAgent = http?.Request.Headers.UserAgent.ToString();

        return new AuditEvent
        {
            Id = Guid.CreateVersion7(now),
            OccurredAt = now,
            EventType = entry.EventType,
            Severity = Lower(entry.Severity),
            Outcome = Lower(entry.Outcome),
            ActorType = Lower(entry.ActorType),
            ActorUserId = entry.ActorUserId,
            FamilyId = entry.FamilyId,
            SessionId = entry.SessionId,
            IpAddress = http is null ? null : ClientAddress.Resolve(http),
            UserAgent = string.IsNullOrEmpty(userAgent) ? null : Truncate(userAgent, AuditEvent.UserAgentMaxLength),
            Data = entry.Data is { Count: > 0 } data ? JsonSerializer.Serialize(data) : "{}",
            SchemaVersion = SchemaVersion,
        };
    }

    private static string Lower<TEnum>(TEnum value) where TEnum : struct, Enum => value.ToString().ToLowerInvariant();

    private static string Truncate(string value, int maxLength) => value.Length <= maxLength ? value : value[..maxLength];
}
