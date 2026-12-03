using FamilySafety.Api.Modules.Audit.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace FamilySafety.Api.Modules.Audit.Persistence;

internal sealed class AuditEventConfiguration : IEntityTypeConfiguration<AuditEvent>
{
    public const string Schema = "audit";

    public void Configure(EntityTypeBuilder<AuditEvent> b)
    {
        b.ToTable("audit_events", Schema, t =>
        {
            t.HasCheckConstraint("ck_audit_events_severity", "\"Severity\" IN ('info', 'warning')");
            t.HasCheckConstraint("ck_audit_events_outcome", "\"Outcome\" IN ('success', 'failure')");
            t.HasCheckConstraint("ck_audit_events_actor_type", "\"ActorType\" IN ('parent', 'anonymous', 'system', 'operator')");
        });

        b.HasKey(e => e.Id);
        b.Property(e => e.Id).ValueGeneratedNever();
        b.Property(e => e.EventType).IsRequired().HasMaxLength(AuditEntryRules.EventTypeMaxLength);
        b.Property(e => e.Severity).IsRequired().HasMaxLength(16);
        b.Property(e => e.Outcome).IsRequired().HasMaxLength(16);
        b.Property(e => e.ActorType).IsRequired().HasMaxLength(16);
        b.Property(e => e.IpAddress).HasColumnType("inet");
        b.Property(e => e.UserAgent).HasMaxLength(AuditEvent.UserAgentMaxLength);
        b.Property(e => e.Data).IsRequired().HasColumnType("jsonb");
        b.Property(e => e.SchemaVersion).IsRequired();

        b.HasIndex(e => new { e.FamilyId, e.OccurredAt }).IsDescending(false, true);
        b.HasIndex(e => new { e.ActorUserId, e.OccurredAt }).IsDescending(false, true);
        b.HasIndex(e => new { e.EventType, e.OccurredAt }).IsDescending(false, true);
    }
}
