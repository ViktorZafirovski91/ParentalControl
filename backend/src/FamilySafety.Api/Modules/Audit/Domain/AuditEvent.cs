using System.Net;

namespace FamilySafety.Api.Modules.Audit.Domain;

/// <summary>
/// Row in <c>audit.audit_events</c>. Internal to the Audit module: other modules write through
/// <see cref="IAuditLog"/> only. No foreign keys, because audit rows must outlive their subjects
/// until retention removes them (ADR-0004).
/// </summary>
internal sealed class AuditEvent
{
    /// <summary>
    /// 2 since S8b (ADR-0005 decision 4): every event is checked against its registered schema, and MFA events,
    /// <c>auth.lockout.started</c> and <c>auth.login.failed</c> carry <c>step</c>. Version 1 rows have no
    /// <c>step</c>; readers treat it as "step unknown".
    /// </summary>
    public const int CurrentSchemaVersion = 2;
    public const int UserAgentMaxLength = 256;

    public Guid Id { get; init; }

    public DateTimeOffset OccurredAt { get; init; }

    public string EventType { get; init; } = string.Empty;

    /// <summary><c>info</c> | <c>warning</c>.</summary>
    public string Severity { get; init; } = string.Empty;

    /// <summary><c>success</c> | <c>failure</c>.</summary>
    public string Outcome { get; init; } = string.Empty;

    /// <summary><c>parent</c> | <c>anonymous</c> | <c>system</c> | <c>operator</c>.</summary>
    public string ActorType { get; init; } = string.Empty;

    public Guid? ActorUserId { get; init; }

    public Guid? FamilyId { get; init; }

    public Guid? SessionId { get; init; }

    public IPAddress? IpAddress { get; init; }

    public string? UserAgent { get; init; }

    /// <summary>Serialized JSON object of allow-listed fields (<see cref="AuditDataKeys"/>), stored as <c>jsonb</c>.</summary>
    public string Data { get; init; } = "{}";

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
}
