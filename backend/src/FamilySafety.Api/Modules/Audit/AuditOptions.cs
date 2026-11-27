namespace FamilySafety.Api.Modules.Audit;

/// <summary>Bound from <c>Audit</c>.</summary>
public sealed class AuditOptions
{
    public const string SectionPath = "Audit";

    /// <summary>
    /// Whether audit events store the client IP address and user agent. Defaults to <c>false</c> (user
    /// decision, 2026-11-27): IP/UA storage stays off until the brief 08 legal review approves it. When
    /// enabled, these values are stored, never logged.
    /// </summary>
    public bool RecordClientInfo { get; set; }
}
