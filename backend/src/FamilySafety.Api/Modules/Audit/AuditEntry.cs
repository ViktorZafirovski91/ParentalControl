namespace FamilySafety.Api.Modules.Audit;

public enum AuditSeverity
{
    Info,
    Warning,
}

public enum AuditOutcome
{
    Success,
    Failure,
}

public enum AuditActorType
{
    Parent,
    Anonymous,
    System,

    /// <summary>
    /// A support operator acting on the subject account (for example a manual MFA reset). The operator is named
    /// only by an opaque, allow-listed <c>operatorId</c> in <see cref="AuditEntry.Data"/> (ADR-0005 decision 4).
    /// </summary>
    Operator,
}

/// <summary>
/// An audit event as recorded by a module. <see cref="EventType"/> is a dotted lowercase name such as
/// <c>auth.registered</c>. <see cref="Data"/> holds only small allow-listed fields (<see cref="AuditDataKeys"/>)
/// with primitive values; never secrets, emails, codes, or child data. Client IP and user agent are not
/// supplied here: the audit module captures them itself when configured to (ADR-0004).
/// </summary>
public sealed record AuditEntry(string EventType, AuditOutcome Outcome)
{
    public AuditSeverity Severity { get; init; } = AuditSeverity.Info;

    public AuditActorType ActorType { get; init; } = AuditActorType.Anonymous;

    public Guid? ActorUserId { get; init; }

    public Guid? FamilyId { get; init; }

    public Guid? SessionId { get; init; }

    public IReadOnlyDictionary<string, object?>? Data { get; init; }
}

/// <summary>
/// The only keys allowed in <see cref="AuditEntry.Data"/>. Adding a key is a deliberate, reviewed change:
/// check that its values can never carry personal data or secrets.
/// </summary>
public static class AuditDataKeys
{
    public const string Reason = "reason";
    public const string AttemptsRemaining = "attemptsRemaining";
    public const string RetryAfterSeconds = "retryAfterSeconds";
    public const string Method = "method";
    public const string SessionsRevoked = "sessionsRevoked";

    /// <summary>The auth step an event belongs to (Identity's <c>AuthSteps</c> vocabulary; ADR-0005 decision 4).</summary>
    public const string Step = "step";

    /// <summary>Opaque, allow-listed support operator id (<c>op_…</c>); never a name or email.</summary>
    public const string OperatorId = "operatorId";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Reason, AttemptsRemaining, RetryAfterSeconds, Method, SessionsRevoked, Step, OperatorId,
    };
}
