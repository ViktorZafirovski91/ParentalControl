namespace FamilySafety.Api.Modules.Audit;

/// <summary>One allowed <see cref="AuditEntry.Data"/> key of an event type: whether it must be present, and its value rule.</summary>
public sealed record AuditKey(bool Required, AuditValueRule Rule)
{
    public static AuditKey Req(AuditValueRule rule) => new(true, rule);

    public static AuditKey Opt(AuditValueRule rule) => new(false, rule);
}

/// <summary>How an event type's schema treats <see cref="AuditEntry.FamilyId"/> (ADR-0005 decision 4).</summary>
public enum AuditFamilyIdPresence
{
    /// <summary>May be null (for example account-scoped <c>auth.login.failed</c>, ADR-0004 N-3).</summary>
    Optional,

    /// <summary>A null <c>FamilyId</c> is rejected.</summary>
    Required,

    /// <summary>
    /// The writer sets the account's family whenever the account has one, but a null <c>FamilyId</c> is accepted.
    /// Only for events written inside a security-critical transaction (lockout counter, MFA challenge kill,
    /// revoke-all) whose family comes from a nullable membership read: a presence rule there would make the audit
    /// write throw and roll the security write back (ADR-0005 decision 4, "presence rules", S8b fix round 2). The
    /// registry cannot check membership (the Audit module does not read Identity tables); the endpoint tests pin
    /// that the family is present whenever it exists.
    /// </summary>
    WhenAccountHasFamily,
}

/// <summary>
/// The schema of one audit event type (ADR-0005 decision 4, L2). Modules register their schemas at startup with
/// <see cref="AuditModule.AddAuditSchemas"/>; the Audit module never hard-codes another module's vocabulary.
/// <see cref="IAuditLog.Record"/> rejects an unregistered event type, a <c>null</c> <see cref="AuditEntry.FamilyId"/>
/// where <see cref="FamilyIdRequired"/>, a key not in <see cref="Keys"/>, a missing required key, and a value its
/// rule does not accept. A new event type, key, or <c>step</c> value is a reviewed ADR change.
/// </summary>
public sealed class AuditEventSchema
{
    /// <param name="familyIdRequired"><see cref="AuditFamilyIdPresence.Required"/> or <see cref="AuditFamilyIdPresence.Optional"/>.</param>
    public AuditEventSchema(string eventType, bool familyIdRequired, IReadOnlyDictionary<string, AuditKey>? keys = null)
        : this(eventType, familyIdRequired ? AuditFamilyIdPresence.Required : AuditFamilyIdPresence.Optional, keys)
    {
    }

    public AuditEventSchema(string eventType, AuditFamilyIdPresence familyId, IReadOnlyDictionary<string, AuditKey>? keys = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(eventType);
        if (!Enum.IsDefined(familyId))
        {
            throw new ArgumentOutOfRangeException(nameof(familyId));
        }

        keys ??= new Dictionary<string, AuditKey>(StringComparer.Ordinal);
        foreach (var (key, spec) in keys)
        {
            if (!AuditDataKeys.All.Contains(key))
            {
                throw new ArgumentException(
                    $"Audit schema '{eventType}' uses key '{key}', which is not allow-listed in {nameof(AuditDataKeys)}.", nameof(keys));
            }

            ArgumentNullException.ThrowIfNull(spec?.Rule, nameof(keys));
        }

        EventType = eventType;
        FamilyIdPresence = familyId;
        Keys = new Dictionary<string, AuditKey>(keys, StringComparer.Ordinal);
    }

    public string EventType { get; }

    public AuditFamilyIdPresence FamilyIdPresence { get; }

    /// <summary>True only for <see cref="AuditFamilyIdPresence.Required"/>: the registry rejects a null <c>FamilyId</c>.</summary>
    public bool FamilyIdRequired => FamilyIdPresence == AuditFamilyIdPresence.Required;

    public IReadOnlyDictionary<string, AuditKey> Keys { get; }
}
