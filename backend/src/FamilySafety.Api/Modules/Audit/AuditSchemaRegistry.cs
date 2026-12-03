namespace FamilySafety.Api.Modules.Audit;

/// <summary>
/// Every registered <see cref="AuditEventSchema"/>, keyed by event type, and the per-event check that
/// <see cref="AuditLog"/> runs on top of <see cref="AuditEntryRules"/> (ADR-0005 decision 4). Messages never contain
/// a submitted value: it may be exactly what must not be stored.
/// </summary>
internal sealed class AuditSchemaRegistry
{
    private readonly Dictionary<string, AuditEventSchema> _schemas = new(StringComparer.Ordinal);

    public AuditSchemaRegistry(IEnumerable<AuditEventSchema> schemas)
    {
        ArgumentNullException.ThrowIfNull(schemas);
        foreach (var schema in schemas)
        {
            if (!_schemas.TryAdd(schema.EventType, schema))
            {
                throw new InvalidOperationException($"Audit event type '{schema.EventType}' is registered more than once.");
            }
        }
    }

    public IReadOnlyCollection<AuditEventSchema> Schemas => _schemas.Values;

    public bool IsRegistered(string eventType) => _schemas.ContainsKey(eventType);

    /// <exception cref="ArgumentException">The entry does not match its event type's schema.</exception>
    public void Validate(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        // The event type already passed AuditEntryRules (dotted lowercase, at most 100), but an unregistered one
        // is still not named: only registered (compile-time) event types appear in messages.
        if (!_schemas.TryGetValue(entry.EventType, out var schema))
        {
            throw new ArgumentException("Audit event type is not registered (ADR-0005 decision 4).", nameof(entry));
        }

        if (schema.FamilyIdRequired && entry.FamilyId is null)
        {
            throw new ArgumentException($"Audit event '{schema.EventType}' requires a FamilyId.", nameof(entry));
        }

        var data = entry.Data ?? new Dictionary<string, object?>();
        foreach (var (key, value) in data)
        {
            if (!schema.Keys.TryGetValue(key, out var spec))
            {
                // Keys already passed the AuditDataKeys allow-list, so the name is a known constant.
                throw new ArgumentException($"Audit data key '{key}' is not part of the '{schema.EventType}' schema.", nameof(entry));
            }

            if (!spec.Rule.Accepts(value))
            {
                throw new ArgumentException(
                    $"Audit data '{key}' of '{schema.EventType}' is outside its schema rule (value not shown).", nameof(entry));
            }
        }

        foreach (var (key, spec) in schema.Keys)
        {
            if (spec.Required && !data.ContainsKey(key))
            {
                throw new ArgumentException($"Audit event '{schema.EventType}' requires data '{key}'.", nameof(entry));
            }
        }
    }
}
