namespace FamilySafety.Api.Modules.Audit;

/// <summary>
/// Public contract of the Audit module (ADR-0004). The audit trail is append-only: there is no
/// update or delete API; only a future retention job removes rows.
/// </summary>
public interface IAuditLog
{
    /// <summary>
    /// Adds the event to the current unit of work so it commits atomically with the state change it
    /// describes. The caller's <c>SaveChangesAsync</c> (and transaction, if any) persists it.
    /// </summary>
    /// <exception cref="ArgumentException">The entry violates the audit rules (see <see cref="AuditEntry"/>).</exception>
    void Record(AuditEntry entry);

    /// <summary>
    /// Persists the event immediately. Use only for outcomes that change no other state (for example a
    /// failed login). Throws <see cref="InvalidOperationException"/> if the unit of work has other pending
    /// changes, so it can never commit them by accident.
    /// </summary>
    Task RecordAndSaveAsync(AuditEntry entry, CancellationToken cancellationToken);
}
