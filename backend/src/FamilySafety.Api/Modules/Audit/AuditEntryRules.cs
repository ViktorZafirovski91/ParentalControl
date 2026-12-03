using System.Text.RegularExpressions;

namespace FamilySafety.Api.Modules.Audit;

/// <summary>Fail-fast checks that keep personal data and secrets out of the audit trail by construction.</summary>
internal static partial class AuditEntryRules
{
    public const int EventTypeMaxLength = 100;
    public const int DataStringMaxLength = 64;

    public static void Validate(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        if (entry.EventType is null || entry.EventType.Length > EventTypeMaxLength || !EventTypePattern().IsMatch(entry.EventType))
        {
            throw new ArgumentException(
                "Audit event type must be a dotted lowercase name (for example 'auth.registered') of at most 100 characters.",
                nameof(entry));
        }

        if (entry.Data is null)
        {
            return;
        }

        foreach (var (key, value) in entry.Data)
        {
            if (!AuditDataKeys.All.Contains(key))
            {
                throw new ArgumentException($"Audit data key '{key}' is not allow-listed in {nameof(AuditDataKeys)}.", nameof(entry));
            }

            var allowed = value switch
            {
                null or bool or int or long => true,
                string s => s.Length <= DataStringMaxLength && SafeStringPattern().IsMatch(s),
                _ => false,
            };
            if (!allowed)
            {
                // The value itself is deliberately not echoed: it may be exactly what must not be stored.
                throw new ArgumentException(
                    $"Audit data '{key}' must be null, bool, int, long, or a short code-like string (letters, digits, '_', '.', '-').",
                    nameof(entry));
            }
        }
    }

    // \A…\z, never ^…$: '$' also matches before a final '\n' (ADR-0005 R6).
    [GeneratedRegex(@"\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\z", RegexOptions.CultureInvariant)]
    private static partial Regex EventTypePattern();

    // Code-like values only (e.g. "bad_password"). Rejects '@', spaces and similar, which keeps emails and free text out.
    // Per-event value rules (AuditSchemaRegistry) apply on top of this.
    [GeneratedRegex(@"\A[A-Za-z0-9_.\-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeStringPattern();
}
