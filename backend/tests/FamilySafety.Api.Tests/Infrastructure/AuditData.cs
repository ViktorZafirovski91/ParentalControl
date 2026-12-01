using System.Text.Json;
using FamilySafety.Api.Modules.Audit.Domain;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>Reads the jsonb <c>Data</c> of audit rows in assertions.</summary>
internal static class AuditData
{
    public static string? Reason(this AuditEvent e) => Value(e, "reason")?.GetString();

    public static int? Int(this AuditEvent e, string key) => Value(e, key)?.GetInt32();

    public static string? Str(this AuditEvent e, string key) => Value(e, key)?.GetString();

    private static JsonElement? Value(AuditEvent e, string key)
    {
        using var document = JsonDocument.Parse(e.Data);
        return document.RootElement.TryGetProperty(key, out var value) ? value.Clone() : null;
    }
}
