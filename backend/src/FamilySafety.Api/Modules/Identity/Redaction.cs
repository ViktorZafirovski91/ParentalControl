using System.Text;

namespace FamilySafety.Api.Modules.Identity;

/// <summary>
/// Redacting <c>ToString</c> for records that carry secrets (security L-4). The compiler-generated record
/// <c>ToString</c> prints every property, so a record logged or interpolated by mistake (a debug line, an exception
/// message, a structured-logging destructure) would leak passwords, codes, TOTP secrets, tokens, or the email.
/// Those records override <c>PrintMembers</c> and print secret properties through <see cref="Secret"/>, which
/// writes only whether a value was present.
/// </summary>
internal static class Redaction
{
    public const string Mask = "[redacted]";

    /// <summary>Appends <c>name = [redacted]</c> (or <c>name = null</c>), with a separator when needed.</summary>
    public static StringBuilder Secret(this StringBuilder builder, string name, object? value) =>
        builder.Member(name, value is null ? "null" : Mask);

    /// <summary>Appends <c>name = value</c> for a non-secret value, with a separator when needed.</summary>
    public static StringBuilder Plain(this StringBuilder builder, string name, object? value) =>
        builder.Member(name, value?.ToString() ?? "null");

    private static StringBuilder Member(this StringBuilder builder, string name, string text)
    {
        // The record ToString passes a builder ending in "TypeName { "; anything after that needs a separator.
        var atStart = builder.Length < 2 || (builder[^2] == '{' && builder[^1] == ' ');
        if (!atStart)
        {
            builder.Append(", ");
        }

        return builder.Append(name).Append(" = ").Append(text);
    }
}
