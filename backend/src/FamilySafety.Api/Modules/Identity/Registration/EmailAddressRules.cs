using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net.Mail;
using System.Text;

namespace FamilySafety.Api.Modules.Identity.Registration;

/// <summary>
/// Server-side email validation, stricter than Identity's <c>EmailAddressAttribute</c> check.
/// Error values are Identity-style codes, never the submitted value.
/// </summary>
public static class EmailAddressRules
{
    public const int MaxLength = 254;
    public const int LocalPartMaxLength = 64;

    public const string RequiredCode = "EmailRequired";
    public const string InvalidCode = "InvalidEmail";

    /// <summary>
    /// Trims surrounding whitespace, rejects invisible/unassigned characters, applies Unicode NFC (so composed
    /// and decomposed spellings of one address are the same account) and validates. Case is preserved;
    /// Identity normalizes case for lookups.
    /// </summary>
    public static bool TryNormalize(
        string? input,
        [NotNullWhen(true)] out string? email,
        [NotNullWhen(false)] out string? errorCode)
    {
        email = null;
        var candidate = input?.Trim();
        if (string.IsNullOrEmpty(candidate))
        {
            errorCode = RequiredCode;
            return false;
        }

        // Checked before normalizing: Normalize throws on lone surrogates, which this rejects first.
        if (!HasOnlyAllowedCharacters(candidate))
        {
            errorCode = InvalidCode;
            return false;
        }

        var normalized = candidate.Normalize(NormalizationForm.FormC);
        if (!IsValid(normalized))
        {
            errorCode = InvalidCode;
            return false;
        }

        email = normalized;
        errorCode = null;
        return true;
    }

    /// <summary>
    /// Rejects whitespace and code points in categories Cc (control), Cf (format, for example zero-width space
    /// or bidi overrides), Cs (unpaired surrogates), Co (private use) and Cn (unassigned): they make two
    /// visually identical addresses distinct accounts, or cannot be delivered to.
    /// </summary>
    private static bool HasOnlyAllowedCharacters(string candidate)
    {
        for (var i = 0; i < candidate.Length;)
        {
            if (!Rune.TryGetRuneAt(candidate, i, out var rune))
            {
                return false; // unpaired surrogate (Cs)
            }

            if (Rune.IsWhiteSpace(rune) || Rune.GetUnicodeCategory(rune) is
                    UnicodeCategory.Control
                    or UnicodeCategory.Format
                    or UnicodeCategory.Surrogate
                    or UnicodeCategory.PrivateUse
                    or UnicodeCategory.OtherNotAssigned)
            {
                return false;
            }

            i += rune.Utf16SequenceLength;
        }

        return true;
    }

    private static bool IsValid(string candidate)
    {
        if (candidate.Length > MaxLength)
        {
            return false;
        }

        // MailAddress also accepts "Display Name <a@b.c>"; requiring Address == input rejects that form.
        if (!MailAddress.TryCreate(candidate, out var parsed) || parsed.Address != candidate)
        {
            return false;
        }

        var at = candidate.LastIndexOf('@');
        var localPart = candidate[..at];
        var domain = candidate[(at + 1)..];

        // Quoted local parts ("a b"@x) and domain literals (a@[127.0.0.1]) are RFC 5321-legal but not
        // deliverable through normal providers and only widen the attack surface.
        return localPart.Length <= LocalPartMaxLength
            && !localPart.StartsWith('"')
            && !domain.StartsWith('[')
            && domain.Contains('.')
            && !domain.StartsWith('.')
            && !domain.EndsWith('.');
    }
}
