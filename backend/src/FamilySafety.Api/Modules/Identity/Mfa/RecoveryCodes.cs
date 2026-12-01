using System.Security.Cryptography;
using System.Text;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Recovery codes (ADR-0002): 10 codes of 16 Crockford base32 characters (80 bits each), shown once as
/// <c>XXXX-XXXX-XXXX-XXXX</c>, stored only as SHA-256 of the normalized code. Input is normalized (hyphens and
/// spaces stripped, uppercased, I/L → 1, O → 0). With 80 bits of entropy a fast hash resists offline brute force.
/// </summary>
public static class RecoveryCodes
{
    public const int Count = 10;
    public const int Length = 16;

    /// <summary>Longest submitted value the endpoints accept before parsing.</summary>
    public const int MaxInputLength = 64;

    /// <summary>Crockford base32: no I, L, O, U.</summary>
    public const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>A fresh set of distinct codes in display form. The caller stores only <see cref="Hash"/> values.</summary>
    public static IReadOnlyList<string> Generate()
    {
        var codes = new HashSet<string>(StringComparer.Ordinal);
        while (codes.Count < Count)
        {
            // 32 symbols is a power of two, so each character carries exactly 5 unbiased bits.
            codes.Add(new string(RandomNumberGenerator.GetItems<char>(Alphabet, Length)));
        }

        return codes.Select(Display).ToArray();
    }

    /// <summary>False unless the input normalizes to exactly 16 alphabet characters.</summary>
    public static bool TryNormalize(string? input, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrEmpty(input) || input.Length > MaxInputLength)
        {
            return false;
        }

        var builder = new StringBuilder(Length);
        foreach (var raw in input)
        {
            if (raw is '-' or ' ')
            {
                continue;
            }

            var c = char.ToUpperInvariant(raw) switch
            {
                'I' or 'L' => '1',
                'O' => '0',
                var other => other,
            };
            if (builder.Length == Length || !Alphabet.Contains(c, StringComparison.Ordinal))
            {
                return false;
            }

            builder.Append(c);
        }

        if (builder.Length != Length)
        {
            return false;
        }

        normalized = builder.ToString();
        return true;
    }

    /// <summary>SHA-256 of a normalized code (ASCII).</summary>
    public static byte[] Hash(string normalized) => SHA256.HashData(Encoding.ASCII.GetBytes(normalized));

    private static string Display(string code) => $"{code[..4]}-{code[4..8]}-{code[8..12]}-{code[12..]}";
}
