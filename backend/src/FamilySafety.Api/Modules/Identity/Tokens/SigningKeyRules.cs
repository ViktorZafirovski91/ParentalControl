using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>
/// Startup checks on the JWT signing keys (ADR-0001 H3). They catch obvious mistakes only; keys must still be
/// generated with a CSPRNG. Failure messages name the key by index and never contain any secret material.
/// </summary>
public static partial class SigningKeyRules
{
    public const int MinSecretBytes = 32;
    public const int MinDistinctByteValues = 16;
    public const int KeyIdMaxLength = 64;

    /// <summary>
    /// SHA-256 fingerprints of secrets that are public because they are committed in the test project
    /// (<c>TestSigningKeys.PrimarySecret</c> and <c>TestSigningKeys.OtherSecret</c>). They are accepted only in the
    /// Testing environment. Only the fingerprints live here, never the keys.
    /// </summary>
    private static readonly HashSet<string> KnownPublicSecretFingerprints = new(StringComparer.OrdinalIgnoreCase)
    {
        "987cd36b47256a5ffb9d2f4f0c27d9788adfda613edf394d26ce435146a80cf2",
        "e2177ea5791123cdb83bc1fd727f4215ad9fba3a1b0197a90209dafb194c53f7",
    };

    public static IReadOnlyList<string> Validate(IReadOnlyList<SigningKeyOptions>? keys, bool allowPublicTestKeys)
    {
        const string path = "Auth:Jwt:SigningKeys";
        var failures = new List<string>();
        if (keys is null || keys.Count == 0)
        {
            failures.Add($"{path} must contain at least one signing key.");
            return failures;
        }

        var keyIds = new HashSet<string>(StringComparer.Ordinal);
        var secrets = new List<byte[]>();
        for (var i = 0; i < keys.Count; i++)
        {
            var key = keys[i];
            var keyPath = $"{path}:{i}";

            if (string.IsNullOrWhiteSpace(key.KeyId) || key.KeyId.Length > KeyIdMaxLength || !KeyIdPattern().IsMatch(key.KeyId))
            {
                failures.Add($"{keyPath}:KeyId must be 1-{KeyIdMaxLength} characters of letters, digits, '.', '_' or '-'.");
            }
            else if (!keyIds.Add(key.KeyId))
            {
                failures.Add($"{keyPath}:KeyId duplicates another key's KeyId.");
            }

            var secret = Decode(key.Secret);
            if (secret is null)
            {
                failures.Add($"{keyPath}:Secret is missing or not valid base64.");
                continue;
            }

            if (secret.Length < MinSecretBytes)
            {
                failures.Add($"{keyPath}:Secret must decode to at least {MinSecretBytes} bytes.");
            }

            if (secret.Distinct().Count() < MinDistinctByteValues)
            {
                failures.Add($"{keyPath}:Secret has too few distinct byte values; generate it with a CSPRNG.");
            }

            if (secrets.Any(other => CryptographicOperations.FixedTimeEquals(other, secret)))
            {
                failures.Add($"{keyPath}:Secret duplicates another key's secret.");
            }

            if (!allowPublicTestKeys && KnownPublicSecretFingerprints.Contains(Convert.ToHexString(SHA256.HashData(secret))))
            {
                failures.Add($"{keyPath}:Secret is a publicly known test key and is refused outside the Testing environment.");
            }

            secrets.Add(secret);
        }

        var active = keys.Count(k => k.Active);
        if (active != 1)
        {
            failures.Add($"{path} must have exactly one Active key (found {active}).");
        }

        return failures;
    }

    /// <summary>Decoded secret, or null when it is missing or not valid base64.</summary>
    public static byte[]? Decode(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return null;
        }

        var buffer = new byte[secret.Length];
        return Convert.TryFromBase64String(secret.Trim(), buffer, out var written) ? buffer[..written] : null;
    }

    [GeneratedRegex("^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();
}
