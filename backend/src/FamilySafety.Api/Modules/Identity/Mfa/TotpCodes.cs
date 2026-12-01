using System.Security.Cryptography;
using OtpNet;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// RFC 6238 parameters and checks (ADR-0002 "TOTP parameters"): SHA-1, 6 digits, 30 s period, a window of one step
/// back and one forward, and the replay rule (a matched step must be greater than the last accepted step). Pure
/// functions of the secret, the code, and "now" from the injected <see cref="TimeProvider"/>.
/// Secrets and codes never leave this class except as return values; nothing here logs.
/// </summary>
public static class TotpCodes
{
    public const int SecretByteLength = 20;
    public const int Digits = 6;
    public const int PeriodSeconds = 30;

    /// <summary>Longest submitted code the endpoints accept before parsing (digits plus grouping spaces).</summary>
    public const int MaxInputLength = 16;

    private static readonly VerificationWindow Window = new(previous: 1, future: 1);

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(SecretByteLength);

    /// <summary>Base32 for display and the otpauth URI (20 bytes → 32 characters, no padding).</summary>
    public static string ToBase32(byte[] secret) => Base32Encoding.ToString(secret);

    /// <summary>The RFC 6238 time step that contains <paramref name="instant"/>.</summary>
    public static long StepAt(DateTimeOffset instant) => instant.ToUnixTimeSeconds() / PeriodSeconds;

    /// <summary>
    /// True when <paramref name="code"/> is six digits (grouping spaces allowed) that match a step within the
    /// window around <paramref name="now"/> and that step is newer than <paramref name="lastUsedStep"/>.
    /// </summary>
    public static bool TryVerify(byte[] secret, string? code, DateTimeOffset now, long? lastUsedStep, out long matchedStep)
    {
        matchedStep = 0;
        if (!TryNormalize(code, out var digits))
        {
            return false;
        }

        var totp = new Totp(secret, PeriodSeconds, OtpHashMode.Sha1, Digits);
        if (!totp.VerifyTotp(now.UtcDateTime, digits, out var step, Window))
        {
            return false;
        }

        // Replay protection: a code is good for one use, and never for a step at or before the last used one.
        if (lastUsedStep is { } last && step <= last)
        {
            return false;
        }

        matchedStep = step;
        return true;
    }

    /// <summary>
    /// <c>otpauth://totp/{issuer}:{account}?secret=..&amp;issuer=..&amp;algorithm=SHA1&amp;digits=6&amp;period=30</c>.
    /// Contains the secret and the email: returned once to the parent, never logged.
    /// </summary>
    public static string OtpAuthUri(string issuer, string accountName, string base32Secret)
    {
        var escapedIssuer = Uri.EscapeDataString(issuer);
        return $"otpauth://totp/{escapedIssuer}:{Uri.EscapeDataString(accountName)}"
               + $"?secret={base32Secret}&issuer={escapedIssuer}&algorithm=SHA1&digits={Digits}&period={PeriodSeconds}";
    }

    private static bool TryNormalize(string? code, out string digits)
    {
        digits = string.Empty;
        if (string.IsNullOrEmpty(code) || code.Length > MaxInputLength)
        {
            return false;
        }

        var compact = code.Replace(" ", string.Empty, StringComparison.Ordinal);
        if (compact.Length != Digits || !compact.All(char.IsAsciiDigit))
        {
            return false;
        }

        digits = compact;
        return true;
    }
}
