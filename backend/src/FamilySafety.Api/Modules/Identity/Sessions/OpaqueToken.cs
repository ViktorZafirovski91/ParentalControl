using System.Buffers.Text;
using System.Security.Cryptography;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>A freshly generated opaque token: the value goes to the client once, only the hash is stored.</summary>
public sealed record OpaqueTokenValue(string Value, byte[] Hash)
{
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Secret(nameof(Value), Value).Secret(nameof(Hash), Hash);
        return true;
    }
}

/// <summary>
/// High-entropy opaque tokens for refresh tokens and MFA challenges (ADR-0001/0002): 32 bytes from
/// <see cref="RandomNumberGenerator"/>, base64url on the wire, SHA-256 of the raw bytes at rest. A fast hash is
/// enough at this entropy and keeps lookups indexed. Values and hashes are never logged.
/// </summary>
public static class OpaqueToken
{
    public const int ByteLength = 32;

    public static OpaqueTokenValue Generate()
    {
        Span<byte> raw = stackalloc byte[ByteLength];
        RandomNumberGenerator.Fill(raw);
        try
        {
            return new OpaqueTokenValue(Base64Url.EncodeToString(raw), SHA256.HashData(raw));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    /// <summary>
    /// SHA-256 of a presented value, or false unless it is exactly 32 bytes in unpadded base64url. Never throws on
    /// client input (refresh cookies now, MFA challenge tokens in S7): the alphabet is checked first, because
    /// <see cref="Base64Url.TryDecodeFromChars(ReadOnlySpan{char}, Span{byte}, out int)"/> throws
    /// <see cref="FormatException"/> on characters such as '+', '/', '.', or '!' instead of returning false.
    /// </summary>
    public static bool TryHash(string? value, out byte[] hash)
    {
        hash = [];
        if (string.IsNullOrEmpty(value) || value.Length != Base64Url.GetEncodedLength(ByteLength) || !IsBase64UrlAlphabet(value))
        {
            return false;
        }

        Span<byte> raw = stackalloc byte[ByteLength];
        try
        {
            if (!Base64Url.TryDecodeFromChars(value, raw, out var written) || written != ByteLength)
            {
                return false;
            }

            hash = SHA256.HashData(raw);
            return true;
        }
        catch (FormatException)
        {
            return false; // defence in depth: malformed input is "not a token", never a 500
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private static bool IsBase64UrlAlphabet(string value)
    {
        foreach (var c in value)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
            {
                return false;
            }
        }

        return true;
    }
}
