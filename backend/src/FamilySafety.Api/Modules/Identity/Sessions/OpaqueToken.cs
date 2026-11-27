using System.Buffers.Text;
using System.Security.Cryptography;

namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>A freshly generated opaque token: the value goes to the client once, only the hash is stored.</summary>
public sealed record OpaqueTokenValue(string Value, byte[] Hash);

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
}
