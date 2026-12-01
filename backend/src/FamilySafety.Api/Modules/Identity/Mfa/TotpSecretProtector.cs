using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Encrypts TOTP secrets with ASP.NET Core Data Protection (ADR-0002 "Secret storage"): purpose
/// <see cref="Purpose"/> with a per-user sub-purpose (<c>userId.ToString("N")</c>, M5), so a ciphertext copied into
/// another user's row cannot be decrypted there. The plaintext exists only in memory during setup and verification.
/// </summary>
public sealed class TotpSecretProtector(IDataProtectionProvider provider)
{
    public const string Purpose = "FamilySafety.Identity.Totp.v1";

    private readonly IDataProtector _root = provider.CreateProtector(Purpose);

    public string Protect(Guid userId, byte[] secret) => Base64Url.EncodeToString(ForUser(userId).Protect(secret));

    /// <summary>
    /// False when the value is missing, malformed, bound to another user, or encrypted with a key the ring no
    /// longer has. Never throws on stored data: callers fail closed (the code is treated as wrong).
    /// </summary>
    public bool TryUnprotect(Guid userId, string? protectedSecret, out byte[] secret)
    {
        secret = [];
        if (string.IsNullOrEmpty(protectedSecret))
        {
            return false;
        }

        try
        {
            secret = ForUser(userId).Unprotect(Base64Url.DecodeFromChars(protectedSecret));
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return false;
        }
    }

    private IDataProtector ForUser(Guid userId) => _root.CreateProtector(userId.ToString("N"));
}
