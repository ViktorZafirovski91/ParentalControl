using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>
/// The configured HS256 keys, built once from validated <see cref="AuthOptions"/>. Verification resolves a key
/// strictly by the token's <c>kid</c>; there is no "try every key" fallback (ADR-0001 H3).
/// </summary>
public sealed class SigningKeyRing
{
    private readonly Dictionary<string, SymmetricSecurityKey> _keys;

    public SigningKeyRing(IOptions<AuthOptions> options)
    {
        var configured = options.Value.Jwt.SigningKeys;
        _keys = configured.ToDictionary(
            k => k.KeyId,
            k => new SymmetricSecurityKey(SigningKeyRules.Decode(k.Secret)
                ?? throw new InvalidOperationException("Signing keys must be validated before use.")) { KeyId = k.KeyId },
            StringComparer.Ordinal);
        Active = _keys[configured.Single(k => k.Active).KeyId];
    }

    public SymmetricSecurityKey Active { get; }

    /// <summary>The key whose id equals <paramref name="keyId"/> exactly, or nothing (missing or unknown <c>kid</c>).</summary>
    public IEnumerable<SecurityKey> Resolve(string? keyId) =>
        keyId is not null && _keys.TryGetValue(keyId, out var key) ? [key] : [];
}
