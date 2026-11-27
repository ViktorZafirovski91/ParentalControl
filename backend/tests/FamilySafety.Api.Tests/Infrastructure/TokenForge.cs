using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Builds JWTs for the H3 negative tests (ADR-0003 "Token forging helper"). Test project only. The defaults
/// produce a token the test host accepts with <c>amr=["pwd","mfa"]</c>; each property breaks one aspect.
/// </summary>
public sealed record TokenForge
{
    public string Algorithm { get; init; } = SecurityAlgorithms.HmacSha256;

    public string Secret { get; init; } = TestSigningKeys.PrimarySecret;

    /// <summary>Null omits the header.</summary>
    public string? KeyId { get; init; } = TestSigningKeys.PrimaryKeyId;

    public string Issuer { get; init; } = TestSigningKeys.Issuer;

    public string Audience { get; init; } = TestSigningKeys.Audience;

    public DateTimeOffset IssuedAt { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>Null omits <c>exp</c>.</summary>
    public DateTimeOffset? Expires { get; init; } = DateTimeOffset.UtcNow.AddMinutes(10);

    public Guid UserId { get; init; } = Guid.CreateVersion7();

    public Guid SessionId { get; init; } = Guid.CreateVersion7();

    public Guid FamilyId { get; init; } = Guid.CreateVersion7();

    /// <summary>Null omits the claim.</summary>
    public string? FamilyRole { get; init; } = "owner";

    public string[] Amr { get; init; } = ["pwd", "mfa"];

    public Dictionary<string, object> Claims()
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = UserId.ToString(),
            ["sid"] = SessionId.ToString(),
            ["fid"] = FamilyId.ToString(),
            ["amr"] = Amr,
            ["auth_time"] = IssuedAt.ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString(),
            ["iss"] = Issuer,
            ["aud"] = Audience,
            ["iat"] = IssuedAt.ToUnixTimeSeconds(),
        };
        if (Expires is { } exp)
        {
            claims["exp"] = exp.ToUnixTimeSeconds();
        }

        if (FamilyRole is not null)
        {
            claims["family_role"] = FamilyRole;
        }

        return claims;
    }

    /// <summary>
    /// Signs manually so any HMAC algorithm can be forged with any key (the library refuses HS512 with a 384-bit
    /// key, which is exactly the algorithm-confusion case under test).
    /// </summary>
    public string Create()
    {
        var header = new Dictionary<string, object> { ["alg"] = Algorithm, ["typ"] = "JWT" };
        if (KeyId is not null)
        {
            header["kid"] = KeyId;
        }

        var signingInput = $"{Encode(header)}.{Encode(Claims())}";
        if (Algorithm == "none")
        {
            return signingInput + ".";
        }

        var key = Convert.FromBase64String(Secret);
        var data = Encoding.ASCII.GetBytes(signingInput);
        var signature = Algorithm switch
        {
            SecurityAlgorithms.HmacSha256 => HMACSHA256.HashData(key, data),
            SecurityAlgorithms.HmacSha384 => HMACSHA384.HashData(key, data),
            SecurityAlgorithms.HmacSha512 => HMACSHA512.HashData(key, data),
            _ => throw new NotSupportedException(Algorithm),
        };
        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }

    private static string Encode(object value) => Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(value));

    /// <summary>Decodes a JWT segment (0 = header, 1 = payload) for claim assertions.</summary>
    public static JsonElement DecodeSegment(string token, int index)
    {
        var bytes = Base64Url.DecodeFromChars(token.Split('.')[index]);
        return JsonDocument.Parse(bytes).RootElement.Clone();
    }
}
