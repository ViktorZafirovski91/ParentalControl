using FamilySafety.Api.Modules.Identity.Domain;

namespace FamilySafety.Api.Modules.Identity.Authorization;

/// <summary>Access-token claim names (ADR-0001). Inbound claims are not remapped, so these are read as-is.</summary>
public static class AuthClaims
{
    public const string Subject = "sub";
    public const string SessionId = "sid";
    public const string FamilyId = "fid";
    public const string FamilyRole = "family_role";
    public const string AuthenticationMethods = "amr";
    public const string AuthTime = "auth_time";
    public const string TokenId = "jti";

    /// <summary><c>amr</c> values (RFC 8176).</summary>
    public static class Methods
    {
        public const string Password = "pwd";
        public const string Mfa = "mfa";
    }
}

/// <summary>
/// Explicit mapping between <see cref="Domain.FamilyRole"/> and its claim value, so renaming an enum member can
/// never silently change the token contract, and unknown claim values fail closed.
/// </summary>
public static class FamilyRoleClaim
{
    public const string Owner = "owner";
    public const string CoParent = "co_parent";

    public static readonly IReadOnlyList<string> AllValues = [Owner, CoParent];

    public static string ToClaimValue(FamilyRole role) => role switch
    {
        FamilyRole.Owner => Owner,
        FamilyRole.CoParent => CoParent,
        _ => throw new ArgumentOutOfRangeException(nameof(role), role, "Unmapped family role."),
    };

    public static bool TryParse(string? value, out FamilyRole role)
    {
        switch (value)
        {
            case Owner:
                role = FamilyRole.Owner;
                return true;
            case CoParent:
                role = FamilyRole.CoParent;
                return true;
            default:
                role = default;
                return false;
        }
    }
}
