using Microsoft.AspNetCore.Identity;

namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>
/// A parent account. <c>UserName</c> always equals <c>Email</c> (ADR-0001). The email is personal data and
/// lives only in this table (ADR-0004). TOTP columns are defined by ADR-0002 and stay null until enrollment.
/// </summary>
public class ParentUser : IdentityUser<Guid>
{
    public DateTimeOffset CreatedAt { get; init; }

    /// <summary>Active TOTP secret, encrypted with Data Protection purpose <c>FamilySafety.Identity.Totp.v1</c>.</summary>
    public string? TotpSecretProtected { get; set; }

    public string? TotpPendingSecretProtected { get; set; }

    public DateTimeOffset? TotpPendingExpiresAt { get; set; }

    public DateTimeOffset? TotpEnabledAt { get; set; }

    /// <summary>Highest RFC 6238 time step already accepted; used for replay protection.</summary>
    public long? TotpLastUsedStep { get; set; }

    /// <summary>
    /// The Id only. <see cref="IdentityUser{TKey}.ToString"/> returns <c>UserName</c>, which is the email; an
    /// entity logged or interpolated by mistake must not print personal data (ADR-0004).
    /// </summary>
    public override string ToString() => Id.ToString();

    public static ParentUser Create(string email, DateTimeOffset now) => new()
    {
        Id = Guid.CreateVersion7(now),
        Email = email,
        UserName = email,
        CreatedAt = now,
    };
}
