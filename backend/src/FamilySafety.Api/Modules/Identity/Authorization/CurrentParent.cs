using System.Security.Claims;
using FamilySafety.Api.Modules.Identity.Domain;

namespace FamilySafety.Api.Modules.Identity.Authorization;

/// <summary>
/// The authenticated parent of the current request (ADR-0001/0004). Other modules take the family scope
/// <b>only</b> from here, never from a route, query, or body.
/// </summary>
public interface ICurrentParent
{
    Guid UserId { get; }

    Guid FamilyId { get; }

    FamilyRole FamilyRole { get; }

    Guid SessionId { get; }

    bool MfaSatisfied { get; }
}

/// <summary>
/// Built from the validated token's claims. Fails closed: a missing, malformed, or unknown claim value throws
/// instead of yielding a default (an empty Guid or the first enum member would widen access).
/// </summary>
internal sealed class CurrentParent(IHttpContextAccessor httpContextAccessor) : ICurrentParent
{
    public Guid UserId => GuidClaim(AuthClaims.Subject);

    public Guid FamilyId => GuidClaim(AuthClaims.FamilyId);

    public Guid SessionId => GuidClaim(AuthClaims.SessionId);

    public FamilyRole FamilyRole => FamilyRoleClaim.TryParse(SingleClaim(AuthClaims.FamilyRole), out var role)
        ? role
        : throw new InvalidOperationException($"The '{AuthClaims.FamilyRole}' claim has an unknown value.");

    public bool MfaSatisfied => User.HasClaim(AuthClaims.AuthenticationMethods, AuthClaims.Methods.Mfa);

    private ClaimsPrincipal User =>
        httpContextAccessor.HttpContext?.User is { Identity.IsAuthenticated: true } user
            ? user
            : throw new InvalidOperationException("No authenticated parent in the current request.");

    private Guid GuidClaim(string type) =>
        Guid.TryParseExact(SingleClaim(type), "D", out var value) && value != Guid.Empty
            ? value
            : throw new InvalidOperationException($"The '{type}' claim is missing or not a Guid.");

    private string? SingleClaim(string type)
    {
        var values = User.FindAll(type).Take(2).ToArray();
        return values.Length == 1 ? values[0].Value : null;
    }
}
