using FamilySafety.Api.Modules.Identity.Sessions;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

public sealed record RegisterRequest(string? Email, string? Password);

public sealed record LoginRequest(string? Email, string? Password);

/// <summary>ADR-0001 <c>AuthenticatedResponse</c>. The refresh token is never in the body (cookie only).</summary>
public sealed record AuthenticatedResponse(
    string Status,
    string AccessToken,
    string TokenType,
    int ExpiresIn,
    DateTimeOffset AccessTokenExpiresAt,
    bool MfaSatisfied,
    bool MfaEnrollmentRequired)
{
    public static AuthenticatedResponse From(IssuedSession issued, bool mfaEnrollmentRequired) => new(
        "authenticated",
        issued.AccessToken.Token,
        "Bearer",
        (int)issued.AccessToken.Lifetime.TotalSeconds,
        issued.AccessToken.ExpiresAt,
        issued.MfaSatisfied,
        mfaEnrollmentRequired);
}

/// <summary>ADR-0001 <c>MfaRequiredResponse</c>: password accepted, second factor pending. No cookie, no session.</summary>
public sealed record MfaRequiredResponse(string Status, string MfaToken, DateTimeOffset MfaTokenExpiresAt, IReadOnlyList<string> Methods)
{
    public static readonly IReadOnlyList<string> SupportedMethods = ["totp", "recovery_code"];
}

public sealed record MeResponse(
    Guid UserId,
    string Email,
    MeFamily Family,
    MeMfa Mfa,
    bool MfaEnrollmentRequired);

public sealed record MeFamily(Guid Id, string Role);

public sealed record MeMfa(bool Enabled, DateTimeOffset? EnabledAt, int RecoveryCodesRemaining);
