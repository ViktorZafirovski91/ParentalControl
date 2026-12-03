using System.Text;
using FamilySafety.Api.Modules.Identity.Sessions;

// Every record here that carries a password, email, code, secret, URI with a secret, or token overrides
// PrintMembers so the compiler-generated ToString never prints it (security L-4, see Redaction).

namespace FamilySafety.Api.Modules.Identity.Endpoints;

public sealed record RegisterRequest(string? Email, string? Password)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(Email), Email).Secret(nameof(Password), Password);
        return true;
    }
}

public sealed record LoginRequest(string? Email, string? Password)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(Email), Email).Secret(nameof(Password), Password);
        return true;
    }
}

/// <summary>ADR-0001 <c>AuthenticatedResponse</c>. The refresh token is never in the body (cookie only).</summary>
public sealed record AuthenticatedResponse(
    string Status,
    string AccessToken,
    string TokenType,
    int ExpiresIn,
    DateTimeOffset AccessTokenExpiresAt,
    bool MfaSatisfied,
    bool MfaEnrollmentRequired,
    Guid UserId)
{
    public static AuthenticatedResponse From(IssuedSession issued, bool mfaEnrollmentRequired) => new(
        "authenticated",
        issued.AccessToken.Token,
        "Bearer",
        (int)issued.AccessToken.Lifetime.TotalSeconds,
        issued.AccessToken.ExpiresAt,
        issued.MfaSatisfied,
        mfaEnrollmentRequired,
        issued.Session.UserId);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Plain(nameof(Status), Status).Secret(nameof(AccessToken), AccessToken).Plain(nameof(TokenType), TokenType)
            .Plain(nameof(ExpiresIn), ExpiresIn).Plain(nameof(AccessTokenExpiresAt), AccessTokenExpiresAt)
            .Plain(nameof(MfaSatisfied), MfaSatisfied).Plain(nameof(MfaEnrollmentRequired), MfaEnrollmentRequired)
            .Plain(nameof(UserId), UserId);
        return true;
    }
}

/// <summary><c>login/mfa</c>: exactly one of <see cref="Code"/> and <see cref="RecoveryCode"/>.</summary>
public sealed record LoginMfaRequest(string? MfaToken, string? Code, string? RecoveryCode)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(MfaToken), MfaToken).Secret(nameof(Code), Code).Secret(nameof(RecoveryCode), RecoveryCode);
        return true;
    }
}

public sealed record TotpSetupRequest(string? CurrentPassword)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(CurrentPassword), CurrentPassword);
        return true;
    }
}

/// <summary>Body of <c>mfa/totp/confirm</c> and <c>mfa/recovery-codes/regenerate</c>.</summary>
public sealed record TotpCodeRequest(string? Code)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(Code), Code);
        return true;
    }
}

/// <summary>Returned once by <c>mfa/totp/setup</c> (no-store). The QR code is rendered client-side from the URI.</summary>
public sealed record TotpSetupResponse(string Secret, string OtpauthUri, DateTimeOffset ExpiresAt)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(Secret), Secret).Secret(nameof(OtpauthUri), OtpauthUri).Plain(nameof(ExpiresAt), ExpiresAt);
        return true;
    }
}

/// <summary><c>AuthenticatedResponse</c> of the new MFA session plus the recovery codes, shown once (confirm).</summary>
public sealed record TotpEnrolledResponse(
    string Status,
    string AccessToken,
    string TokenType,
    int ExpiresIn,
    DateTimeOffset AccessTokenExpiresAt,
    bool MfaSatisfied,
    bool MfaEnrollmentRequired,
    Guid UserId,
    IReadOnlyList<string> RecoveryCodes)
{
    public static TotpEnrolledResponse From(IssuedSession issued, IReadOnlyList<string> recoveryCodes)
    {
        var auth = AuthenticatedResponse.From(issued, mfaEnrollmentRequired: false);
        return new(auth.Status, auth.AccessToken, auth.TokenType, auth.ExpiresIn, auth.AccessTokenExpiresAt, auth.MfaSatisfied,
            auth.MfaEnrollmentRequired, auth.UserId, recoveryCodes);
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Plain(nameof(Status), Status).Secret(nameof(AccessToken), AccessToken).Plain(nameof(TokenType), TokenType)
            .Plain(nameof(ExpiresIn), ExpiresIn).Plain(nameof(AccessTokenExpiresAt), AccessTokenExpiresAt)
            .Plain(nameof(MfaSatisfied), MfaSatisfied).Plain(nameof(MfaEnrollmentRequired), MfaEnrollmentRequired)
            .Plain(nameof(UserId), UserId).Secret(nameof(RecoveryCodes), RecoveryCodes);
        return true;
    }
}

public sealed record RecoveryCodesResponse(IReadOnlyList<string> RecoveryCodes)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Secret(nameof(RecoveryCodes), RecoveryCodes);
        return true;
    }
}

/// <summary>ADR-0001 <c>MfaRequiredResponse</c>: password accepted, second factor pending. No cookie, no session.</summary>
public sealed record MfaRequiredResponse(string Status, string MfaToken, DateTimeOffset MfaTokenExpiresAt, IReadOnlyList<string> Methods)
{
    public static readonly IReadOnlyList<string> SupportedMethods = ["totp", "recovery_code"];

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Plain(nameof(Status), Status).Secret(nameof(MfaToken), MfaToken).Plain(nameof(MfaTokenExpiresAt), MfaTokenExpiresAt)
            .Plain(nameof(Methods), string.Join('|', Methods));
        return true;
    }
}

public sealed record MeResponse(
    Guid UserId,
    string Email,
    MeFamily Family,
    MeMfa Mfa,
    bool MfaEnrollmentRequired)
{
    // The email is personal data (ADR-0004): only whether it was present is printed.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Plain(nameof(UserId), UserId).Secret(nameof(Email), Email).Plain(nameof(Family), Family).Plain(nameof(Mfa), Mfa)
            .Plain(nameof(MfaEnrollmentRequired), MfaEnrollmentRequired);
        return true;
    }
}

public sealed record MeFamily(Guid Id, string Role);

public sealed record MeMfa(bool Enabled, DateTimeOffset? EnabledAt, int RecoveryCodesRemaining);
