namespace FamilySafety.Api.Modules.Identity;

/// <summary>
/// The auth step vocabulary (ADR-0005 decision 4): the <c>step</c> value of MFA audit events,
/// <c>auth.lockout.started</c> and <c>auth.login.failed</c>, and the <c>Step</c> of the <c>MfaStepFailed</c> log
/// line. A new value is an ADR change (brief 07 access history renders by step).
/// </summary>
public static class AuthSteps
{
    /// <summary>Password step of <c>POST /api/auth/login</c>.</summary>
    public const string Login = "login";

    /// <summary><c>POST /api/auth/login/mfa</c> (TOTP or recovery code).</summary>
    public const string LoginMfa = "login_mfa";

    /// <summary>Password re-entry of <c>POST /api/auth/mfa/totp/setup</c>.</summary>
    public const string Setup = "setup";

    /// <summary><c>POST /api/auth/mfa/totp/confirm</c>.</summary>
    public const string Confirm = "confirm";

    /// <summary><c>POST /api/auth/mfa/recovery-codes/regenerate</c>.</summary>
    public const string Regenerate = "regenerate";

    /// <summary>Manual MFA reset by a support operator (<c>MfaReset</c> service, no route).</summary>
    public const string Reset = "reset";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Login, LoginMfa, Setup, Confirm, Regenerate, Reset,
    };
}
