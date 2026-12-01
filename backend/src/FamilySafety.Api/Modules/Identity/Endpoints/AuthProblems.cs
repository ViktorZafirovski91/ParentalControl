using System.Globalization;
using FamilySafety.Api.Infrastructure.Http;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

/// <summary>Problem responses shared by the auth endpoints (ADR-0001 error model). Fixed texts, never user input.</summary>
internal static class AuthProblems
{
    public static IResult InvalidCredentials() => ApiProblem.Create(
        StatusCodes.Status401Unauthorized,
        ProblemCodes.InvalidCredentials,
        "The email address or password is incorrect.");

    /// <summary>423 with <c>retryAfter</c> and the <c>Retry-After</c> header.</summary>
    public static IResult Locked(HttpContext http, int retryAfterSeconds)
    {
        http.Response.Headers.RetryAfter = retryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        return ApiProblem.Create(
            StatusCodes.Status423Locked,
            ProblemCodes.AccountLocked,
            "The account is temporarily locked. Try again later.",
            extensions: new Dictionary<string, object?> { ["retryAfter"] = retryAfterSeconds });
    }

    public static IResult SessionExpired() => ApiProblem.Create(
        StatusCodes.Status401Unauthorized,
        ProblemCodes.SessionExpired,
        "The session is no longer valid. Sign in again.");

    /// <param name="attemptsRemaining">Only on <c>login/mfa</c>, where a challenge has an attempt budget.</param>
    public static IResult InvalidMfaCode(int? attemptsRemaining = null) => ApiProblem.Create(
        StatusCodes.Status401Unauthorized,
        ProblemCodes.InvalidMfaCode,
        "The verification code is incorrect.",
        extensions: attemptsRemaining is { } remaining ? new Dictionary<string, object?> { ["attemptsRemaining"] = remaining } : null);

    public static IResult MfaChallengeExpired() => ApiProblem.Create(
        StatusCodes.Status401Unauthorized,
        ProblemCodes.MfaChallengeExpired,
        "The sign-in step has expired. Sign in with your password again.");

    /// <summary>The single definition of the 403 body: used by <c>MfaRequiredResultHandler</c> (policy level) and by checks made on the reloaded account.</summary>
    public static IResult MfaRequired() => ApiProblem.Create(
        StatusCodes.Status403Forbidden,
        ProblemCodes.MfaRequired,
        "Multi-factor authentication is required. Complete MFA enrollment or sign-in first.");

    public static IResult MfaAlreadyEnabled() => ApiProblem.Create(
        StatusCodes.Status409Conflict,
        ProblemCodes.MfaAlreadyEnabled,
        "Two-step verification is already enabled for this account.");

    public static IResult MfaSetupNotStarted() => ApiProblem.Create(
        StatusCodes.Status409Conflict,
        ProblemCodes.MfaSetupNotStarted,
        "Start the authenticator setup first.");

    public static IResult MfaSetupExpired() => ApiProblem.Create(
        StatusCodes.Status409Conflict,
        ProblemCodes.MfaSetupExpired,
        "The authenticator setup has expired. Start it again.");
}
