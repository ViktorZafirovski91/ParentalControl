using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Login;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.RateLimiting;
using FamilySafety.Api.Modules.Identity.Sessions;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

/// <summary>
/// MFA endpoints (ADR-0002, S6/S7) under <c>/api/auth</c>. Policies per the ADR-0002 checklist: setup and confirm
/// are on the pre-enrollment allow-list (<c>Parent</c>), <c>login/mfa</c> is anonymous (the mfaToken
/// authenticates), regenerate needs <c>ParentMfa</c>. Cookie-setting endpoints (confirm, <c>login/mfa</c>) require
/// the CSRF header. All share the <c>auth-mfa</c> rate limit. Responses are <c>no-store</c> (the whole prefix).
/// </summary>
public static class MfaEndpoints
{
    public static RouteGroupBuilder MapMfaEndpoints(this RouteGroupBuilder group)
    {
        group.MapPost("/login/mfa", LoginMfaAsync)
            .AllowAnonymous()
            .RequireRateLimiting(AuthRateLimitPolicies.Mfa)
            .RequireCsrfHeader()
            .WithName("LoginParentMfa");

        // Bearer only (no cookie read or set), so no CSRF header (ADR-0001 endpoint table).
        group.MapPost("/mfa/totp/setup", SetupAsync)
            .RequireAuthorization(AuthPolicies.Parent)
            .RequireRateLimiting(AuthRateLimitPolicies.Mfa)
            .WithName("SetupTotp");

        group.MapPost("/mfa/totp/confirm", ConfirmAsync)
            .RequireAuthorization(AuthPolicies.Parent)
            .RequireRateLimiting(AuthRateLimitPolicies.Mfa)
            .RequireCsrfHeader()
            .WithName("ConfirmTotp");

        group.MapPost("/mfa/recovery-codes/regenerate", RegenerateAsync)
            .RequireAuthorization(AuthPolicies.ParentMfa)
            .RequireRateLimiting(AuthRateLimitPolicies.Mfa)
            .WithName("RegenerateRecoveryCodes");

        return group;
    }

    /// <summary>Second login step. Success: <c>AuthenticatedResponse</c> (<c>amr=["pwd","mfa"]</c>) and the cookie.</summary>
    private static async Task<IResult> LoginMfaAsync(
        LoginMfaRequest? request,
        ParentMfaLogin mfaLogin,
        ParentLogout logout,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        var hasCode = !string.IsNullOrEmpty(request?.Code);
        var hasRecoveryCode = !string.IsNullOrEmpty(request?.RecoveryCode);
        if (hasCode == hasRecoveryCode)
        {
            return ApiProblem.Validation(new Dictionary<string, string[]>(StringComparer.Ordinal)
            {
                ["code"] = ["ExactlyOneOfCodeOrRecoveryCode"],
            });
        }

        if ((hasCode && request!.Code!.Length > TotpCodes.MaxInputLength)
            || (hasRecoveryCode && request!.RecoveryCode!.Length > RecoveryCodes.MaxInputLength))
        {
            return ApiProblem.Validation(new Dictionary<string, string[]>(StringComparer.Ordinal)
            {
                [hasCode ? "code" : "recoveryCode"] = ["TooLong"],
            });
        }

        var outcome = await mfaLogin.VerifyAsync(
            request!.MfaToken, hasCode ? request.Code : null, hasRecoveryCode ? request.RecoveryCode : null, cancellationToken);
        switch (outcome)
        {
            case MfaLoginOutcome.Authenticated authenticated:
                await logout.RevokeReplacedCookieSessionAsync(RefreshTokenCookie.Read(http.Request), authenticated.Session.Session.Id);
                RefreshTokenCookie.Append(http.Response, authenticated.Session);
                return TypedResults.Ok(AuthenticatedResponse.From(authenticated.Session, mfaEnrollmentRequired: false));
            case MfaLoginOutcome.InvalidCode invalid:
                return AuthProblems.InvalidMfaCode(invalid.AttemptsRemaining);
            case MfaLoginOutcome.ChallengeExpired:
                return AuthProblems.MfaChallengeExpired();
            case MfaLoginOutcome.Locked locked:
                return AuthProblems.Locked(http, locked.RetryAfterSeconds);
            default:
                throw new InvalidOperationException($"Unhandled MFA login outcome {outcome.GetType().Name}.");
        }
    }

    /// <summary>Password re-entry, then <c>{ secret, otpauthUri, expiresAt }</c> once.</summary>
    private static async Task<IResult> SetupAsync(
        TotpSetupRequest? request,
        ICurrentParent current,
        TotpEnrollment enrollment,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(request?.CurrentPassword))
        {
            return ApiProblem.Validation(new Dictionary<string, string[]>(StringComparer.Ordinal)
            {
                ["currentPassword"] = ["PasswordRequired"],
            });
        }

        var outcome = await enrollment.SetupAsync(current.UserId, current.SessionId, request.CurrentPassword, cancellationToken);
        return outcome switch
        {
            TotpSetupOutcome.Started started => TypedResults.Ok(new TotpSetupResponse(started.Secret, started.OtpAuthUri, started.ExpiresAt)),
            TotpSetupOutcome.InvalidCredentials => AuthProblems.InvalidCredentials(),
            TotpSetupOutcome.Locked locked => AuthProblems.Locked(http, locked.RetryAfterSeconds),
            TotpSetupOutcome.AlreadyEnabled => AuthProblems.MfaAlreadyEnabled(),
            TotpSetupOutcome.SessionExpired => AuthProblems.SessionExpired(),
            _ => throw new InvalidOperationException($"Unhandled TOTP setup outcome {outcome.GetType().Name}."),
        };
    }

    /// <summary>
    /// Enables MFA and replaces every session with a new MFA session: <c>AuthenticatedResponse</c> plus
    /// <c>recoveryCodes</c> (shown once) and the new cookie.
    /// </summary>
    private static async Task<IResult> ConfirmAsync(
        TotpCodeRequest? request,
        ICurrentParent current,
        TotpEnrollment enrollment,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        if (CodeProblem(request?.Code) is { } invalid)
        {
            return invalid;
        }

        var outcome = await enrollment.ConfirmAsync(current.UserId, current.SessionId, request!.Code!, cancellationToken);
        switch (outcome)
        {
            case TotpConfirmOutcome.Enrolled enrolled:
                RefreshTokenCookie.Append(http.Response, enrolled.Session);
                return TypedResults.Ok(TotpEnrolledResponse.From(enrolled.Session, enrolled.RecoveryCodes));
            case TotpConfirmOutcome.InvalidCode:
                return AuthProblems.InvalidMfaCode();
            case TotpConfirmOutcome.Locked locked:
                return AuthProblems.Locked(http, locked.RetryAfterSeconds);
            case TotpConfirmOutcome.SessionExpired:
                return AuthProblems.SessionExpired();
            case TotpConfirmOutcome.AlreadyEnabled:
                return AuthProblems.MfaAlreadyEnabled();
            case TotpConfirmOutcome.SetupNotStarted:
                return AuthProblems.MfaSetupNotStarted();
            case TotpConfirmOutcome.SetupExpired:
                return AuthProblems.MfaSetupExpired();
            default:
                throw new InvalidOperationException($"Unhandled TOTP confirm outcome {outcome.GetType().Name}.");
        }
    }

    /// <summary>A current TOTP code replaces the recovery-code set: <c>{ recoveryCodes }</c> once.</summary>
    private static async Task<IResult> RegenerateAsync(
        TotpCodeRequest? request,
        ICurrentParent current,
        RecoveryCodeRegeneration regeneration,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        if (CodeProblem(request?.Code) is { } invalid)
        {
            return invalid;
        }

        var outcome = await regeneration.RegenerateAsync(current.UserId, current.SessionId, request!.Code!, cancellationToken);
        return outcome switch
        {
            RegenerateOutcome.Regenerated regenerated => TypedResults.Ok(new RecoveryCodesResponse(regenerated.RecoveryCodes)),
            RegenerateOutcome.InvalidCode => AuthProblems.InvalidMfaCode(),
            RegenerateOutcome.Locked locked => AuthProblems.Locked(http, locked.RetryAfterSeconds),
            RegenerateOutcome.SessionExpired => AuthProblems.SessionExpired(),
            RegenerateOutcome.MfaNotEnabled => AuthProblems.MfaRequired(),
            _ => throw new InvalidOperationException($"Unhandled regenerate outcome {outcome.GetType().Name}."),
        };
    }

    /// <summary>400 for a missing or oversized code; any other format is a wrong (counted) code.</summary>
    private static IResult? CodeProblem(string? code)
    {
        if (string.IsNullOrEmpty(code))
        {
            return ApiProblem.Validation(new Dictionary<string, string[]>(StringComparer.Ordinal) { ["code"] = ["CodeRequired"] });
        }

        return code.Length > TotpCodes.MaxInputLength
            ? ApiProblem.Validation(new Dictionary<string, string[]>(StringComparer.Ordinal) { ["code"] = ["TooLong"] })
            : null;
    }
}
