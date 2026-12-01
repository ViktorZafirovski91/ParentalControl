namespace FamilySafety.Api.Infrastructure.Http;

/// <summary>Stable snake_case problem codes. Clients key on these; never rename an existing value.</summary>
public static class ProblemCodes
{
    public const string ValidationFailed = "validation_failed";
    public const string EmailAlreadyRegistered = "email_already_registered";
    public const string RateLimited = "rate_limited";
    public const string InvalidCredentials = "invalid_credentials";
    public const string AccountLocked = "account_locked";
    public const string MfaRequired = "mfa_required";
    public const string CsrfHeaderMissing = "csrf_header_missing";
    public const string SessionExpired = "session_expired";
    public const string InvalidRefreshToken = "invalid_refresh_token";
    public const string RefreshTokenSuperseded = "refresh_token_superseded";
    public const string RefreshTokenReused = "refresh_token_reused";
    public const string InvalidMfaCode = "invalid_mfa_code";
    public const string MfaChallengeExpired = "mfa_challenge_expired";
    public const string MfaAlreadyEnabled = "mfa_already_enabled";
    public const string MfaSetupNotStarted = "mfa_setup_not_started";
    public const string MfaSetupExpired = "mfa_setup_expired";

    // Generic codes for problems produced by the framework (routing, binding, unhandled exceptions).
    public const string InvalidRequest = "invalid_request";
    public const string Unauthorized = "unauthorized";
    public const string Forbidden = "forbidden";
    public const string NotFound = "not_found";
    public const string MethodNotAllowed = "method_not_allowed";
    public const string UnsupportedMediaType = "unsupported_media_type";
    public const string PayloadTooLarge = "payload_too_large";
    public const string InternalError = "internal_error";
    public const string Error = "error";

    public static string ForStatus(int? status) => status switch
    {
        StatusCodes.Status400BadRequest => InvalidRequest,
        StatusCodes.Status401Unauthorized => Unauthorized,
        StatusCodes.Status403Forbidden => Forbidden,
        StatusCodes.Status404NotFound => NotFound,
        StatusCodes.Status405MethodNotAllowed => MethodNotAllowed,
        StatusCodes.Status413PayloadTooLarge => PayloadTooLarge,
        StatusCodes.Status415UnsupportedMediaType => UnsupportedMediaType,
        StatusCodes.Status429TooManyRequests => RateLimited,
        >= 500 => InternalError,
        _ => Error,
    };
}
