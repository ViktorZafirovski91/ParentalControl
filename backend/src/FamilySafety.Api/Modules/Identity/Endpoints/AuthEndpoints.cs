using System.Globalization;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Login;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.RateLimiting;
using FamilySafety.Api.Modules.Identity.Registration;
using FamilySafety.Api.Modules.Identity.Sessions;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

public static class AuthEndpoints
{
    public const string RoutePrefix = "/api/auth";

    /// <summary>
    /// Body cap for every <c>/api/auth/*</c> request. The largest legitimate body (email 254 + password 128
    /// characters, at most 4 UTF-8 bytes each, plus JSON) is well under 2 KB; anything bigger is abuse.
    /// </summary>
    public const int MaxRequestBodyBytes = 8 * 1024;

    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup(RoutePrefix);

        group.MapPost("/register", RegisterAsync)
            .AllowAnonymous()
            .RequireRateLimiting(AuthRateLimitPolicies.Register)
            .RequireCsrfHeader()
            .WithName("RegisterParent");

        group.MapPost("/login", LoginAsync)
            .AllowAnonymous()
            .RequireRateLimiting(AuthRateLimitPolicies.Login)
            .RequireCsrfHeader()
            .WithName("LoginParent");

        // Anonymous at the bearer level: the refresh cookie authenticates (ADR-0001/0002 allow-list).
        group.MapPost("/token/refresh", RefreshAsync)
            .AllowAnonymous()
            .RequireRateLimiting(AuthRateLimitPolicies.Refresh)
            .RequireCsrfHeader()
            .WithName("RefreshSession");

        // Anonymous at the bearer level: cookie, or the sid of a valid bearer token, identifies the session.
        group.MapPost("/logout", LogoutAsync)
            .AllowAnonymous()
            .RequireRateLimiting(AuthRateLimitPolicies.Refresh)
            .RequireCsrfHeader()
            .WithName("LogoutSession");

        // Bearer only (no CSRF header: it reads no cookie, it only clears it). Parent: on the pre-enrollment allow-list.
        group.MapPost("/logout-all", LogoutAllAsync)
            .RequireAuthorization(AuthPolicies.Parent)
            .RequireRateLimiting(AuthRateLimitPolicies.Refresh)
            .WithName("LogoutAllSessions");

        return app;
    }

    /// <summary>201, <c>Location: /api/me</c>, <c>AuthenticatedResponse</c> and the pre-enrollment refresh cookie.</summary>
    private static async Task<IResult> RegisterAsync(
        RegisterRequest? request,
        ParentRegistration registration,
        ParentLogout logout,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (!EmailAddressRules.TryNormalize(request?.Email, out var email, out var emailError))
        {
            errors["email"] = [emailError];
        }

        var password = request?.Password;
        if (string.IsNullOrEmpty(password))
        {
            errors["password"] = ["PasswordRequired"];
        }
        else if (password.Length > PasswordPolicy.MaxLength)
        {
            // Rejected before Identity so an oversized value is never hashed.
            errors["password"] = [PasswordPolicy.ErrorCodes.TooLong];
        }

        if (errors.Count > 0)
        {
            return ApiProblem.Validation(errors);
        }

        var outcome = await registration.RegisterAsync(email!, password!, cancellationToken);
        switch (outcome)
        {
            case RegistrationOutcome.Registered registered:
                await logout.RevokeReplacedCookieSessionAsync(RefreshTokenCookie.Read(http.Request), registered.Session.Session.Id);
                RefreshTokenCookie.Append(http.Response, registered.Session);
                return TypedResults.Created(MeEndpoints.Route, AuthenticatedResponse.From(registered.Session, mfaEnrollmentRequired: true));
            case RegistrationOutcome.EmailAlreadyRegistered:
                return ApiProblem.Create(
                    StatusCodes.Status409Conflict,
                    ProblemCodes.EmailAlreadyRegistered,
                    "An account with this email address already exists.");
            case RegistrationOutcome.Invalid invalid:
                return ApiProblem.Validation(invalid.Errors);
            default:
                throw new InvalidOperationException($"Unhandled registration outcome {outcome.GetType().Name}.");
        }
    }

    /// <summary>
    /// Password step (ADR-0001 H1). Unknown email and wrong password give byte-identical 401 bodies apart from
    /// <c>traceId</c>. Only a parent who has not enrolled TOTP gets a session (and cookie) here; an enrolled parent
    /// gets <c>MfaRequiredResponse</c> and continues at <c>login/mfa</c>.
    /// </summary>
    private static async Task<IResult> LoginAsync(
        LoginRequest? request,
        ParentLogin login,
        ParentLogout logout,
        HttpContext http,
        CancellationToken cancellationToken)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request?.Email))
        {
            errors["email"] = [EmailAddressRules.RequiredCode];
        }

        if (string.IsNullOrEmpty(request?.Password))
        {
            errors["password"] = ["PasswordRequired"];
        }

        if (errors.Count > 0)
        {
            return ApiProblem.Validation(errors);
        }

        var outcome = await login.LoginAsync(request!.Email, request.Password!, cancellationToken);
        switch (outcome)
        {
            case LoginOutcome.Authenticated authenticated:
                await logout.RevokeReplacedCookieSessionAsync(RefreshTokenCookie.Read(http.Request), authenticated.Session.Session.Id);
                RefreshTokenCookie.Append(http.Response, authenticated.Session);
                return TypedResults.Ok(AuthenticatedResponse.From(authenticated.Session, authenticated.MfaEnrollmentRequired));
            case LoginOutcome.MfaRequired mfa:
                return TypedResults.Ok(new MfaRequiredResponse("mfa_required", mfa.MfaToken, mfa.ExpiresAt, MfaRequiredResponse.SupportedMethods));
            case LoginOutcome.InvalidCredentials:
                return ApiProblem.Create(
                    StatusCodes.Status401Unauthorized,
                    ProblemCodes.InvalidCredentials,
                    "The email address or password is incorrect.");
            case LoginOutcome.Locked locked:
                http.Response.Headers.RetryAfter = locked.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
                return ApiProblem.Create(
                    StatusCodes.Status423Locked,
                    ProblemCodes.AccountLocked,
                    "The account is temporarily locked. Try again later.",
                    extensions: new Dictionary<string, object?> { ["retryAfter"] = locked.RetryAfterSeconds });
            default:
                throw new InvalidOperationException($"Unhandled login outcome {outcome.GetType().Name}.");
        }
    }

    /// <summary>ADR-0001 rotation. Superseded answers carry no token and no Set-Cookie (M3).</summary>
    private static async Task<IResult> RefreshAsync(HttpContext http, SessionRefresh refresh, CancellationToken cancellationToken)
    {
        var outcome = await refresh.RefreshAsync(RefreshTokenCookie.Read(http.Request), cancellationToken);
        switch (outcome)
        {
            case RefreshOutcome.Refreshed refreshed:
                RefreshTokenCookie.Append(http.Response, refreshed.Session);
                return TypedResults.Ok(AuthenticatedResponse.From(refreshed.Session, refreshed.MfaEnrollmentRequired));
            case RefreshOutcome.Superseded:
                return ApiProblem.Create(
                    StatusCodes.Status401Unauthorized,
                    ProblemCodes.RefreshTokenSuperseded,
                    "This refresh token was already used by a parallel request. Retry with the current cookie.");
            case RefreshOutcome.Reused:
                RefreshTokenCookie.Clear(http.Response);
                return ApiProblem.Create(
                    StatusCodes.Status401Unauthorized,
                    ProblemCodes.RefreshTokenReused,
                    "This refresh token was already used. The session has been ended for safety. Sign in again.");
            case RefreshOutcome.SessionExpired:
                RefreshTokenCookie.Clear(http.Response);
                return ApiProblem.Create(
                    StatusCodes.Status401Unauthorized,
                    ProblemCodes.SessionExpired,
                    "The session is no longer valid. Sign in again.");
            case RefreshOutcome.InvalidToken:
                RefreshTokenCookie.Clear(http.Response);
                return ApiProblem.Create(
                    StatusCodes.Status401Unauthorized,
                    ProblemCodes.InvalidRefreshToken,
                    "The refresh token is missing or invalid. Sign in again.");
            default:
                throw new InvalidOperationException($"Unhandled refresh outcome {outcome.GetType().Name}.");
        }
    }

    /// <summary>Always 204 and the cookie cleared (idempotent).</summary>
    private static async Task<IResult> LogoutAsync(HttpContext http, ParentLogout logout, CancellationToken cancellationToken)
    {
        await logout.LogoutAsync(RefreshTokenCookie.Read(http.Request), http.User, cancellationToken);
        RefreshTokenCookie.Clear(http.Response);
        return TypedResults.NoContent();
    }

    /// <summary>Revokes every session of the caller, including the current one; 204 and the cookie cleared.</summary>
    private static async Task<IResult> LogoutAllAsync(
        HttpContext http,
        ICurrentParent current,
        SessionRevocation revocation,
        CancellationToken cancellationToken)
    {
        await revocation.RevokeAllSessionsAsync(current.UserId, SessionRevokedReasons.LogoutAll, AuditActorType.Parent, cancellationToken);
        RefreshTokenCookie.Clear(http.Response);
        return TypedResults.NoContent();
    }
}
