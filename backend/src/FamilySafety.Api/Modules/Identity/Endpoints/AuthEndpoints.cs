using System.Globalization;
using FamilySafety.Api.Infrastructure.Http;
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

        return app;
    }

    /// <summary>201, <c>Location: /api/me</c>, <c>AuthenticatedResponse</c> and the pre-enrollment refresh cookie.</summary>
    private static async Task<IResult> RegisterAsync(
        RegisterRequest? request,
        ParentRegistration registration,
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
}
