using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.RateLimiting;
using FamilySafety.Api.Modules.Identity.Registration;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

public sealed record RegisterRequest(string? Email, string? Password);

public static class AuthEndpoints
{
    public const string RoutePrefix = "/api/auth";

    /// <summary>Target of the <c>Location</c> header after registration (ADR-0001). The endpoint itself arrives with token issuance.</summary>
    public const string MeRoute = "/api/me";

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
            .WithName("RegisterParent");

        return app;
    }

    /// <remarks>
    /// Interim contract until token issuance: 201 with <c>Location: /api/me</c> and no body. The ADR-0001
    /// <c>AuthenticatedResponse</c> body and refresh cookie are added by the token-issuance slice.
    /// </remarks>
    private static async Task<IResult> RegisterAsync(
        RegisterRequest? request,
        ParentRegistration registration,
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
        return outcome switch
        {
            RegistrationOutcome.Registered => TypedResults.Created(MeRoute),
            RegistrationOutcome.EmailAlreadyRegistered => ApiProblem.Create(
                StatusCodes.Status409Conflict,
                ProblemCodes.EmailAlreadyRegistered,
                "An account with this email address already exists."),
            RegistrationOutcome.Invalid invalid => ApiProblem.Validation(invalid.Errors),
            _ => throw new InvalidOperationException($"Unhandled registration outcome {outcome.GetType().Name}."),
        };
    }
}
