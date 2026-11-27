using FamilySafety.Api.Infrastructure.Http;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;

namespace FamilySafety.Api.Modules.Identity.Authorization;

/// <summary>
/// Turns "authenticated parent whose only missing requirement is MFA" into 403 <c>mfa_required</c>, so the
/// dashboard can route to enrollment (ADR-0001/0002). Every other outcome uses the default behaviour.
/// </summary>
internal sealed class MfaRequiredResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Forbidden
            && authorizeResult.AuthorizationFailure is { FailCalled: false } failure
            && failure.FailedRequirements.Any()
            && failure.FailedRequirements.All(r => r is MfaSatisfiedRequirement))
        {
            var result = ApiProblem.Create(
                StatusCodes.Status403Forbidden,
                ProblemCodes.MfaRequired,
                "Multi-factor authentication is required. Complete MFA enrollment or sign-in first.");
            await result.ExecuteAsync(context);
            return;
        }

        await _default.HandleAsync(next, context, policy, authorizeResult);
    }
}
