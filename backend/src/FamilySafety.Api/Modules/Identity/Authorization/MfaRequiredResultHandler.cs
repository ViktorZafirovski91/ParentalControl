using FamilySafety.Api.Modules.Identity.Endpoints;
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
            // One source of truth for the body: the same problem the endpoints return for checks on the reloaded account.
            await AuthProblems.MfaRequired().ExecuteAsync(context);
            return;
        }

        await _default.HandleAsync(next, context, policy, authorizeResult);
    }
}
