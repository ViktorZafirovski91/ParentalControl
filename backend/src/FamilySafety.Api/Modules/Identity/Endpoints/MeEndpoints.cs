using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

public static class MeEndpoints
{
    public const string Route = "/api/me";

    public static IEndpointRouteBuilder MapMeEndpoints(this IEndpointRouteBuilder app)
    {
        // On the ADR-0002 pre-enrollment allow-list: a pwd-only token may read it, so the dashboard can see
        // mfaEnrollmentRequired and route to enrollment.
        app.MapGet(Route, GetMeAsync)
            .RequireAuthorization(AuthPolicies.Parent)
            .WithName("GetCurrentParent");
        return app;
    }

    /// <summary>Current state from the database (not from the 10-minute token snapshot).</summary>
    private static async Task<IResult> GetMeAsync(ICurrentParent current, AppDbContext db, CancellationToken cancellationToken)
    {
        var userId = current.UserId;
        var user = await db.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => new { u.Id, u.Email, u.TwoFactorEnabled, u.TotpEnabledAt })
            .SingleOrDefaultAsync(cancellationToken);
        var membership = await db.Set<FamilyMembership>().AsNoTracking()
            .SingleOrDefaultAsync(m => m.UserId == userId, cancellationToken);

        // A token can outlive its account or membership by up to one access-token lifetime.
        if (user?.Email is null || membership is null)
        {
            return ApiProblem.Create(
                StatusCodes.Status401Unauthorized,
                ProblemCodes.SessionExpired,
                "The session is no longer valid. Sign in again.");
        }

        var recoveryCodesRemaining = await db.Set<RecoveryCode>()
            .CountAsync(c => c.UserId == userId && c.UsedAt == null, cancellationToken);

        return TypedResults.Ok(new MeResponse(
            user.Id,
            user.Email,
            new MeFamily(membership.FamilyId, FamilyRoleClaim.ToClaimValue(membership.Role)),
            new MeMfa(user.TwoFactorEnabled, user.TotpEnabledAt, recoveryCodesRemaining),
            MfaEnrollmentRequired: !user.TwoFactorEnabled));
    }
}
