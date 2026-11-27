using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Test-only <c>GET /__test/mfa-probe</c> (ADR-0003). It carries no authorization metadata, so it inherits the
/// fallback policy (<c>ParentMfa</c>) and stands in for real ParentMfa endpoints until they exist. It is mapped
/// in its own <c>MapWhen</c> branch so it never shadows application routes, but <c>UseEndpoints</c> still
/// registers it with the shared routing options, so it DOES appear in the host's EndpointDataSource; the
/// endpoint-enumeration test excludes it by route. It echoes the raw claim values so tests can check that
/// inbound claim names are not remapped.
/// </summary>
public sealed class MfaProbeStartupFilter : IStartupFilter
{
    public const string Route = "/__test/mfa-probe";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.MapWhen(context => context.Request.Path.Equals(Route, StringComparison.OrdinalIgnoreCase), branch =>
        {
            branch.UseRouting();
            branch.UseAuthentication();
            branch.UseAuthorization();
            branch.UseEndpoints(endpoints => endpoints.MapGet(Route, (ClaimsPrincipal user) => Results.Ok(new
            {
                sub = user.FindFirst("sub")?.Value,
                sid = user.FindFirst("sid")?.Value,
                fid = user.FindFirst("fid")?.Value,
                familyRole = user.FindFirst("family_role")?.Value,
                amr = user.FindAll("amr").Select(c => c.Value).ToArray(),
                claimTypes = user.Claims.Select(c => c.Type).Distinct().ToArray(),
            })));
        });
        next(app);
    };
}
