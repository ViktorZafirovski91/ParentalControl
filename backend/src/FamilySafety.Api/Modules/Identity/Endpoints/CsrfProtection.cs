using FamilySafety.Api.Infrastructure.Http;

namespace FamilySafety.Api.Modules.Identity.Endpoints;

/// <summary>Endpoint metadata marking a cookie-setting or cookie-reading endpoint as CSRF-protected.</summary>
public sealed class CsrfHeaderRequiredMetadata;

/// <summary>
/// ADR-0001 M4: every cookie-setting or cookie-reading endpoint requires <c>X-Requested-With: fs-dashboard</c>
/// (exact, single value). The custom header forces a CORS preflight, so a cross-site page cannot send it. The
/// filter runs before the handler, so a rejected request changes no state and sets no cookie. Ordering with
/// the host middleware: rate limit, then the 8 KB body cap (413), then this check (403).
/// </summary>
public static class CsrfProtection
{
    public const string HeaderName = "X-Requested-With";
    public const string HeaderValue = "fs-dashboard";

    public static RouteHandlerBuilder RequireCsrfHeader(this RouteHandlerBuilder builder) =>
        builder
            .WithMetadata(new CsrfHeaderRequiredMetadata())
            .AddEndpointFilter(async (context, next) =>
            {
                var values = context.HttpContext.Request.Headers[HeaderName];
                if (values.Count != 1 || !string.Equals(values[0], HeaderValue, StringComparison.Ordinal))
                {
                    return ApiProblem.Create(
                        StatusCodes.Status403Forbidden,
                        ProblemCodes.CsrfHeaderMissing,
                        "The request is missing the required anti-forgery header.");
                }

                return await next(context);
            });
}
