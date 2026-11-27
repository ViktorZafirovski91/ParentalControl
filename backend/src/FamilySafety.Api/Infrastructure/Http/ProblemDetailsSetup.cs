using System.Diagnostics;

namespace FamilySafety.Api.Infrastructure.Http;

public static class ProblemDetailsSetup
{
    /// <summary>
    /// Registers ProblemDetails so that every problem response, including framework-generated ones
    /// (404, binding failures, unhandled exceptions, rate-limit rejections), carries <c>code</c>,
    /// <c>traceId</c>, and a <c>type</c> of the form <see cref="ApiProblem.TypeBaseUri"/>&lt;code&gt;.
    /// </summary>
    public static IServiceCollection AddApiProblemDetails(this IServiceCollection services)
    {
        services.AddProblemDetails(options => options.CustomizeProblemDetails = context =>
        {
            var problem = context.ProblemDetails;
            if (!problem.Extensions.TryGetValue(ApiProblem.CodeExtension, out var code) || code is not string)
            {
                code = ProblemCodes.ForStatus(problem.Status ?? context.HttpContext.Response.StatusCode);
                problem.Extensions[ApiProblem.CodeExtension] = code;
            }

            problem.Type = ApiProblem.TypeFor((string)code!);
            problem.Extensions[ApiProblem.TraceIdExtension] =
                Activity.Current?.Id ?? context.HttpContext.TraceIdentifier;
        });
        return services;
    }
}
