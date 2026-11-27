using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;

namespace FamilySafety.Api.Infrastructure.Http;

public static class RequestBodyLimitMiddleware
{
    /// <summary>
    /// Caps request bodies under <paramref name="pathPrefix"/> at <paramref name="maxBytes"/> and answers larger
    /// ones with 413 <c>payload_too_large</c> before any JSON is parsed or any input is echoed. A declared
    /// <c>Content-Length</c> over the cap is rejected without reading; bodies of unknown length (chunked) are
    /// read into a bounded buffer and rejected as soon as they exceed it. Enforced here rather than through
    /// Kestrel's <c>MaxRequestBodySize</c> so the behaviour and the problem response are identical in every
    /// server (including TestServer) and always use the API error model.
    /// Register after the rate limiter, so oversized requests still consume the client's budget.
    /// </summary>
    public static IApplicationBuilder UseRequestBodyLimitFor(this IApplicationBuilder app, PathString pathPrefix, int maxBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        return app.Use(async (context, next) =>
        {
            if (!context.Request.Path.StartsWithSegments(pathPrefix, StringComparison.OrdinalIgnoreCase)
                || context.Features.Get<IHttpRequestBodyDetectionFeature>() is { CanHaveBody: false })
            {
                await next(context);
                return;
            }

            if (context.Request.ContentLength > maxBytes)
            {
                await RejectAsync(context);
                return;
            }

            var buffered = await ReadBoundedAsync(context.Request.Body, maxBytes, context.RequestAborted);
            if (buffered is null)
            {
                await RejectAsync(context);
                return;
            }

            context.Response.RegisterForDispose(buffered);
            context.Request.Body = buffered;
            await next(context);
        });
    }

    /// <summary>Returns the body rewound in memory, or null as soon as it exceeds <paramref name="maxBytes"/>.</summary>
    private static async Task<MemoryStream?> ReadBoundedAsync(Stream body, int maxBytes, CancellationToken cancellationToken)
    {
        var buffered = new MemoryStream();
        var chunk = new byte[Math.Min(maxBytes + 1, 4096)];
        int read;
        while ((read = await body.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffered.Length + read > maxBytes)
            {
                await buffered.DisposeAsync();
                return null;
            }

            buffered.Write(chunk, 0, read);
        }

        buffered.Position = 0;
        return buffered;
    }

    private static async Task RejectAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status413PayloadTooLarge,
            Title = "The request body is too large.",
        };
        problem.Extensions[ApiProblem.CodeExtension] = ProblemCodes.PayloadTooLarge;

        var writer = context.RequestServices.GetRequiredService<IProblemDetailsService>();
        await writer.WriteAsync(new ProblemDetailsContext { HttpContext = context, ProblemDetails = problem });
    }
}
