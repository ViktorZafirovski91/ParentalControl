using Microsoft.Net.Http.Headers;

namespace FamilySafety.Api.Infrastructure.Http;

public static class NoStoreMiddleware
{
    /// <summary>
    /// Sets <c>Cache-Control: no-store</c> on every response under <paramref name="pathPrefix"/>, including
    /// error and rate-limit responses that never reach an endpoint (ADR-0001: all <c>/api/auth/*</c> responses).
    /// Register before the exception handler and rate limiter so it covers their responses too.
    /// </summary>
    public static IApplicationBuilder UseNoStoreFor(this IApplicationBuilder app, PathString pathPrefix) =>
        app.Use((context, next) =>
        {
            if (context.Request.Path.StartsWithSegments(pathPrefix, StringComparison.OrdinalIgnoreCase))
            {
                context.Response.OnStarting(() =>
                {
                    context.Response.Headers[HeaderNames.CacheControl] = "no-store";
                    return Task.CompletedTask;
                });
            }

            return next(context);
        });
}
