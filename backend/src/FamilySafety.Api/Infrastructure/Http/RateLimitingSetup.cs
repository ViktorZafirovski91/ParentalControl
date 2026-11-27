using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;
using FamilySafety.Api.Infrastructure.Network;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace FamilySafety.Api.Infrastructure.Http;

public static class RateLimitingSetup
{
    /// <summary>
    /// Registers the rate limiter with the shared rejection behaviour (429 <c>rate_limited</c> problem plus
    /// <c>Retry-After</c>). Modules add their named policies with <c>Configure&lt;RateLimiterOptions&gt;</c>.
    /// </summary>
    public static IServiceCollection AddApiRateLimiting(this IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, cancellationToken) =>
            {
                var http = context.HttpContext;
                var hasRetryAfter = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter);
                if (!hasRetryAfter && http.Items[RetryAfterFallbackKey] is TimeSpan fallback)
                {
                    retryAfter = fallback;
                    hasRetryAfter = true;
                }

                if (hasRetryAfter)
                {
                    http.Response.Headers.RetryAfter =
                        Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
                }

                var problem = new ProblemDetails
                {
                    Status = StatusCodes.Status429TooManyRequests,
                    Title = "Too many requests. Try again later.",
                };
                problem.Extensions[ApiProblem.CodeExtension] = ProblemCodes.RateLimited;

                var writer = http.RequestServices.GetRequiredService<IProblemDetailsService>();
                await writer.WriteAsync(new ProblemDetailsContext { HttpContext = http, ProblemDetails = problem });
            };
        });
        return services;
    }

    public const string UnknownClientKey = "unknown-client";

    private static readonly object RetryAfterFallbackKey = new();

    /// <summary>
    /// Limiters whose leases carry no RetryAfter metadata (the sliding window) record a conservative wait here
    /// from their partition factory, so every 429 still sends <c>Retry-After</c> (ADR-0001 error model).
    /// </summary>
    public static void SetRetryAfterFallback(HttpContext http, TimeSpan retryAfter) => http.Items[RetryAfterFallbackKey] = retryAfter;

    /// <summary>
    /// Partition key for per-client limits, from the single client-address resolver (<see cref="ClientAddress"/>,
    /// ADR-0001 M1): the socket peer, or the address reported by a trusted proxy when
    /// <c>Network:ForwardedHeaders:Mode</c> is <c>TrustedProxies</c>. The key stays in memory and is never logged.
    /// </summary>
    public static string ClientPartitionKey(HttpContext http) => ClientPartitionKey(ClientAddress.Resolve(http));

    /// <summary>
    /// IPv4 addresses (including IPv4-mapped IPv6, as seen on dual-stack sockets) key on the full address.
    /// IPv6 addresses key on their /64 prefix: a single subscriber is normally given at least a /64 and can
    /// rotate through its 2^64 addresses at will, so a per-address key would not limit them at all.
    /// </summary>
    public static string ClientPartitionKey(IPAddress? address)
    {
        address = ClientAddress.Normalize(address);
        if (address is null)
        {
            return UnknownClientKey;
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        bytes[8..].Clear(); // keep the /64 network prefix; the new address also drops any scope id
        return new IPAddress(bytes) + "/64";
    }
}
