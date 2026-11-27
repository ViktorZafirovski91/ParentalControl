using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// TestServer has no real connection, so <c>Connection.RemoteIpAddress</c> is null for every request. This
/// startup filter (test host only) runs first in the pipeline and sets it from <see cref="HeaderName"/>, so
/// tests can act as distinct clients. It exists only in the test project; the API never trusts such a header.
/// </summary>
public sealed class TestRemoteIpStartupFilter : IStartupFilter
{
    public const string HeaderName = "X-Test-Remote-Ip";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((context, nextMiddleware) =>
        {
            if (context.Request.Headers.TryGetValue(HeaderName, out var value))
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse(value.ToString());
                context.Request.Headers.Remove(HeaderName);
            }

            return nextMiddleware(context);
        });
        next(app);
    };
}

public static class TestRemoteIpExtensions
{
    /// <summary>POSTs a registration as if it came from <paramref name="remoteIp"/>.</summary>
    public static Task<HttpResponseMessage> RegisterFromAsync(this HttpClient client, string remoteIp, string? email, string? password)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, TestData.RegisterRoute)
        {
            Content = System.Net.Http.Json.JsonContent.Create(new { email, password }),
        };
        request.Headers.Add(TestRemoteIpStartupFilter.HeaderName, remoteIp);
        return client.SendAsync(request);
    }
}
