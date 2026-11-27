using System.Net.Http.Headers;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>S5 helpers: explicit cookie control (ADR-0003: replay and "no Set-Cookie" tests set the Cookie header).</summary>
public static class RefreshTestData
{
    public const string RefreshRoute = "/api/auth/token/refresh";
    public const string LogoutRoute = "/api/auth/logout";
    public const string LogoutAllRoute = "/api/auth/logout-all";

    /// <summary>
    /// Client that keeps no cookies but sends the CSRF header (inherited ConfigureClient). For CSRF-less requests
    /// use <see cref="ApiFactory.CreateClientWithoutCsrfHeader"/>, which also keeps no cookies.
    /// </summary>
    public static HttpClient CreateManualCookieClient(this WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });

    public static Task<HttpResponseMessage> PostWithCookieAsync(this HttpClient client, string route, string? refreshCookie, string? bearer = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, route);
        if (refreshCookie is not null)
        {
            request.Headers.Add("Cookie", $"{RefreshTokenCookie.Name}={refreshCookie}");
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        return client.SendAsync(request);
    }

    public static Task<HttpResponseMessage> RefreshAsync(this HttpClient client, string? refreshCookie) =>
        client.PostWithCookieAsync(RefreshRoute, refreshCookie);

    /// <summary>True when the response deletes the refresh cookie (expired Set-Cookie with the right path).</summary>
    public static bool ClearsRefreshCookie(this HttpResponseMessage response)
    {
        var header = response.RefreshCookieHeader();
        return header is not null
            && header.StartsWith(RefreshTokenCookie.Name + "=;", StringComparison.Ordinal)
            && header.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase)
            && header.Contains("path=/api/auth", StringComparison.OrdinalIgnoreCase)
            && header.Contains("secure", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Registers a parent and returns its email, password, access token, and refresh cookie value.</summary>
    public static async Task<(string Email, string Password, string AccessToken, string Cookie)> RegisterWithCookieAsync(this HttpClient client)
    {
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        var response = await client.RegisterAsync(email, password);
        response.EnsureSuccessStatusCode();
        var body = await response.ReadJsonAsync();
        return (email, password, body.GetProperty("accessToken").GetString()!, response.RefreshCookieValue());
    }

    public static Guid SessionIdOf(string accessToken) =>
        Guid.Parse(TokenForge.DecodeSegment(accessToken, 1).GetProperty("sid").GetString()!);

    public static async Task<AuthSession> SessionAsync(this WebApplicationFactory<Program> factory, Guid sessionId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Set<AuthSession>().AsNoTracking().SingleAsync(s => s.Id == sessionId);
    }
}
