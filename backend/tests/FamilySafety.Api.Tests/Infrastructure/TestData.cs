using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using FamilySafety.Api.Modules.Identity.Sessions;

namespace FamilySafety.Api.Tests.Infrastructure;

public static class TestData
{
    public const string RegisterRoute = "/api/auth/register";
    public const string LoginRoute = "/api/auth/login";
    public const string MeRoute = "/api/me";

    /// <summary>Unique per call so tests never depend on table contents (ADR-0003). Reserved .test TLD.</summary>
    public static string UniqueEmail() => $"parent.{Guid.NewGuid():N}@example.test";

    /// <summary>A long passphrase that is not on the blocklist and does not contain any generated email local part.</summary>
    public static string StrongPassword() => $"Tidy-Kettle-{Guid.NewGuid():N}";

    /// <summary>
    /// https client for a derived host (<c>WithWebHostBuilder</c>); the CSRF header comes from
    /// <see cref="ApiFactory"/>'s ConfigureClient, which derived factories inherit.
    /// </summary>
    public static HttpClient CreateApiClient(this Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
        });

    public static Task<HttpResponseMessage> RegisterAsync(this HttpClient client, string? email, string? password) =>
        client.PostAsJsonAsync(RegisterRoute, new { email, password });

    public static Task<HttpResponseMessage> LoginAsync(this HttpClient client, string? email, string? password) =>
        client.PostAsJsonAsync(LoginRoute, new { email, password });

    /// <summary>Registers a fresh parent and returns its credentials and the issued access token.</summary>
    public static async Task<(string Email, string Password, string AccessToken)> RegisterParentAsync(this HttpClient client)
    {
        var email = UniqueEmail();
        var password = StrongPassword();
        var response = await client.RegisterAsync(email, password);
        response.EnsureSuccessStatusCode();
        var body = await response.ReadJsonAsync();
        return (email, password, body.GetProperty("accessToken").GetString()!);
    }

    public static Task<HttpResponseMessage> GetWithBearerAsync(this HttpClient client, string route, string? token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, route);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return client.SendAsync(request);
    }

    public static async Task<JsonElement> ReadJsonAsync(this HttpResponseMessage response)
    {
        await using var stream = await response.Content.ReadAsStreamAsync();
        using var document = await JsonDocument.ParseAsync(stream);
        return document.RootElement.Clone();
    }

    /// <summary>The raw <c>Set-Cookie</c> header for the refresh cookie, or null.</summary>
    public static string? RefreshCookieHeader(this HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.SingleOrDefault(v => v.StartsWith(RefreshTokenCookie.Name + "=", StringComparison.Ordinal))
            : null;

    /// <summary>The refresh token value from the <c>Set-Cookie</c> header.</summary>
    public static string RefreshCookieValue(this HttpResponseMessage response)
    {
        var header = response.RefreshCookieHeader() ?? throw new InvalidOperationException("No refresh cookie was set.");
        return header[(RefreshTokenCookie.Name.Length + 1)..header.IndexOf(';', StringComparison.Ordinal)];
    }
}
