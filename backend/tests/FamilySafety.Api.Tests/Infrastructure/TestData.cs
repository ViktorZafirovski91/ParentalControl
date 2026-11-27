using System.Net.Http.Json;
using System.Text.Json;

namespace FamilySafety.Api.Tests.Infrastructure;

public static class TestData
{
    public const string RegisterRoute = "/api/auth/register";

    /// <summary>Unique per call so tests never depend on table contents (ADR-0003). Reserved .test TLD.</summary>
    public static string UniqueEmail() => $"parent.{Guid.NewGuid():N}@example.test";

    /// <summary>A long passphrase that is not on the blocklist and does not contain any generated email local part.</summary>
    public static string StrongPassword() => $"Tidy-Kettle-{Guid.NewGuid():N}";

    public static Task<HttpResponseMessage> RegisterAsync(this HttpClient client, string? email, string? password) =>
        client.PostAsJsonAsync(RegisterRoute, new { email, password });

    public static async Task<JsonElement> ReadJsonAsync(this HttpResponseMessage response)
    {
        await using var stream = await response.Content.ReadAsStreamAsync();
        using var document = await JsonDocument.ParseAsync(stream);
        return document.RootElement.Clone();
    }
}
