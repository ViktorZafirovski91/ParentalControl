using System.Net;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>ADR-0001 logging rules for S5: no refresh cookie, access token, email, or IP in any log record.</summary>
[Collection(PostgresCollection.Name)]
public class RefreshLoggingTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Refresh_and_logout_flows_never_log_tokens_emails_or_ips()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>());
        var client = factory.CreateManualCookieClient();
        const string ip = "203.0.113.188";
        client.DefaultRequestHeaders.Add(TestRemoteIpStartupFilter.HeaderName, ip);
        var secrets = new List<string>();

        var (email, _, accessToken, cookieA) = await client.RegisterWithCookieAsync();
        secrets.AddRange([accessToken, cookieA]);

        var refreshed = await client.RefreshAsync(cookieA);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        var cookieB = refreshed.RefreshCookieValue();
        secrets.AddRange([cookieB, (await refreshed.ReadJsonAsync()).GetProperty("accessToken").GetString()!]);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync(cookieA)).StatusCode); // superseded
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.RefreshAsync("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutRoute, cookieB)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostWithCookieAsync(RefreshTestData.LogoutAllRoute, null, accessToken)).StatusCode);

        var logs = factory.Logs.AllText();
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1022); // refresh seen
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1023); // rejection seen
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1020); // revocation seen
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, logs, StringComparison.Ordinal);
        }

        Assert.DoesNotContain(email, logs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(ip, logs, StringComparison.Ordinal);
        Assert.DoesNotContain("__Secure-fs_rt=", logs, StringComparison.Ordinal);
    }
}
