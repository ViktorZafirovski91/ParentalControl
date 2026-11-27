using System.Net;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// ADR-0001 logging rules for the S4 flows (register, pre-enrollment login, MFA-user login, failures, lockout,
/// /api/me, rejected bearer): no password, email, access/refresh/MFA token, or IP appears in any log record.
/// The full register-enroll-login-MFA-refresh run is S8.
/// </summary>
[Collection(PostgresCollection.Name)]
public class LoginLoggingTests(PostgresFixture postgres)
{
    [Fact]
    public async Task S4_auth_flows_never_log_secrets_emails_or_ips()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>());
        var client = factory.CreateApiClient();
        const string ip = "203.0.113.177";
        client.DefaultRequestHeaders.Add(TestRemoteIpStartupFilter.HeaderName, ip);
        var secrets = new List<string>();

        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        var register = await client.RegisterAsync(email, password);
        Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        var registerBody = await register.ReadJsonAsync();
        secrets.Add(registerBody.GetProperty("accessToken").GetString()!);
        secrets.Add(register.RefreshCookieValue());

        var login = await client.LoginAsync(email, password);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var accessToken = (await login.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        secrets.Add(accessToken);
        secrets.Add(login.RefreshCookieValue());

        Assert.Equal(HttpStatusCode.OK, (await client.GetWithBearerAsync(TestData.MeRoute, accessToken)).StatusCode);
        var forged = new TokenForge { Secret = TestSigningKeys.OtherSecret }.Create();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetWithBearerAsync(TestData.MeRoute, forged)).StatusCode);
        secrets.Add(forged);

        var unknownEmail = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(unknownEmail, password)).StatusCode);
        const string wrongPassword = "Wrong-password-zz9-1234";
        for (var i = 0; i < 10; i++)
        {
            await client.LoginAsync(email, wrongPassword);
        }

        Assert.Equal((HttpStatusCode)423, (await client.LoginAsync(email, password)).StatusCode);

        var mfaEmail = TestData.UniqueEmail();
        var mfaPassword = TestData.StrongPassword();
        Assert.Equal(HttpStatusCode.Created, (await client.RegisterAsync(mfaEmail, mfaPassword)).StatusCode);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ParentUser>>();
            var user = (await users.FindByEmailAsync(mfaEmail))!;
            user.TwoFactorEnabled = true;
            await users.UpdateAsync(user);
        }

        var mfa = await client.LoginAsync(mfaEmail, mfaPassword);
        Assert.Equal(HttpStatusCode.OK, mfa.StatusCode);
        secrets.Add((await mfa.ReadJsonAsync()).GetProperty("mfaToken").GetString()!);

        var logs = factory.Logs.AllText();
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1010); // the capture saw the login
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1012); // ... and the lockout
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1013); // ... and the MFA challenge

        foreach (var secret in secrets.Concat([password, wrongPassword, mfaPassword]))
        {
            Assert.DoesNotContain(secret, logs, StringComparison.Ordinal);
            // The signature segment alone would still let a reader confirm or replay the token.
            if (secret.Count(c => c == '.') == 2)
            {
                Assert.DoesNotContain(secret.Split('.')[2], logs, StringComparison.Ordinal);
            }
        }

        foreach (var address in new[] { email, unknownEmail, mfaEmail })
        {
            Assert.DoesNotContain(address, logs, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(address[..address.IndexOf('@')], logs, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain(ip, logs, StringComparison.Ordinal);
    }
}
