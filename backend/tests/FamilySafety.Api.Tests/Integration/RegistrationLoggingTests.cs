using System.Net;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// ADR-0001 logging rules: no password or email may appear anywhere in the log stream (Debug level and above,
/// all categories, including EF Core and ASP.NET Core), across success and failure paths.
/// </summary>
[Collection(PostgresCollection.Name)]
public class RegistrationLoggingTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Registration_flows_never_log_passwords_or_emails()
    {
        await using var factory = postgres.CreateFactory(new Dictionary<string, string?>());
        var client = factory.CreateApiClient();
        var email = TestData.UniqueEmail();
        var password = TestData.StrongPassword();
        var secondPassword = TestData.StrongPassword();
        var weakPasswordEmail = TestData.UniqueEmail();
        const string weakPassword = "q1w2e3r4t5y6";

        Assert.Equal(HttpStatusCode.Created, (await client.RegisterAsync(email, password)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.RegisterAsync(email, secondPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterAsync(weakPasswordEmail, weakPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.RegisterAsync("broken@", password)).StatusCode);

        // Unique-index path: EF logs the failed command and the PostgresException, whose detail could name the key value.
        await using var raceFactory = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.RemoveAll<IUserValidator<ParentUser>>()));
        var raceClient = raceFactory.CreateClient();
        var raceEmail = TestData.UniqueEmail();
        Assert.Equal(HttpStatusCode.Created, (await raceClient.RegisterAsync(raceEmail, password)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await raceClient.RegisterAsync(raceEmail, secondPassword)).StatusCode);

        var logs = factory.Logs.AllText();
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1001); // the capture really saw the flow
        Assert.Contains(factory.Logs.Records, r => r.EventId.Id == 1004); // ... including the unique-violation path

        foreach (var secret in new[] { password, secondPassword, weakPassword })
        {
            Assert.DoesNotContain(secret, logs, StringComparison.Ordinal);
        }

        foreach (var address in new[] { email, weakPasswordEmail, raceEmail, "broken@" })
        {
            Assert.DoesNotContain(address, logs, StringComparison.OrdinalIgnoreCase);
            // The unique part of a generated local part must not leak either (for example via a normalized form).
            if (address.IndexOf('@') > 0)
            {
                Assert.DoesNotContain(address[..address.IndexOf('@')], logs, StringComparison.OrdinalIgnoreCase);
            }
        }
    }
}
