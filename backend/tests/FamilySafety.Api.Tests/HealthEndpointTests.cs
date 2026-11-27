using System.Net;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests;

/// <summary>Uses the Testing-environment host, so appsettings.Development.json is never loaded (ADR-0003).</summary>
public class HealthEndpointTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    [Fact]
    public async Task Health_returns_ok_without_authentication_or_database()
    {
        var client = factory.CreateApiClient();

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
