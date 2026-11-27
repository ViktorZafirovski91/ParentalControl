using System.Net;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>QA probes on token validation beyond JwtValidationTests: skew boundary, kid and amr variants.</summary>
public sealed class S4QaJwtProbeTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private const string Probe = MfaProbeStartupFilter.Route;

    private async Task<HttpResponseMessage> SendAsync(TokenForge forge) =>
        await factory.CreateApiClient().GetWithBearerAsync(Probe, forge.Create());

    public static TheoryData<string, TokenForge> BareUnauthorized() => new()
    {
        { "expired 31 s ago", new TokenForge { IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-11), Expires = DateTimeOffset.UtcNow.AddSeconds(-31) } },
        { "kid upper-cased", new TokenForge { KeyId = TestSigningKeys.PrimaryKeyId.ToUpperInvariant() } },
        { "kid with trailing space", new TokenForge { KeyId = TestSigningKeys.PrimaryKeyId + " " } },
        { "empty kid", new TokenForge { KeyId = "" } },
        { "kid unknown", new TokenForge { KeyId = "other" } },
        { "iss with trailing slash", new TokenForge { Issuer = TestSigningKeys.Issuer + "/" } },
        { "aud upper-cased", new TokenForge { Audience = TestSigningKeys.Audience.ToUpperInvariant() } },
        { "family_role Owner (case)", new TokenForge { FamilyRole = "Owner" } },
        { "family_role empty", new TokenForge { FamilyRole = "" } },
        { "HS384 with the right key", new TokenForge { Algorithm = "HS384" } },
        { "HS512 with the right key", new TokenForge { Algorithm = "HS512" } },
        { "alg none", new TokenForge { Algorithm = "none" } },
    };

    [Theory]
    [MemberData(nameof(BareUnauthorized))]
    public async Task Invalid_tokens_are_a_bare_401(string because, TokenForge forge)
    {
        var response = await SendAsync(forge);

        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"{because}: got {(int)response.StatusCode}");
        Assert.Equal(0, response.Content.Headers.ContentLength ?? 0);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == "Bearer");
    }

    [Fact]
    public async Task Expiry_29_s_ago_is_inside_the_skew_and_accepted()
    {
        var response = await SendAsync(new TokenForge { IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-11), Expires = DateTimeOffset.UtcNow.AddSeconds(-25) });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("MFA")]
    [InlineData("mfa ")]
    [InlineData("otp")]
    [InlineData("totp")]
    public async Task Look_alike_amr_values_do_not_satisfy_mfa(string method)
    {
        var response = await SendAsync(new TokenForge { Amr = ["pwd", method] });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("mfa_required", (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Token_in_query_string_or_cookie_is_not_accepted()
    {
        var token = new TokenForge().Create();
        var client = factory.CreateApiClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync($"{Probe}?access_token={token}")).StatusCode);
        using var request = new HttpRequestMessage(HttpMethod.Get, Probe);
        request.Headers.Add("Cookie", $"access_token={token}");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Refresh_cookie_value_is_not_accepted_as_a_bearer()
    {
        var response = await factory.CreateApiClient().GetWithBearerAsync(Probe, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
