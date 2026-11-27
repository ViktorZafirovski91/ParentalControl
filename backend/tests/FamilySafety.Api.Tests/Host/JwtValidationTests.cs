using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.Tokens;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// ADR-0001 H3: pinned access-token validation, against the test-only MFA probe endpoint (fallback policy), so
/// no database is needed. Each negative case changes exactly one aspect of an otherwise accepted token.
/// </summary>
public sealed class JwtValidationTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private readonly HttpClient _client = factory.CreateApiClient();

    private Task<HttpResponseMessage> ProbeAsync(string? token) => _client.GetWithBearerAsync(MfaProbeStartupFilter.Route, token);

    [Fact]
    public async Task A_correct_mfa_token_is_accepted_control_case()
    {
        Assert.Equal(HttpStatusCode.OK, (await ProbeAsync(new TokenForge().Create())).StatusCode);
    }

    public static TheoryData<string, TokenForge> RejectedTokens() => new()
    {
        { "alg none", new TokenForge { Algorithm = "none" } },
        { "alg none without kid", new TokenForge { Algorithm = "none", KeyId = null } },
        { "HS256 with a wrong key", new TokenForge { Secret = TestSigningKeys.OtherSecret } },
        { "HS512 with the right key", new TokenForge { Algorithm = SecurityAlgorithms.HmacSha512 } },
        { "HS384 with the right key", new TokenForge { Algorithm = SecurityAlgorithms.HmacSha384 } },
        { "wrong iss", new TokenForge { Issuer = "someone-else" } },
        { "wrong aud", new TokenForge { Audience = "another-api" } },
        { "expired beyond the 30 s skew", new TokenForge { IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-15), Expires = DateTimeOffset.UtcNow.AddSeconds(-45) } },
        { "missing exp", new TokenForge { Expires = null } },
        { "unknown kid", new TokenForge { KeyId = "not-configured" } },
        { "unknown kid signed with an unknown key", new TokenForge { KeyId = "attacker", Secret = TestSigningKeys.OtherSecret } },
        { "missing kid", new TokenForge { KeyId = null } },
        { "family_role missing", new TokenForge { FamilyRole = null } },
        { "family_role admin", new TokenForge { FamilyRole = "admin" } },
        { "family_role wrong case", new TokenForge { FamilyRole = "Owner" } },
    };

    [Theory]
    [MemberData(nameof(RejectedTokens))]
    public async Task Invalid_tokens_get_a_bare_401_with_www_authenticate(string because, TokenForge forge)
    {
        var response = await ProbeAsync(forge.Create());

        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"{because}: expected 401, got {(int)response.StatusCode}");
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == "Bearer");
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
    }

    [Fact]
    public async Task Missing_bearer_gets_a_bare_401()
    {
        var response = await ProbeAsync(null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == "Bearer");
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
    }

    [Fact]
    public async Task Expiry_within_the_30_s_skew_is_still_accepted()
    {
        var token = new TokenForge { IssuedAt = DateTimeOffset.UtcNow.AddMinutes(-10), Expires = DateTimeOffset.UtcNow.AddSeconds(-10) }.Create();

        Assert.Equal(HttpStatusCode.OK, (await ProbeAsync(token)).StatusCode);
    }

    [Fact]
    public async Task Inbound_claim_names_are_not_remapped()
    {
        var forge = new TokenForge();

        var body = await (await ProbeAsync(forge.Create())).ReadJsonAsync();

        Assert.Equal(forge.UserId.ToString(), body.GetProperty("sub").GetString());
        Assert.Equal(forge.SessionId.ToString(), body.GetProperty("sid").GetString());
        Assert.Equal(forge.FamilyId.ToString(), body.GetProperty("fid").GetString());
        Assert.Equal("owner", body.GetProperty("familyRole").GetString());
        var types = body.GetProperty("claimTypes").EnumerateArray().Select(t => t.GetString()).ToArray();
        Assert.DoesNotContain(types, t => t!.StartsWith("http://schemas.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pwd_only_token_gets_403_mfa_required_on_a_parent_mfa_endpoint()
    {
        var response = await ProbeAsync(new TokenForge { Amr = ["pwd"] }.Create());

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.MfaRequired, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.MfaRequired, problem.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
    }

    [Fact]
    public async Task Token_missing_a_parent_claim_is_a_generic_403_not_mfa_required()
    {
        // Valid signature, pwd-only, and no sid: MFA is not the only failed requirement, so this is not "enroll MFA".
        var forge = new TokenForge { Amr = ["pwd"] };
        var header = TokenForge.DecodeSegment(forge.Create(), 0);
        Assert.Equal(TestSigningKeys.PrimaryKeyId, header.GetProperty("kid").GetString());
        var claims = forge.Claims();
        claims.Remove("sid");
        var token = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }
            .CreateToken(new SecurityTokenDescriptor
            {
                Claims = claims,
                SigningCredentials = new SigningCredentials(
                    new SymmetricSecurityKey(Convert.FromBase64String(TestSigningKeys.PrimarySecret)) { KeyId = TestSigningKeys.PrimaryKeyId },
                    SecurityAlgorithms.HmacSha256),
            });

        var response = await ProbeAsync(token);

        // The probe branch has no status-code-pages middleware, so the default forbid is a bare 403.
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(ProblemCodes.MfaRequired, await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    /// <summary>
    /// ADR-0001/0003 verification item: JwtBearer does NOT honour the injected TimeProvider for lifetime
    /// validation (TokenValidationParameters.TimeProvider is internal in IdentityModel 8.19), so expiry tests use
    /// pre-dated tokens. If this test starts failing, the handler began honouring TimeProvider: update the ADR
    /// note and switch the expiry tests to FakeTimeProvider.
    /// </summary>
    [Fact]
    public async Task Lifetime_validation_uses_the_system_clock_not_the_injected_time_provider()
    {
        var future = new FakeTimeProvider(DateTimeOffset.UtcNow.AddHours(2));
        await using var shifted = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(future)));
        var client = shifted.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });

        // Valid now by the system clock, expired by two hours on the fake clock.
        var response = await client.GetWithBearerAsync(MfaProbeStartupFilter.Route, new TokenForge().Create());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
