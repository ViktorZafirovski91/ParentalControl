using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Modules.Identity.Tokens;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>JWT claim composition, the family_role mapping, ICurrentParent fail-closed rules, and opaque tokens.</summary>
public class TokenAndClaimTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 27, 9, 30, 15, 500, TimeSpan.Zero);

    private static AccessTokenIssuer Issuer(TimeProvider? time = null)
    {
        var options = Microsoft.Extensions.Options.Options.Create(new AuthOptions
        {
            Jwt = new JwtOptions
            {
                Issuer = TestSigningKeys.Issuer,
                Audience = TestSigningKeys.Audience,
                SigningKeys =
                [
                    new SigningKeyOptions { KeyId = "old", Secret = TestSigningKeys.OtherSecret, Active = false },
                    new SigningKeyOptions { KeyId = TestSigningKeys.PrimaryKeyId, Secret = TestSigningKeys.PrimarySecret, Active = true },
                ],
            },
        });
        return new AccessTokenIssuer(options, new SigningKeyRing(options), time ?? new FakeTimeProvider(Now));
    }

    private static AuthSession Session(DateTimeOffset? mfaSatisfiedAt = null) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = Guid.CreateVersion7(),
        FamilyId = Guid.CreateVersion7(),
        CreatedAt = Now.AddMinutes(-1),
        AuthenticatedAt = Now.AddMinutes(-1),
        MfaSatisfiedAt = mfaSatisfiedAt,
    };

    [Fact]
    public void Access_token_carries_exactly_the_adr_claims_with_kid_of_the_active_key()
    {
        var session = Session();

        var issued = Issuer().Issue(session, FamilyRole.Owner);

        var header = TokenForge.DecodeSegment(issued.Token, 0);
        Assert.Equal("HS256", header.GetProperty("alg").GetString());
        Assert.Equal(TestSigningKeys.PrimaryKeyId, header.GetProperty("kid").GetString());

        var payload = TokenForge.DecodeSegment(issued.Token, 1);
        var names = payload.EnumerateObject().Select(p => p.Name).Order().ToArray();
        Assert.Equal(new[] { "amr", "aud", "auth_time", "exp", "family_role", "fid", "iat", "iss", "jti", "sid", "sub" }, names);
        Assert.Equal(session.UserId.ToString(), payload.GetProperty("sub").GetString());
        Assert.Equal(session.Id.ToString(), payload.GetProperty("sid").GetString());
        Assert.Equal(session.FamilyId.ToString(), payload.GetProperty("fid").GetString());
        Assert.Equal("owner", payload.GetProperty("family_role").GetString());
        Assert.Equal(new[] { "pwd" }, payload.GetProperty("amr").EnumerateArray().Select(a => a.GetString()).ToArray());
        Assert.Equal(session.AuthenticatedAt.ToUnixTimeSeconds(), payload.GetProperty("auth_time").GetInt64());
        Assert.Equal(TestSigningKeys.Issuer, payload.GetProperty("iss").GetString());
        Assert.Equal(TestSigningKeys.Audience, payload.GetProperty("aud").GetString());
    }

    [Fact]
    public void Lifetime_comes_from_the_injected_clock_with_second_precision()
    {
        var issued = Issuer().Issue(Session(), FamilyRole.Owner);

        var payload = TokenForge.DecodeSegment(issued.Token, 1);
        var expectedIat = Now.ToUnixTimeSeconds();
        Assert.Equal(expectedIat, payload.GetProperty("iat").GetInt64());
        Assert.Equal(expectedIat + 600, payload.GetProperty("exp").GetInt64());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(expectedIat + 600), issued.ExpiresAt);
        Assert.Equal(TimeSpan.FromMinutes(10), issued.Lifetime);
    }

    [Fact]
    public void Mfa_satisfied_session_gets_pwd_and_mfa()
    {
        var issued = Issuer().Issue(Session(mfaSatisfiedAt: Now), FamilyRole.Owner);

        var amr = TokenForge.DecodeSegment(issued.Token, 1).GetProperty("amr").EnumerateArray().Select(a => a.GetString());
        Assert.Equal(new[] { "pwd", "mfa" }, amr);
    }

    [Fact]
    public void Issuer_throws_for_an_unmapped_role()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Issuer().Issue(Session(), (FamilyRole)42));
    }

    [Theory]
    [InlineData(FamilyRole.Owner, "owner")]
    [InlineData(FamilyRole.CoParent, "co_parent")]
    public void Family_role_mapping_round_trips(FamilyRole role, string claim)
    {
        Assert.Equal(claim, FamilyRoleClaim.ToClaimValue(role));
        Assert.True(FamilyRoleClaim.TryParse(claim, out var parsed));
        Assert.Equal(role, parsed);
    }

    [Theory]
    [InlineData("Owner")]
    [InlineData("OWNER")]
    [InlineData("CoParent")]
    [InlineData("admin")]
    [InlineData("0")]
    [InlineData("")]
    [InlineData(null)]
    public void Family_role_parsing_is_exact_and_fails_closed(string? claim)
    {
        Assert.False(FamilyRoleClaim.TryParse(claim, out _));
    }

    [Fact]
    public void Every_enum_value_is_mapped()
    {
        foreach (var role in Enum.GetValues<FamilyRole>())
        {
            Assert.True(FamilyRoleClaim.TryParse(FamilyRoleClaim.ToClaimValue(role), out var parsed));
            Assert.Equal(role, parsed);
        }
    }

    [Fact]
    public void Current_parent_reads_the_claims()
    {
        var userId = Guid.CreateVersion7();
        var familyId = Guid.CreateVersion7();
        var sessionId = Guid.CreateVersion7();
        var current = CurrentParentFor(
            new Claim("sub", userId.ToString()), new Claim("fid", familyId.ToString()), new Claim("sid", sessionId.ToString()),
            new Claim("family_role", "co_parent"), new Claim("amr", "pwd"), new Claim("amr", "mfa"));

        Assert.Equal(userId, current.UserId);
        Assert.Equal(familyId, current.FamilyId);
        Assert.Equal(sessionId, current.SessionId);
        Assert.Equal(FamilyRole.CoParent, current.FamilyRole);
        Assert.True(current.MfaSatisfied);
    }

    [Theory]
    [InlineData("admin")]
    [InlineData("Owner")]
    public void Current_parent_throws_on_an_unknown_role(string role)
    {
        var current = CurrentParentFor(new Claim("family_role", role));

        Assert.Throws<InvalidOperationException>(() => current.FamilyRole);
    }

    [Fact]
    public void Current_parent_throws_on_missing_duplicate_or_malformed_claims()
    {
        Assert.Throws<InvalidOperationException>(() => CurrentParentFor().UserId);
        Assert.Throws<InvalidOperationException>(() => CurrentParentFor().FamilyRole);
        Assert.Throws<InvalidOperationException>(() => CurrentParentFor(new Claim("fid", "not-a-guid")).FamilyId);
        Assert.Throws<InvalidOperationException>(() => CurrentParentFor(new Claim("fid", Guid.Empty.ToString())).FamilyId);
        Assert.Throws<InvalidOperationException>(() =>
            CurrentParentFor(new Claim("fid", Guid.NewGuid().ToString()), new Claim("fid", Guid.NewGuid().ToString())).FamilyId);
        Assert.Throws<InvalidOperationException>(() =>
            CurrentParentFor(new Claim("family_role", "owner"), new Claim("family_role", "owner")).FamilyRole);
    }

    [Fact]
    public void Current_parent_throws_without_an_authenticated_user()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };

        Assert.Throws<InvalidOperationException>(() => new CurrentParent(accessor).UserId);
    }

    [Fact]
    public void Opaque_tokens_are_32_random_bytes_base64url_and_stored_as_sha256()
    {
        var a = OpaqueToken.Generate();
        var b = OpaqueToken.Generate();

        Assert.NotEqual(a.Value, b.Value);
        var raw = Base64Url.DecodeFromChars(a.Value);
        Assert.Equal(32, raw.Length);
        Assert.Equal(SHA256.HashData(raw), a.Hash);
        Assert.DoesNotContain('+', a.Value);
        Assert.DoesNotContain('/', a.Value);
        Assert.DoesNotContain('=', a.Value);
    }

    private static ICurrentParent CurrentParentFor(params Claim[] claims)
    {
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")) };
        return new CurrentParent(new HttpContextAccessor { HttpContext = context });
    }
}
