using FamilySafety.Api.Modules.Identity.Tokens;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>ADR-0001 H3 signing-key rules and M4 CORS rules, as startup validation.</summary>
public class AuthOptionsValidatorTests
{
    private static string RandomSecret(int bytes = 48) => Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(bytes));

    private static AuthOptions Valid(params SigningKeyOptions[] keys) => new()
    {
        Jwt = new JwtOptions
        {
            Issuer = "issuer",
            Audience = "audience",
            SigningKeys = keys.Length > 0 ? [.. keys] : [new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = true }],
        },
        DataProtection = new DataProtectionKeyOptions { KeysPath = Path.Combine(Path.GetTempPath(), "dp-keys") },
    };

    private static ValidateResult Validate(AuthOptions options, string environment = "Production") =>
        new(new AuthOptionsValidator(new FakeEnvironment(environment)).Validate(null, options));

    private sealed record ValidateResult(Microsoft.Extensions.Options.ValidateOptionsResult Result)
    {
        public string Messages => string.Join(" | ", Result.Failures ?? []);
    }

    [Fact]
    public void Valid_options_pass_and_defaults_follow_the_ADR()
    {
        var options = Valid();

        Assert.True(Validate(options).Result.Succeeded);
        Assert.Equal(TimeSpan.FromMinutes(10), options.Jwt.AccessTokenLifetime);
        Assert.Equal(TimeSpan.FromDays(7), options.Session.IdleTimeout);
        Assert.Equal(TimeSpan.FromDays(30), options.Session.AbsoluteLifetime);
        Assert.Equal(TimeSpan.FromHours(1), options.Session.PreEnrollmentLifetime);
        Assert.Equal(TimeSpan.FromSeconds(15), options.Session.RotationGracePeriod);
    }

    [Fact]
    public void No_signing_key_fails()
    {
        var options = Valid();
        options.Jwt.SigningKeys.Clear();

        Assert.Contains("must contain at least one signing key", Validate(options).Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Secret_shorter_than_32_bytes_fails()
    {
        var result = Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(31), Active = true }));

        Assert.Contains("at least 32 bytes", result.Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Secret_of_exactly_32_random_bytes_passes()
    {
        Assert.True(Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(32), Active = true })).Result.Succeeded);
    }

    [Theory]
    [InlineData("not base64 !!")]
    [InlineData("")]
    [InlineData("   ")]
    public void Non_base64_or_missing_secret_fails(string secret)
    {
        var result = Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = secret, Active = true }));

        Assert.Contains("not valid base64", result.Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0x00)]
    [InlineData(0x41)]
    public void Single_byte_value_secret_fails(byte value)
    {
        var secret = Convert.ToBase64String(Enumerable.Repeat(value, 48).ToArray());

        var result = Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = secret, Active = true }));

        Assert.Contains("too few distinct byte values", result.Messages, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, result.Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Repeated_short_pattern_secret_fails()
    {
        var pattern = Enumerable.Range(0, 8).Select(i => (byte)i).ToArray();
        var secret = Convert.ToBase64String(Enumerable.Repeat(pattern, 6).SelectMany(b => b).ToArray());

        Assert.Contains("too few distinct byte values",
            Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = secret, Active = true })).Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Duplicate_key_id_fails()
    {
        var result = Validate(Valid(
            new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = true },
            new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = false }));

        Assert.Contains("duplicates another key's KeyId", result.Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("has space")]
    public void Empty_or_odd_key_id_fails(string keyId)
    {
        Assert.Contains("KeyId must be", Validate(Valid(new SigningKeyOptions { KeyId = keyId, Secret = RandomSecret(), Active = true })).Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Two_keys_sharing_a_secret_fail()
    {
        var secret = RandomSecret();
        var result = Validate(Valid(
            new SigningKeyOptions { KeyId = "k1", Secret = secret, Active = true },
            new SigningKeyOptions { KeyId = "k2", Secret = secret, Active = false }));

        Assert.Contains("duplicates another key's secret", result.Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Zero_active_keys_fail()
    {
        var result = Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = false }));

        Assert.Contains("exactly one Active key (found 0)", result.Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Two_active_keys_fail()
    {
        var result = Validate(Valid(
            new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = true },
            new SigningKeyOptions { KeyId = "k2", Secret = RandomSecret(), Active = true }));

        Assert.Contains("exactly one Active key (found 2)", result.Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void One_active_and_one_inactive_key_pass_for_rotation()
    {
        Assert.True(Validate(Valid(
            new SigningKeyOptions { KeyId = "k1", Secret = RandomSecret(), Active = true },
            new SigningKeyOptions { KeyId = "k2", Secret = RandomSecret(), Active = false })).Result.Succeeded);
    }

    [Theory]
    [InlineData("Production", false)]
    [InlineData("Staging", false)]
    [InlineData("Development", false)]
    [InlineData("Testing", true)]
    public void Committed_test_keys_are_accepted_only_in_testing(string environment, bool allowed)
    {
        foreach (var secret in new[] { TestSigningKeys.PrimarySecret, TestSigningKeys.OtherSecret })
        {
            var result = Validate(Valid(new SigningKeyOptions { KeyId = "k1", Secret = secret, Active = true }), environment);

            Assert.Equal(allowed, result.Result.Succeeded);
            if (!allowed)
            {
                Assert.Contains("publicly known test key", result.Messages, StringComparison.Ordinal);
                Assert.DoesNotContain(secret, result.Messages, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void Missing_issuer_and_audience_fail()
    {
        var options = Valid();
        options.Jwt.Issuer = "";
        options.Jwt.Audience = " ";

        var messages = Validate(options).Messages;

        Assert.Contains("Auth:Jwt:Issuer", messages, StringComparison.Ordinal);
        Assert.Contains("Auth:Jwt:Audience", messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(61)]
    public void Access_token_lifetime_out_of_range_fails(int minutes)
    {
        var options = Valid();
        options.Jwt.AccessTokenLifetime = TimeSpan.FromMinutes(minutes);

        Assert.Contains("AccessTokenLifetime", Validate(options).Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(61)]
    [InlineData(15 * 24 * 3600)] // what a bare "15" binds to (15 days)
    public void Rotation_grace_period_outside_0_to_60_seconds_fails(int seconds)
    {
        var options = Valid();
        options.Session.RotationGracePeriod = TimeSpan.FromSeconds(seconds);

        Assert.Contains("Auth:Session:RotationGracePeriod must be between", Validate(options).Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(60)]
    public void Rotation_grace_period_within_0_to_60_seconds_is_valid(int seconds)
    {
        var options = Valid();
        options.Session.RotationGracePeriod = TimeSpan.FromSeconds(seconds);

        Assert.True(Validate(options).Result.Succeeded);
    }

    [Fact]
    public void Pre_enrollment_lifetime_longer_than_absolute_fails()
    {
        var options = Valid();
        options.Session.PreEnrollmentLifetime = TimeSpan.FromDays(31);

        Assert.Contains("PreEnrollmentLifetime", Validate(options).Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("https://*.example.test")]
    [InlineData("https://dashboard.example.test/app")]
    [InlineData("https://dashboard.example.test/")]
    [InlineData("https://dashboard.example.test?x=1")]
    [InlineData("https://user@dashboard.example.test")]
    [InlineData("dashboard.example.test")]
    [InlineData("ftp://dashboard.example.test")]
    [InlineData("http://dashboard.example.test")]
    public void Cors_rejects_wildcards_paths_and_non_https_origins_in_production(string origin)
    {
        var options = Valid();
        options.Cors.AllowedOrigins.Add(origin);

        var result = Validate(options);

        Assert.False(result.Result.Succeeded);
        Assert.Contains("Auth:Cors:AllowedOrigins:0", result.Messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://dashboard.example.test")]
    [InlineData("https://dashboard.example.test:8443")]
    public void Cors_accepts_exact_https_origins(string origin)
    {
        var options = Valid();
        options.Cors.AllowedOrigins.Add(origin);

        Assert.True(Validate(options).Result.Succeeded);
    }

    [Fact]
    public void Cors_allows_http_localhost_only_in_development()
    {
        var options = Valid();
        options.Cors.AllowedOrigins.Add("http://localhost:4200");

        Assert.True(Validate(options, "Development").Result.Succeeded);
        Assert.False(Validate(options, "Testing").Result.Succeeded);
    }

    [Fact]
    public void Empty_cors_list_is_valid_for_the_same_origin_topology()
    {
        Assert.True(Validate(Valid()).Result.Succeeded);
    }

    // ----- ADR-0002: Data Protection key ring and MFA issuer (S6) -----

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Testing")]
    public void Missing_key_ring_path_fails_outside_development(string environment)
    {
        var options = Valid();
        options.DataProtection.KeysPath = null;

        Assert.Contains(AuthOptionsValidator.KeysPathMissingMessage, Validate(options, environment).Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_key_ring_path_is_allowed_in_development()
    {
        var options = Valid();
        options.DataProtection.KeysPath = "";

        Assert.True(Validate(options, "Development").Result.Succeeded);
    }

    [Fact]
    public void Relative_key_ring_path_fails_without_echoing_it()
    {
        var options = Valid();
        options.DataProtection.KeysPath = "relative-dp-keys-dir";

        var messages = Validate(options).Messages;

        Assert.Contains(AuthOptionsValidator.KeysPathNotAbsoluteMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain("relative-dp-keys-dir", messages, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Family:Safety")]
    [InlineData("an-issuer-name-that-is-far-too-long-for-an-authenticator-label-xyz")]
    public void Invalid_mfa_issuer_fails(string issuer)
    {
        var options = Valid();
        options.Mfa.Issuer = issuer;

        Assert.Contains(AuthOptionsValidator.IssuerInvalidMessage, Validate(options).Messages, StringComparison.Ordinal);
    }

    [Fact]
    public void Mfa_issuer_defaults_to_family_safety()
    {
        Assert.Equal("FamilySafety", new AuthOptions().Mfa.Issuer);
    }

    private sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;

        public string ApplicationName { get; set; } = "FamilySafety.Api";

        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;

        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
