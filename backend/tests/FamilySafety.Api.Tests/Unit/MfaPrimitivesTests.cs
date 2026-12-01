using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using OtpNet;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>ADR-0002 TOTP parameters, replay rule, recovery-code format, and per-user secret protection (tier 1).</summary>
public class MfaPrimitivesTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_015); // 15 s into a step

    private static string Code(byte[] secret, DateTimeOffset at) => new Totp(secret).ComputeTotp(at.UtcDateTime);

    // ----- TOTP -----

    [Fact]
    public void Secret_is_160_bits_and_base32_has_32_characters()
    {
        var secret = TotpCodes.NewSecret();

        Assert.Equal(20, secret.Length);
        var base32 = TotpCodes.ToBase32(secret);
        Assert.Equal(32, base32.Length);
        Assert.Equal(secret, Base32Encoding.ToBytes(base32));
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(-2, false)]
    [InlineData(2, false)]
    public void Window_accepts_one_step_back_and_forward_only(int steps, bool accepted)
    {
        var secret = TotpCodes.NewSecret();
        var code = Code(secret, Now.AddSeconds(steps * 30));

        var ok = TotpCodes.TryVerify(secret, code, Now, lastUsedStep: null, out var matched);

        Assert.Equal(accepted, ok);
        if (accepted)
        {
            Assert.Equal(TotpCodes.StepAt(Now) + steps, matched);
        }
    }

    [Fact]
    public void Matched_step_is_the_absolute_rfc6238_step()
    {
        var secret = TotpCodes.NewSecret();

        Assert.True(TotpCodes.TryVerify(secret, Code(secret, Now), Now, null, out var step));
        Assert.Equal(1_800_000_015 / 30, step);
        Assert.Equal(step, TotpCodes.StepAt(Now));
    }

    [Fact]
    public void A_code_at_or_before_the_last_used_step_is_a_replay()
    {
        var secret = TotpCodes.NewSecret();
        var step = TotpCodes.StepAt(Now);
        var code = Code(secret, Now);

        Assert.False(TotpCodes.TryVerify(secret, code, Now, lastUsedStep: step, out _));
        Assert.False(TotpCodes.TryVerify(secret, code, Now, lastUsedStep: step + 1, out _));
        Assert.True(TotpCodes.TryVerify(secret, code, Now, lastUsedStep: step - 1, out _));
        // The previous step's code is a replay once the current step was used, even inside the window.
        Assert.False(TotpCodes.TryVerify(secret, Code(secret, Now.AddSeconds(-30)), Now, lastUsedStep: step, out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12a456")]
    [InlineData("１２３４５６")] // full-width digits are not ASCII digits
    [InlineData("12345678901234567")]
    public void Malformed_codes_are_rejected_without_throwing(string? code)
    {
        Assert.False(TotpCodes.TryVerify(TotpCodes.NewSecret(), code, Now, null, out _));
    }

    [Fact]
    public void Grouping_spaces_are_accepted()
    {
        var secret = TotpCodes.NewSecret();
        var code = Code(secret, Now);

        Assert.True(TotpCodes.TryVerify(secret, $"{code[..3]} {code[3..]}", Now, null, out _));
    }

    [Fact]
    public void Otpauth_uri_has_the_adr_shape_and_escapes_the_label()
    {
        var uri = TotpCodes.OtpAuthUri("FamilySafety", "a+b@example.test", "JBSWY3DPEHPK3PXP");

        Assert.Equal(
            "otpauth://totp/FamilySafety:a%2Bb%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=FamilySafety&algorithm=SHA1&digits=6&period=30",
            uri);
    }

    // ----- recovery codes -----

    [Fact]
    public void Ten_distinct_codes_of_16_crockford_characters_in_groups_of_four()
    {
        var codes = RecoveryCodes.Generate();

        Assert.Equal(10, codes.Count);
        Assert.Equal(10, codes.Distinct().Count());
        Assert.All(codes, c =>
        {
            Assert.Matches("^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$", c);
            Assert.True(RecoveryCodes.TryNormalize(c, out var normalized));
            Assert.Equal(16, normalized.Length);
        });
    }

    [Theory]
    [InlineData("ABCD-EFGH-JKMN-PQRS", "ABCDEFGHJKMNPQRS")]
    [InlineData("abcd-efgh-jkmn-pqrs", "ABCDEFGHJKMNPQRS")]
    [InlineData("ABCD EFGH JKMN PQRS", "ABCDEFGHJKMNPQRS")]
    [InlineData("ABCDEFGHJKMNPQRS", "ABCDEFGHJKMNPQRS")]
    [InlineData("I0L1-O000-1111-oiLl", "1011000011110111")]
    public void Input_is_normalized(string input, string expected)
    {
        Assert.True(RecoveryCodes.TryNormalize(input, out var normalized));
        Assert.Equal(expected, normalized);
        Assert.Equal(RecoveryCodes.Hash(expected), RecoveryCodes.Hash(normalized));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ABCD-EFGH-JKMN-PQR")] // 15
    [InlineData("ABCD-EFGH-JKMN-PQRST")] // 17
    [InlineData("ABCD-EFGH-JKMN-PQRU")] // U is not Crockford
    [InlineData("ABCD-EFGH-JKMN-PQR!")]
    public void Invalid_recovery_codes_do_not_normalize(string? input)
    {
        Assert.False(RecoveryCodes.TryNormalize(input, out _));
    }

    [Fact]
    public void Recovery_code_hash_is_sha256()
    {
        Assert.Equal(32, RecoveryCodes.Hash("ABCDEFGHJKMNPQRS").Length);
    }

    // ----- secret protection (M5 per-user sub-purpose) -----

    private static TotpSecretProtector Protector() =>
        new(DataProtectionProvider.Create(new DirectoryInfo(TestDataProtectionKeys.Directory), b => b.SetApplicationName(IdentityModule.DataProtectionApplicationName)));

    [Fact]
    public void Secret_round_trips_for_its_own_user_and_is_not_stored_as_plain_base32()
    {
        var protector = Protector();
        var userId = Guid.NewGuid();
        var secret = TotpCodes.NewSecret();

        var stored = protector.Protect(userId, secret);

        Assert.DoesNotContain(TotpCodes.ToBase32(secret), stored, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(secret), stored, StringComparison.Ordinal);
        Assert.True(protector.TryUnprotect(userId, stored, out var back));
        Assert.Equal(secret, back);
    }

    [Fact]
    public void A_ciphertext_copied_to_another_user_cannot_be_decrypted()
    {
        var protector = Protector();
        var stored = protector.Protect(Guid.NewGuid(), TotpCodes.NewSecret());

        Assert.False(protector.TryUnprotect(Guid.NewGuid(), stored, out var secret));
        Assert.Empty(secret);
    }

    [Fact]
    public void The_purpose_chain_is_the_adr_one()
    {
        var provider = DataProtectionProvider.Create(new DirectoryInfo(TestDataProtectionKeys.Directory), b => b.SetApplicationName(IdentityModule.DataProtectionApplicationName));
        var userId = Guid.NewGuid();
        var secret = TotpCodes.NewSecret();
        var stored = new TotpSecretProtector(provider).Protect(userId, secret);

        var adrProtector = provider.CreateProtector("FamilySafety.Identity.Totp.v1").CreateProtector(userId.ToString("N"));

        Assert.Equal(secret, adrProtector.Unprotect(System.Buffers.Text.Base64Url.DecodeFromChars(stored)));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() =>
            provider.CreateProtector("FamilySafety.Identity.Totp.v1").Unprotect(System.Buffers.Text.Base64Url.DecodeFromChars(stored)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not base64url !")]
    [InlineData("AAAA")]
    public void Garbage_ciphertext_fails_closed(string? stored)
    {
        Assert.False(Protector().TryUnprotect(Guid.NewGuid(), stored, out _));
    }

    // ----- audit vocabulary (ADR-0001 list, ADR-0002 checklist) -----

    [Fact]
    public void Audit_event_types_match_the_adr_list()
    {
        string[] adr =
        [
            "auth.registered", "auth.login.succeeded", "auth.login.failed", "auth.lockout.started", "auth.mfa.challenge.succeeded",
            "auth.mfa.challenge.failed", "auth.mfa.recovery_code.used", "auth.mfa.totp.enrolled", "auth.mfa.recovery_codes.regenerated",
            "auth.mfa.reset", "auth.refresh.superseded", "auth.refresh.reuse_detected", "auth.session.revoked", "auth.sessions.revoked_all",
        ];

        Assert.Equal(adr.Order(), AuthAuditEvents.All.Order());
    }

    [Fact]
    public void Every_reason_and_method_value_is_accepted_by_the_audit_rules()
    {
        var values = AuthAuditEvents.LoginFailedReasons.All
            .Concat(AuthAuditEvents.MfaFailedReasons.All)
            .Concat([AuthAuditEvents.MfaMethods.Totp, AuthAuditEvents.MfaMethods.RecoveryCode]);

        Assert.All(values, v => AuditEntryRules.Validate(new AuditEntry(AuthAuditEvents.MfaChallengeFailed, AuditOutcome.Failure)
        {
            Data = new Dictionary<string, object?> { [AuditDataKeys.Reason] = v },
        }));
        Assert.Contains("contended", AuthAuditEvents.MfaFailedReasons.All);
    }
}
