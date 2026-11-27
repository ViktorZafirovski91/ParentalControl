using FamilySafety.Api.Modules.Identity.Registration;

namespace FamilySafety.Api.Tests.Unit;

public class EmailAddressRulesTests
{
    [Theory]
    [InlineData("parent@example.test", "parent@example.test")]
    [InlineData("  Parent.Name@Example.Test ", "Parent.Name@Example.Test")]
    [InlineData("o'connor+family@mail.example.mk", "o'connor+family@mail.example.mk")]
    public void Accepts_and_trims_valid_addresses(string input, string expected)
    {
        Assert.True(EmailAddressRules.TryNormalize(input, out var email, out _));
        Assert.Equal(expected, email);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Missing_address_is_reported_as_required(string? input)
    {
        Assert.False(EmailAddressRules.TryNormalize(input, out _, out var error));
        Assert.Equal(EmailAddressRules.RequiredCode, error);
    }

    [Theory]
    [InlineData("not-an-email")]
    [InlineData("parent@localhost")]
    [InlineData("parent@example.")]
    [InlineData("Parent <parent@example.test>")]
    [InlineData("two words@example.test")]
    [InlineData("parent@exa mple.test")]
    public void Rejects_malformed_addresses(string input)
    {
        Assert.False(EmailAddressRules.TryNormalize(input, out _, out var error));
        Assert.Equal(EmailAddressRules.InvalidCode, error);
    }

    [Theory]
    [InlineData("a​@example.test")] // zero-width space (Cf)
    [InlineData("a@[127.0.0.1]")] // domain literal
    [InlineData("\"quoted\"@example.test")] // quoted local part
    [InlineData("\"a b\"@example.test")]
    [InlineData("a@[IPv6:2001:db8::1]")]
    public void Rejects_exotic_but_rfc_legal_looking_addresses(string input)
    {
        Assert.False(EmailAddressRules.TryNormalize(input, out _, out var error));
        Assert.Equal(EmailAddressRules.InvalidCode, error);
    }

    [Theory]
    [InlineData("pa​rent@example.test")] // Cf zero-width space
    [InlineData("parent‍@example.test")] // Cf zero-width joiner
    [InlineData("﻿parent@example.test")] // Cf byte-order mark / ZWNBSP
    [InlineData("parent‮@example.test")] // Cf right-to-left override
    [InlineData("parent@exam­ple.test")] // Cf soft hyphen in the domain
    [InlineData("parent\u0007@example.test")] // Cc bell
    [InlineData("parent\u0085@example.test")] // Cc next line
    [InlineData("parent@example.test")] // Co private use
    [InlineData("parent͸@example.test")] // Cn unassigned
    public void Rejects_invisible_private_and_unassigned_characters(string input)
    {
        Assert.False(EmailAddressRules.TryNormalize(input, out _, out var error));
        Assert.Equal(EmailAddressRules.InvalidCode, error);
    }

    [Theory]
    [InlineData(0xD800)] // Cs unpaired high surrogate
    [InlineData(0xDC00)] // Cs unpaired low surrogate
    public void Rejects_unpaired_surrogates_without_throwing(int surrogate)
    {
        // Built at run time: a lone surrogate does not survive attribute metadata or test-name serialization.
        var input = "parent" + (char)surrogate + "@example.test";

        Assert.False(EmailAddressRules.TryNormalize(input, out _, out var error));
        Assert.Equal(EmailAddressRules.InvalidCode, error);
    }

    [Fact]
    public void Decomposed_input_is_normalized_to_nfc()
    {
        const string decomposed = "müller@example.test"; // u + combining diaeresis
        const string composed = "müller@example.test";

        Assert.True(EmailAddressRules.TryNormalize(decomposed, out var email, out _));
        Assert.Equal(composed, email);
        Assert.True(EmailAddressRules.TryNormalize(composed, out var again, out _));
        Assert.Equal(composed, again);
    }

    [Fact]
    public void Supplementary_plane_letters_are_allowed()
    {
        // A valid surrogate pair (U+20000, a CJK ideograph) must not be mistaken for a lone surrogate.
        Assert.True(EmailAddressRules.TryNormalize("\U00020000@example.test", out var email, out _));
        Assert.Equal("\U00020000@example.test", email);
    }

    [Fact]
    public void Rejects_overlong_addresses()
    {
        var tooLongLocal = new string('a', EmailAddressRules.LocalPartMaxLength + 1) + "@example.test";
        var tooLongTotal = "a@" + new string('b', EmailAddressRules.MaxLength) + ".test";

        Assert.False(EmailAddressRules.TryNormalize(tooLongLocal, out _, out _));
        Assert.False(EmailAddressRules.TryNormalize(tooLongTotal, out _, out _));
    }
}
