using FamilySafety.Api.Modules.Identity.Sessions;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>QA D1: <see cref="OpaqueToken.TryHash"/> is a total function on client input (never throws).</summary>
public class OpaqueTokenTests
{
    private const string Base = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 42 chars; one more makes a 43-char candidate

    [Fact]
    public void A_generated_token_hashes()
    {
        var token = OpaqueToken.Generate();

        Assert.True(OpaqueToken.TryHash(token.Value, out var hash));
        Assert.Equal(32, hash.Length);
    }

    [Fact]
    public void Every_non_base64url_ascii_character_in_a_43_char_value_is_rejected_without_throwing()
    {
        for (var c = (char)0; c < 128; c++)
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            {
                continue;
            }

            foreach (var candidate in new[] { Base + c, c + Base, Base[..20] + c + Base[20..] })
            {
                var accepted = OpaqueToken.TryHash(candidate, out var hash);

                Assert.False(accepted, $"character U+{(int)c:X4} must be rejected");
                Assert.Empty(hash);
            }
        }
    }

    [Theory]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAé")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA٠")] // Arabic-Indic digit zero: a digit, but not ASCII
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAＡ")] // fullwidth A
    public void Non_ascii_letters_and_digits_are_rejected(string candidate)
    {
        Assert.False(OpaqueToken.TryHash(candidate, out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // 44
    public void Wrong_length_is_rejected(string? candidate)
    {
        Assert.False(OpaqueToken.TryHash(candidate, out _));
    }

    [Fact]
    public void Non_canonical_final_character_is_rejected()
    {
        // 43 chars carry 258 bits; the last char's low 2 bits must be zero for exactly 32 bytes. 'B' sets one.
        Assert.False(OpaqueToken.TryHash(Base + "B", out _));
    }
}
