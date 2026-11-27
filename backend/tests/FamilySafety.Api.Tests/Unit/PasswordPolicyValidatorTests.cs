using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Passwords;

namespace FamilySafety.Api.Tests.Unit;

public class PasswordPolicyValidatorTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 27, 9, 0, 0, TimeSpan.Zero);
    private readonly PasswordPolicyValidator _validator = new();

    private async Task<string[]> ErrorCodesFor(string password, string email = "someone@example.test")
    {
        var result = await _validator.ValidateAsync(null!, ParentUser.Create(email, Now), password);
        return result.Errors.Select(e => e.Code).ToArray();
    }

    [Fact]
    public async Task Accepts_a_long_uncommon_passphrase()
    {
        Assert.Empty(await ErrorCodesFor("quiet lantern over the harbour"));
    }

    [Theory]
    [InlineData("q1w2e3r4t5y6")]
    [InlineData("Q1W2E3R4T5Y6")] // blocklist matching is case-insensitive
    [InlineData("1qaz2wsx3edc")]
    public async Task Rejects_common_passwords(string password)
    {
        Assert.Contains(PasswordPolicy.ErrorCodes.TooCommon, await ErrorCodesFor(password));
    }

    [Fact]
    public async Task Rejects_passwords_longer_than_the_maximum()
    {
        Assert.Contains(PasswordPolicy.ErrorCodes.TooLong, await ErrorCodesFor(new string('x', PasswordPolicy.MaxLength + 1)));
        Assert.DoesNotContain(PasswordPolicy.ErrorCodes.TooLong, await ErrorCodesFor(new string('x', PasswordPolicy.MaxLength)));
    }

    [Theory]
    [InlineData("marta.k@example.test", "my-MARTA.K-password-2026")]
    [InlineData("grandmaster@example.test", "grandmaster")]
    public async Task Rejects_passwords_containing_the_email_local_part(string email, string password)
    {
        Assert.Contains(PasswordPolicy.ErrorCodes.ContainsEmail, await ErrorCodesFor(password, email));
    }

    [Fact]
    public async Task Short_local_parts_only_block_an_exact_match()
    {
        // "jo" appears in "journey"; rejecting it would block unrelated passphrases.
        Assert.Empty(await ErrorCodesFor("a long journey through the hills", "jo@example.test"));
        Assert.Contains(PasswordPolicy.ErrorCodes.ContainsEmail, await ErrorCodesFor("jo", "jo@example.test"));
    }

    [Fact]
    public async Task Error_descriptions_never_echo_the_password_or_email()
    {
        const string email = "description.check@example.test";
        const string password = "description.check-q1w2e3r4t5y6";
        var result = await _validator.ValidateAsync(null!, ParentUser.Create(email, Now), password);

        Assert.NotEmpty(result.Errors);
        Assert.All(result.Errors, e =>
        {
            Assert.DoesNotContain("description.check", e.Description, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(password, e.Description, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public void Embedded_blocklist_is_loaded()
    {
        Assert.True(CommonPasswordList.Count > 1000);
    }
}
