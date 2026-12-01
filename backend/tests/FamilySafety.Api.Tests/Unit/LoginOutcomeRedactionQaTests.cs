using FamilySafety.Api.Modules.Identity.Login;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>QA gap: <c>LoginOutcome.MfaRequired</c> carries the plaintext mfaToken and was missing from SecretRedactionTests.</summary>
public class LoginOutcomeRedactionQaTests
{
    [Fact]
    public void LoginOutcome_MfaRequired_ToString_does_not_print_the_mfa_token()
    {
        const string token = "SENTINEL-mfa-token-abcdefghijklmnopqrstuvwxyz012345678";
        var text = new LoginOutcome.MfaRequired(token, DateTimeOffset.UnixEpoch).ToString();

        Assert.DoesNotContain(token, text, StringComparison.OrdinalIgnoreCase);
    }
}
