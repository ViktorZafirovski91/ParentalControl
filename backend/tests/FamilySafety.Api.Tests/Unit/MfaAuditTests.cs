using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Mfa;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// S8b review L2: <see cref="MfaAudit.ChallengeFailed"/> enforces the cross-key rule the key-level schema cannot
/// express. <c>attemptsRemaining</c> is allowed on <c>login_mfa</c> only, and never with <c>secret_unavailable</c>.
/// </summary>
public class MfaAuditTests
{
    private static readonly Guid User = Guid.NewGuid();
    private static readonly Guid Family = Guid.NewGuid();

    [Theory]
    [InlineData(AuthSteps.Confirm)]
    [InlineData(AuthSteps.Regenerate)]
    [InlineData(AuthSteps.Setup)]
    [InlineData(AuthSteps.Reset)]
    public void AttemptsRemaining_off_the_login_mfa_step_is_refused_without_echoing_values(string step)
    {
        var ex = Assert.Throws<ArgumentException>(() => MfaAudit.ChallengeFailed(
            User, step, AuthAuditEvents.MfaFailedReasons.BadCode, AuditActorType.Parent, Family, attemptsRemaining: 3));

        Assert.Equal("attemptsRemaining", ex.ParamName);
        Assert.DoesNotContain(step, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("3", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(User.ToString(), ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AttemptsRemaining_with_secret_unavailable_is_refused_even_on_login_mfa()
    {
        var ex = Assert.Throws<ArgumentException>(() => MfaAudit.ChallengeFailed(
            User, AuthSteps.LoginMfa, AuthAuditEvents.MfaFailedReasons.SecretUnavailable, AuditActorType.Anonymous, Family, attemptsRemaining: 2));

        Assert.Equal("attemptsRemaining", ex.ParamName);
        Assert.DoesNotContain("2", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(AuthAuditEvents.MfaFailedReasons.SecretUnavailable, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_allowed_shapes_still_build()
    {
        var loginMfa = MfaAudit.ChallengeFailed(
            User, AuthSteps.LoginMfa, AuthAuditEvents.MfaFailedReasons.BadCode, AuditActorType.Anonymous, Family, attemptsRemaining: 4, method: "totp");
        var secretUnavailable = MfaAudit.ChallengeFailed(
            User, AuthSteps.LoginMfa, AuthAuditEvents.MfaFailedReasons.SecretUnavailable, AuditActorType.Anonymous, Family, method: "totp");
        var confirm = MfaAudit.ChallengeFailed(
            User, AuthSteps.Confirm, AuthAuditEvents.MfaFailedReasons.BadCode, AuditActorType.Parent, Family, method: "totp");

        Assert.Equal(4, loginMfa.Data![AuditDataKeys.AttemptsRemaining]);
        Assert.False(secretUnavailable.Data!.ContainsKey(AuditDataKeys.AttemptsRemaining));
        Assert.False(confirm.Data!.ContainsKey(AuditDataKeys.AttemptsRemaining));
    }
}
