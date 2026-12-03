using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Login;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Modules.Identity.Tokens;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// Security L-4: the compiler-generated record <c>ToString</c> prints every property. Records that carry a password,
/// email, TOTP code, secret, otpauth URI, recovery code, or token override <c>PrintMembers</c>, so a record that is
/// logged or interpolated by mistake leaks nothing. Each case builds the record from sentinel values and asserts
/// that no sentinel appears in <c>ToString</c>, while the record still names itself and its non-secret members.
/// </summary>
public class SecretRedactionTests
{
    private const string Password = "SENTINEL-password-Correct-Horse-9";
    private const string Email = "sentinel.parent@example.test";
    private const string Code = "493817";
    private const string RecoveryCode = "SENT-INEL-RCOV-ERY1";
    private const string Secret = "SENTINELBASE32SECRETJBSWY3DPEHPK3PXP";
    private const string OtpAuthUri = "otpauth://totp/FamilySafety:sentinel.parent@example.test?secret=SENTINELBASE32SECRETJBSWY3DPEHPK3PXP";
    private const string Token = "SENTINEL-token-eyJhbGciOiJIUzI1NiJ9.payload.signature";
    private const string RefreshToken = "SENTINEL-refresh-token-abcdefghijklmnopqrstuvwxyz0123";
    private const string MfaToken = "SENTINEL-mfa-token-abcdefghijklmnopqrstuvwxyz012345678";
    private const string PasswordHash = "SENTINEL-password-hash-AQAAAAIAAYagAAAAE";
    private const string SecurityStamp = "SENTINEL-security-stamp-QWERTY";

    private static readonly string[] Sentinels =
    [
        Password, Email, Code, RecoveryCode, Secret, OtpAuthUri, "otpauth://", Token, RefreshToken, MfaToken, PasswordHash, SecurityStamp,
    ];

    private static readonly DateTimeOffset At = new(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);

    private static readonly IReadOnlyList<string> RecoveryCodeList = [RecoveryCode, RecoveryCode.Replace("-", "", StringComparison.Ordinal)];

    private static readonly Guid UserId = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");

    private static IssuedSession Issued() => new(
        new AuthSession { Id = Guid.NewGuid(), UserId = UserId },
        RefreshToken,
        new IssuedAccessToken(Token, At.AddMinutes(10), TimeSpan.FromMinutes(10)),
        At);

    public static TheoryData<string, object> SecretBearingRecords() => new()
    {
        { nameof(RegisterRequest), new RegisterRequest(Email, Password) },
        { nameof(LoginRequest), new LoginRequest(Email, Password) },
        { nameof(LoginMfaRequest), new LoginMfaRequest(MfaToken, Code, RecoveryCode) },
        { nameof(TotpSetupRequest), new TotpSetupRequest(Password) },
        { nameof(TotpCodeRequest), new TotpCodeRequest(Code) },
        { nameof(TotpSetupResponse), new TotpSetupResponse(Secret, OtpAuthUri, At) },
        { nameof(TotpEnrolledResponse), TotpEnrolledResponse.From(Issued(), RecoveryCodeList) },
        { nameof(RecoveryCodesResponse), new RecoveryCodesResponse(RecoveryCodeList) },
        { nameof(AuthenticatedResponse), AuthenticatedResponse.From(Issued(), mfaEnrollmentRequired: false) },
        { nameof(MfaRequiredResponse), new MfaRequiredResponse("mfa_required", MfaToken, At, MfaRequiredResponse.SupportedMethods) },
        { nameof(IssuedSession), Issued() },
        { nameof(IssuedAccessToken), new IssuedAccessToken(Token, At, TimeSpan.FromMinutes(10)) },
        { nameof(OpaqueTokenValue), new OpaqueTokenValue(RefreshToken, [1, 2, 3]) },
        { nameof(CredentialSnapshot), new CredentialSnapshot(PasswordHash, SecurityStamp) },
        { "TotpSetupOutcome.Started", new TotpSetupOutcome.Started(Secret, OtpAuthUri, At) },
        { "TotpConfirmOutcome.Enrolled", new TotpConfirmOutcome.Enrolled(Issued(), RecoveryCodeList) },
        { "RegenerateOutcome.Regenerated", new RegenerateOutcome.Regenerated(RecoveryCodeList) },
        { "LoginOutcome.MfaRequired", new LoginOutcome.MfaRequired(MfaToken, At) },
        { nameof(MeResponse), new MeResponse(Guid.NewGuid(), Email, new MeFamily(Guid.NewGuid(), "owner"), new MeMfa(true, At, 10), false) },
    };

    [Theory]
    [MemberData(nameof(SecretBearingRecords))]
    public void ToString_contains_no_password_code_secret_uri_recovery_code_or_token(string name, object record)
    {
        var text = record.ToString()!;

        foreach (var sentinel in Sentinels)
        {
            Assert.DoesNotContain(sentinel, text, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains(record.GetType().Name, text, StringComparison.Ordinal);
        Assert.Contains("[redacted]", text, StringComparison.Ordinal);
        Assert.False(string.IsNullOrEmpty(name));
    }

    [Fact]
    public void Authenticated_records_print_the_user_id_and_still_redact_tokens()
    {
        var auth = AuthenticatedResponse.From(Issued(), mfaEnrollmentRequired: false).ToString();
        var enrolled = TotpEnrolledResponse.From(Issued(), RecoveryCodeList).ToString();

        Assert.Contains($"UserId = {UserId}", auth, StringComparison.Ordinal);
        Assert.Contains($"UserId = {UserId}", enrolled, StringComparison.Ordinal);
        Assert.Contains("AccessToken = [redacted]", auth, StringComparison.Ordinal);
        Assert.Contains("AccessToken = [redacted]", enrolled, StringComparison.Ordinal);
        Assert.Contains("RecoveryCodes = [redacted]", enrolled, StringComparison.Ordinal);
    }

    [Fact]
    public void Non_secret_members_are_still_printed_and_null_secrets_are_shown_as_null()
    {
        var response = new TotpSetupResponse(Secret, OtpAuthUri, At);
        var request = new LoginMfaRequest(MfaToken, null, RecoveryCode);

        Assert.Equal($"TotpSetupResponse {{ Secret = [redacted], OtpauthUri = [redacted], ExpiresAt = {At} }}", response.ToString());
        Assert.Equal("LoginMfaRequest { MfaToken = [redacted], Code = null, RecoveryCode = [redacted] }", request.ToString());
    }

    [Fact]
    public void LoginOutcome_MfaRequired_and_MeResponse_still_print_their_non_secret_members()
    {
        var userId = Guid.NewGuid();
        var familyId = Guid.NewGuid();

        Assert.Equal($"MfaRequired {{ MfaToken = [redacted], ExpiresAt = {At} }}", new LoginOutcome.MfaRequired(MfaToken, At).ToString());

        var me = new MeResponse(userId, Email, new MeFamily(familyId, "owner"), new MeMfa(true, At, 7), false).ToString();
        Assert.Contains($"UserId = {userId}", me, StringComparison.Ordinal);
        Assert.Contains("Email = [redacted]", me, StringComparison.Ordinal);
        Assert.Contains($"Family = MeFamily {{ Id = {familyId}, Role = owner }}", me, StringComparison.Ordinal);
        Assert.Contains("RecoveryCodesRemaining = 7", me, StringComparison.Ordinal);
        Assert.Contains("MfaEnrollmentRequired = False", me, StringComparison.Ordinal);
    }

    [Fact]
    public void ParentUser_ToString_is_the_id_and_never_the_email()
    {
        var user = ParentUser.Create(Email, At);
        user.PasswordHash = PasswordHash;
        user.SecurityStamp = SecurityStamp;

        Assert.Equal(user.Id.ToString(), user.ToString());
        Assert.Equal(user.Id.ToString(), $"{user}");
    }

    [Fact]
    public void Record_equality_is_unaffected_by_the_redacted_ToString()
    {
        Assert.Equal(new TotpCodeRequest(Code), new TotpCodeRequest(Code));
        Assert.NotEqual(new TotpCodeRequest(Code), new TotpCodeRequest("000000"));
    }
}
