namespace FamilySafety.Api.Modules.Identity;

/// <summary>Audit event types and reason codes written by the Identity module (ADR-0001 "Audit events", ADR-0002).</summary>
public static class AuthAuditEvents
{
    public const string Registered = "auth.registered";
    public const string LoginSucceeded = "auth.login.succeeded";
    public const string LoginFailed = "auth.login.failed";
    public const string LockoutStarted = "auth.lockout.started";
    public const string RefreshSuperseded = "auth.refresh.superseded";
    public const string RefreshReuseDetected = "auth.refresh.reuse_detected";
    public const string SessionRevoked = "auth.session.revoked";
    public const string SessionsRevokedAll = "auth.sessions.revoked_all";
    public const string MfaChallengeSucceeded = "auth.mfa.challenge.succeeded";
    public const string MfaChallengeFailed = "auth.mfa.challenge.failed";
    public const string MfaRecoveryCodeUsed = "auth.mfa.recovery_code.used";
    public const string MfaTotpEnrolled = "auth.mfa.totp.enrolled";
    public const string MfaRecoveryCodesRegenerated = "auth.mfa.recovery_codes.regenerated";
    public const string MfaReset = "auth.mfa.reset";

    /// <summary>Every event type the module writes (ADR-0001 list). A new type is a reviewed ADR change.</summary>
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Registered, LoginSucceeded, LoginFailed, LockoutStarted, RefreshSuperseded, RefreshReuseDetected, SessionRevoked,
        SessionsRevokedAll, MfaChallengeSucceeded, MfaChallengeFailed, MfaRecoveryCodeUsed, MfaTotpEnrolled,
        MfaRecoveryCodesRegenerated, MfaReset,
    };

    /// <summary>
    /// <c>auth.login.failed</c> reasons. Never the submitted email. Also used for the password re-entry of
    /// <c>mfa/totp/setup</c> (ADR-0002 checklist), with the parent as actor and the current session id.
    /// </summary>
    public static class LoginFailedReasons
    {
        public const string BadPassword = "bad_password";
        public const string UnknownAccount = "unknown_account";
        public const string Locked = "locked";

        /// <summary>Over the registration maximum; audited, never counted, never hashed against an account.</summary>
        public const string PasswordTooLong = "password_too_long";

        /// <summary>The per-user attempt lock could not be taken; the attempt fails closed as 401.</summary>
        public const string Contended = "contended";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        {
            BadPassword, UnknownAccount, Locked, PasswordTooLong, Contended,
        };
    }

    /// <summary>
    /// <c>auth.mfa.challenge.failed</c> reasons, for every code-verifying step: <c>login/mfa</c> (actor anonymous,
    /// no session), <c>mfa/totp/confirm</c> and <c>mfa/recovery-codes/regenerate</c> (actor parent, current session).
    /// Never the submitted code.
    /// </summary>
    public static class MfaFailedReasons
    {
        public const string BadCode = "bad_code";
        public const string BadRecoveryCode = "bad_recovery_code";
        public const string Locked = "locked";
        public const string Contended = "contended";

        /// <summary>
        /// The stored TOTP secret could not be decrypted: not counted, 503 <c>mfa_unavailable</c> (ADR-0005 decision 5).
        /// Part of the vocabulary since S8b; emitted from S8e on.
        /// </summary>
        public const string SecretUnavailable = "secret_unavailable";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        {
            BadCode, BadRecoveryCode, Locked, Contended, SecretUnavailable,
        };
    }

    /// <summary><c>method</c> values on MFA events.</summary>
    public static class MfaMethods
    {
        public const string Totp = "totp";
        public const string RecoveryCode = "recovery_code";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Totp, RecoveryCode };
    }

    /// <summary><c>method</c> values on <c>auth.login.succeeded</c>.</summary>
    public static class LoginMethods
    {
        public const string Password = "pwd";
    }
}
