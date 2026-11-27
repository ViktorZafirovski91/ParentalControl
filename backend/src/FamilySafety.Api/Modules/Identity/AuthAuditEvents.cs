namespace FamilySafety.Api.Modules.Identity;

/// <summary>Audit event types and reason codes written by the Identity module (ADR-0001 "Audit events").</summary>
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

    /// <summary><c>auth.login.failed</c> reasons. Never the submitted email.</summary>
    public static class LoginFailedReasons
    {
        public const string BadPassword = "bad_password";
        public const string UnknownAccount = "unknown_account";
        public const string Locked = "locked";

        /// <summary>Over the registration maximum; audited, never counted, never hashed against an account.</summary>
        public const string PasswordTooLong = "password_too_long";

        /// <summary>The per-user attempt lock could not be taken; the attempt fails closed as 401.</summary>
        public const string Contended = "contended";
    }
}
