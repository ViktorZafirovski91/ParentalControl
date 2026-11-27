namespace FamilySafety.Api.Modules.Identity;

/// <summary>Audit event types and reason codes written by the Identity module (ADR-0001 "Audit events").</summary>
public static class AuthAuditEvents
{
    public const string Registered = "auth.registered";
    public const string LoginSucceeded = "auth.login.succeeded";
    public const string LoginFailed = "auth.login.failed";
    public const string LockoutStarted = "auth.lockout.started";

    /// <summary><c>auth.login.failed</c> reasons. Never the submitted email.</summary>
    public static class LoginFailedReasons
    {
        public const string BadPassword = "bad_password";
        public const string UnknownAccount = "unknown_account";
        public const string Locked = "locked";
    }
}
