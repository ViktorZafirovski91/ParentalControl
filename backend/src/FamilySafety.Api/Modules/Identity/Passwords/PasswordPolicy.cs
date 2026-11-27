namespace FamilySafety.Api.Modules.Identity.Passwords;

/// <summary>NIST SP 800-63B style policy (ADR-0001): length limits and a blocklist, no composition rules.</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 128;

    /// <summary>
    /// The "contains the email local part" rule only applies to local parts at least this long. A shorter
    /// local part (for example "jo") would reject large numbers of unrelated passphrases.
    /// </summary>
    public const int EmailLocalPartMinLengthForContainment = 4;

    /// <summary>Identity error codes emitted by <see cref="PasswordPolicyValidator"/>; returned to clients as-is.</summary>
    public static class ErrorCodes
    {
        public const string TooLong = "PasswordTooLong";
        public const string TooCommon = "PasswordTooCommon";
        public const string ContainsEmail = "PasswordContainsEmail";
    }
}
