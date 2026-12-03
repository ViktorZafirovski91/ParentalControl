namespace FamilySafety.Api.Modules.Identity;

/// <summary>
/// Source-generated auth log messages with fixed EventIds (ADR-0001 "Logging rules"). Parameters are
/// limited to Guids and outcome codes: never emails, passwords, tokens, or IP addresses.
/// Identity module EventId range: 1000–1999.
/// </summary>
internal static partial class IdentityLog
{
    [LoggerMessage(EventId = 1001, EventName = "ParentRegistered", Level = LogLevel.Information,
        Message = "Parent registered: user {UserId}, family {FamilyId}")]
    public static partial void ParentRegistered(ILogger logger, Guid userId, Guid familyId);

    [LoggerMessage(EventId = 1002, EventName = "RegistrationRejected", Level = LogLevel.Information,
        Message = "Registration rejected: {Outcome}")]
    public static partial void RegistrationRejected(ILogger logger, string outcome);

    [LoggerMessage(EventId = 1003, EventName = "RegistrationValidationFailed", Level = LogLevel.Information,
        Message = "Registration validation failed: {ErrorCodes}")]
    public static partial void RegistrationValidationFailed(ILogger logger, string errorCodes);

    [LoggerMessage(EventId = 1004, EventName = "RegistrationUniqueConflict", Level = LogLevel.Information,
        Message = "Registration lost a concurrent duplicate-email race (unique index {IndexName})")]
    public static partial void RegistrationUniqueConflict(ILogger logger, string indexName);

    [LoggerMessage(EventId = 1010, EventName = "LoginSucceeded", Level = LogLevel.Information,
        Message = "Login succeeded: user {UserId}, session {SessionId}")]
    public static partial void LoginSucceeded(ILogger logger, Guid userId, Guid sessionId);

    [LoggerMessage(EventId = 1011, EventName = "LoginFailed", Level = LogLevel.Information,
        Message = "Login failed: {Reason}")]
    public static partial void LoginFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 1012, EventName = "LockoutStarted", Level = LogLevel.Warning,
        Message = "Account lockout started: user {UserId}")]
    public static partial void LockoutStarted(ILogger logger, Guid userId);

    [LoggerMessage(EventId = 1013, EventName = "MfaChallengeIssued", Level = LogLevel.Information,
        Message = "MFA challenge issued: user {UserId}, challenge {ChallengeId}")]
    public static partial void MfaChallengeIssued(ILogger logger, Guid userId, Guid challengeId);

    [LoggerMessage(EventId = 1014, EventName = "PreEnrollmentSessionIssued", Level = LogLevel.Information,
        Message = "Pre-enrollment session issued at registration: user {UserId}, session {SessionId}")]
    public static partial void RegistrationSessionIssued(ILogger logger, Guid userId, Guid sessionId);

    [LoggerMessage(EventId = 1015, EventName = "LockoutDisabledIgnored", Level = LogLevel.Warning,
        Message = "User {UserId} has LockoutEnabled = false; parents are always lockable, so the flag is ignored")]
    public static partial void LockoutDisabledIgnored(ILogger logger, Guid userId);

    [LoggerMessage(EventId = 1020, EventName = "SessionRevoked", Level = LogLevel.Information,
        Message = "Session {SessionId} revoked: {Reason}")]
    public static partial void SessionRevoked(ILogger logger, Guid sessionId, string reason);

    [LoggerMessage(EventId = 1021, EventName = "SessionsRevokedAll", Level = LogLevel.Information,
        Message = "All sessions of user {UserId} revoked ({Count}): {Reason}")]
    public static partial void SessionsRevokedAll(ILogger logger, Guid userId, int count, string reason);

    [LoggerMessage(EventId = 1022, EventName = "SessionRefreshed", Level = LogLevel.Debug,
        Message = "Session refreshed: user {UserId}, session {SessionId}")]
    public static partial void SessionRefreshed(ILogger logger, Guid userId, Guid sessionId);

    [LoggerMessage(EventId = 1023, EventName = "RefreshRejected", Level = LogLevel.Information,
        Message = "Refresh rejected: {Outcome}, session {SessionId}")]
    public static partial void RefreshRejected(ILogger logger, string outcome, Guid? sessionId);

    [LoggerMessage(EventId = 1024, EventName = "SessionRevocationStaged", Level = LogLevel.Debug,
        Message = "Session {SessionId} revocation staged in the caller's transaction: {Reason}")]
    public static partial void SessionRevocationStaged(ILogger logger, Guid sessionId, string reason);

    [LoggerMessage(EventId = 1025, EventName = "SessionsRevocationStaged", Level = LogLevel.Debug,
        Message = "Revocation of {Count} sessions of user {UserId} staged in the caller's transaction: {Reason}")]
    public static partial void SessionsRevocationStaged(ILogger logger, Guid userId, int count, string reason);

    // ----- MFA (S6/S7). Never the secret, otpauth URI, codes, recovery codes, or mfaToken. -----

    [LoggerMessage(EventId = 1030, EventName = "MfaLoginSucceeded", Level = LogLevel.Information,
        Message = "MFA login succeeded: user {UserId}, session {SessionId}, method {Method}")]
    public static partial void MfaLoginSucceeded(ILogger logger, Guid userId, Guid sessionId, string method);

    [LoggerMessage(EventId = 1031, EventName = "MfaStepFailed", Level = LogLevel.Information,
        Message = "MFA step {Step} failed: {Reason}")]
    public static partial void MfaStepFailed(ILogger logger, string step, string reason);

    [LoggerMessage(EventId = 1032, EventName = "MfaChallengeRejected", Level = LogLevel.Information,
        Message = "MFA challenge rejected as expired (unknown, malformed, consumed, killed, or capped): challenge {ChallengeId}")]
    public static partial void MfaChallengeRejected(ILogger logger, Guid? challengeId);

    [LoggerMessage(EventId = 1033, EventName = "TotpSetupStarted", Level = LogLevel.Information,
        Message = "TOTP setup started (pending secret stored): user {UserId}")]
    public static partial void TotpSetupStarted(ILogger logger, Guid userId);

    [LoggerMessage(EventId = 1034, EventName = "TotpEnrolled", Level = LogLevel.Information,
        Message = "TOTP enrolled: user {UserId}, new session {SessionId}")]
    public static partial void TotpEnrolled(ILogger logger, Guid userId, Guid sessionId);

    [LoggerMessage(EventId = 1035, EventName = "RecoveryCodesRegenerated", Level = LogLevel.Information,
        Message = "Recovery codes regenerated: user {UserId}")]
    public static partial void RecoveryCodesRegenerated(ILogger logger, Guid userId);

    [LoggerMessage(EventId = 1036, EventName = "MfaResetCompleted", Level = LogLevel.Warning,
        Message = "Manual MFA reset completed: user {UserId}, {ChallengesKilled} challenges killed")]
    public static partial void MfaResetCompleted(ILogger logger, Guid userId, int challengesKilled);

    [LoggerMessage(EventId = 1037, EventName = "TotpSecretUnreadable", Level = LogLevel.Error,
        Message = "Stored TOTP secret of user {UserId} could not be decrypted (wrong user binding or missing key); the code is treated as wrong")]
    public static partial void TotpSecretUnreadable(ILogger logger, Guid userId);

    [LoggerMessage(EventId = 1038, EventName = "MfaChallengesSuperseded", Level = LogLevel.Information,
        Message = "Outstanding-challenge cap: {Count} oldest live challenges of user {UserId} killed")]
    public static partial void MfaChallengesSuperseded(ILogger logger, Guid userId, int count);

    [LoggerMessage(EventId = 1039, EventName = "MfaResetContended", Level = LogLevel.Warning,
        Message = "Manual MFA reset of user {UserId} not applied: the account row was busy; retry")]
    public static partial void MfaResetContended(ILogger logger, Guid userId);

    /// <summary>No operator id and no ticket id: the refused value may not be an allow-listed id at all.</summary>
    [LoggerMessage(EventId = 1046, EventName = "MfaResetRefused", Level = LogLevel.Warning,
        Message = "Manual MFA reset of user {UserId} refused: the operator id is not in Support:OperatorIds (or the list is empty)")]
    public static partial void MfaResetRefused(ILogger logger, Guid userId);

    /// <summary>No path and no exception: the exception message would contain the path.</summary>
    [LoggerMessage(EventId = 1040, EventName = "KeyRingProbeNotDeleted", Level = LogLevel.Information,
        Message = "Key-ring writability probe file could not be deleted ({ErrorType}); the directory is writable, startup continues")]
    public static partial void KeyRingProbeNotDeleted(ILogger logger, string errorType);
}
