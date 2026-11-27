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
}
