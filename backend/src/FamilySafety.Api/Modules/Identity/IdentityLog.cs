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
}
