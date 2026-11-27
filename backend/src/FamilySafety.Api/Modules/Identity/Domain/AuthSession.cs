using System.Net;

namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>
/// One login, the "token family" that refresh tokens rotate within (ADR-0001). Schema only in this slice;
/// session issuance arrives with token issuance.
/// </summary>
public class AuthSession
{
    public const int UserAgentMaxLength = 256;
    public const int RevokedReasonMaxLength = 32;

    public Guid Id { get; init; }

    public Guid UserId { get; init; }

    public Guid FamilyId { get; init; }

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset AuthenticatedAt { get; init; }

    public DateTimeOffset? MfaSatisfiedAt { get; set; }

    public DateTimeOffset LastRefreshedAt { get; set; }

    public DateTimeOffset IdleExpiresAt { get; set; }

    public DateTimeOffset AbsoluteExpiresAt { get; init; }

    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>One of <see cref="SessionRevokedReasons"/>.</summary>
    public string? RevokedReason { get; set; }

    public string? UserAgent { get; init; }

    public IPAddress? IpAddress { get; init; }
}

public static class SessionRevokedReasons
{
    public const string Logout = "logout";
    public const string LogoutAll = "logout_all";
    public const string ReuseDetected = "reuse_detected";
    public const string MfaEnrolled = "mfa_enrolled";
    public const string Admin = "admin";
}
