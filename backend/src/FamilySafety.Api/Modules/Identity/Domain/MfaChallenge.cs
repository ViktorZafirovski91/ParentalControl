namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>Pending second-factor step of a login (ADR-0002). Token stored only as SHA-256. Schema only in this slice.</summary>
public class MfaChallenge
{
    public const int HashLength = 32;

    public Guid Id { get; init; }

    public Guid UserId { get; init; }

    public byte[] TokenHash { get; init; } = [];

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset ExpiresAt { get; init; }

    public DateTimeOffset? ConsumedAt { get; set; }

    public int FailedAttempts { get; set; }
}
