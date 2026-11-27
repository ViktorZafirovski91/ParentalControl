namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>A refresh token, stored only as its SHA-256 hash (ADR-0001). Schema only in this slice.</summary>
public class RefreshToken
{
    public const int HashLength = 32;

    public Guid Id { get; init; }

    public Guid SessionId { get; init; }

    public byte[] TokenHash { get; init; } = [];

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset ExpiresAt { get; init; }

    public DateTimeOffset? ConsumedAt { get; set; }

    public Guid? ReplacedById { get; set; }
}
