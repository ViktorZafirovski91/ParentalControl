namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>Single-use MFA recovery code, stored only as SHA-256 (ADR-0002). Schema only in this slice.</summary>
public class RecoveryCode
{
    public const int HashLength = 32;

    public Guid Id { get; init; }

    public Guid UserId { get; init; }

    public byte[] CodeHash { get; init; } = [];

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset? UsedAt { get; set; }
}
