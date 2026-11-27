namespace FamilySafety.Api.Modules.Identity.Domain;

public enum FamilyRole
{
    Owner,

    /// <summary>Reserved; not assignable in Phase 1.</summary>
    CoParent,
}

/// <summary>Links a parent to a family. Phase 1 allows one family per parent (unique <c>UserId</c>).</summary>
public class FamilyMembership
{
    public const int RoleMaxLength = 20;

    public Guid FamilyId { get; init; }

    public Guid UserId { get; init; }

    public FamilyRole Role { get; set; }

    public DateTimeOffset CreatedAt { get; init; }
}
