namespace FamilySafety.Api.Modules.Identity.Domain;

/// <summary>The scope every child-data query is filtered by (ADR-0004 "Family scoping").</summary>
public class Family
{
    public const int NameMaxLength = 100;

    public Guid Id { get; init; }

    public DateTimeOffset CreatedAt { get; init; }

    /// <summary>Not collected in Phase 1.</summary>
    public string? Name { get; set; }

    public static Family Create(DateTimeOffset now) => new()
    {
        Id = Guid.CreateVersion7(now),
        CreatedAt = now,
    };
}
