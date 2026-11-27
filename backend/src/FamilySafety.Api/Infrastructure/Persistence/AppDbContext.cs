using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Infrastructure.Persistence;

/// <summary>
/// Single EF Core context for the modular monolith. Each module contributes its own
/// entity configurations (IEntityTypeConfiguration) from its Modules/&lt;Name&gt;/Persistence folder,
/// maps its tables into its own Postgres schema, and only reads and writes its own tables (ADR-0004).
/// No roles tables: family roles live on FamilyMembership.
/// </summary>
public class AppDbContext(DbContextOptions<AppDbContext> options)
    : IdentityUserContext<ParentUser, Guid>(options)
{
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.ApplyConfigurationsFromAssembly(typeof(AppDbContext).Assembly);
    }
}
