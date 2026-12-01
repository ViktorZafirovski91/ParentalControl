using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace FamilySafety.Api.Modules.Identity.Persistence;

/// <summary>Postgres schema and index names owned by the Identity module (ADR-0004).</summary>
public static class IdentitySchema
{
    public const string Name = "identity";

    /// <summary>Also used by raw SQL (revoke-all), so the statement and the model cannot drift apart.</summary>
    public const string AuthSessionsTable = "auth_sessions";

    public const string UsersNormalizedEmailIndex = "ux_users_normalized_email";
    public const string UsersNormalizedUserNameIndex = "ux_users_normalized_user_name";
}

// Identity's own configuration runs first (IdentityUserContext.OnModelCreating); these classes
// only rename tables into the module schema and tighten what ADR-0001/0004 require.
internal sealed class ParentUserConfiguration : IEntityTypeConfiguration<ParentUser>
{
    public void Configure(EntityTypeBuilder<ParentUser> b)
    {
        b.ToTable("users", IdentitySchema.Name);

        // Identity creates a non-unique index on NormalizedEmail; ADR-0001 requires it unique so the
        // database (not only the validator) rejects duplicate registrations under concurrency.
        b.HasIndex(u => u.NormalizedEmail).HasDatabaseName(IdentitySchema.UsersNormalizedEmailIndex).IsUnique();
        b.HasIndex(u => u.NormalizedUserName).HasDatabaseName(IdentitySchema.UsersNormalizedUserNameIndex).IsUnique();
    }
}

internal sealed class UserClaimConfiguration : IEntityTypeConfiguration<IdentityUserClaim<Guid>>
{
    public void Configure(EntityTypeBuilder<IdentityUserClaim<Guid>> b) => b.ToTable("user_claims", IdentitySchema.Name);
}

internal sealed class UserLoginConfiguration : IEntityTypeConfiguration<IdentityUserLogin<Guid>>
{
    public void Configure(EntityTypeBuilder<IdentityUserLogin<Guid>> b) => b.ToTable("user_logins", IdentitySchema.Name);
}

internal sealed class UserTokenConfiguration : IEntityTypeConfiguration<IdentityUserToken<Guid>>
{
    public void Configure(EntityTypeBuilder<IdentityUserToken<Guid>> b) => b.ToTable("user_tokens", IdentitySchema.Name);
}

internal sealed class FamilyConfiguration : IEntityTypeConfiguration<Family>
{
    public void Configure(EntityTypeBuilder<Family> b)
    {
        b.ToTable("families", IdentitySchema.Name);
        b.HasKey(f => f.Id);
        b.Property(f => f.Id).ValueGeneratedNever();
        b.Property(f => f.Name).HasMaxLength(Family.NameMaxLength);
    }
}

internal sealed class FamilyMembershipConfiguration : IEntityTypeConfiguration<FamilyMembership>
{
    public void Configure(EntityTypeBuilder<FamilyMembership> b)
    {
        b.ToTable("family_memberships", IdentitySchema.Name, t =>
            t.HasCheckConstraint("ck_family_memberships_role", "\"Role\" IN ('Owner', 'CoParent')"));
        b.HasKey(m => new { m.FamilyId, m.UserId });

        // Phase 1: one family per parent. Drop this index when multi-family support arrives (ADR-0004).
        b.HasIndex(m => m.UserId).IsUnique();

        b.Property(m => m.Role).HasConversion<string>().HasMaxLength(FamilyMembership.RoleMaxLength);

        b.HasOne<Family>().WithMany().HasForeignKey(m => m.FamilyId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<ParentUser>().WithMany().HasForeignKey(m => m.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class AuthSessionConfiguration : IEntityTypeConfiguration<AuthSession>
{
    public void Configure(EntityTypeBuilder<AuthSession> b)
    {
        b.ToTable(IdentitySchema.AuthSessionsTable, IdentitySchema.Name);
        b.HasKey(s => s.Id);
        b.Property(s => s.Id).ValueGeneratedNever();
        b.Property(s => s.RevokedReason).HasMaxLength(AuthSession.RevokedReasonMaxLength);
        b.Property(s => s.UserAgent).HasMaxLength(AuthSession.UserAgentMaxLength);
        b.Property(s => s.IpAddress).HasColumnType("inet");

        b.HasIndex(s => new { s.UserId, s.RevokedAt });
        b.HasIndex(s => s.AbsoluteExpiresAt);

        b.HasOne<ParentUser>().WithMany().HasForeignKey(s => s.UserId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<Family>().WithMany().HasForeignKey(s => s.FamilyId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class RefreshTokenConfiguration : IEntityTypeConfiguration<RefreshToken>
{
    public void Configure(EntityTypeBuilder<RefreshToken> b)
    {
        b.ToTable("refresh_tokens", IdentitySchema.Name, t =>
            t.HasCheckConstraint("ck_refresh_tokens_token_hash_length", $"octet_length(\"TokenHash\") = {RefreshToken.HashLength}"));
        b.HasKey(r => r.Id);
        b.Property(r => r.Id).ValueGeneratedNever();
        b.Property(r => r.TokenHash).IsRequired().HasMaxLength(RefreshToken.HashLength);

        b.HasIndex(r => r.TokenHash).IsUnique();
        b.HasIndex(r => r.SessionId);

        b.HasOne<AuthSession>().WithMany().HasForeignKey(r => r.SessionId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class MfaChallengeConfiguration : IEntityTypeConfiguration<MfaChallenge>
{
    public void Configure(EntityTypeBuilder<MfaChallenge> b)
    {
        b.ToTable("mfa_challenges", IdentitySchema.Name, t =>
            t.HasCheckConstraint("ck_mfa_challenges_token_hash_length", $"octet_length(\"TokenHash\") = {MfaChallenge.HashLength}"));
        b.HasKey(c => c.Id);
        b.Property(c => c.Id).ValueGeneratedNever();
        b.Property(c => c.TokenHash).IsRequired().HasMaxLength(MfaChallenge.HashLength);

        b.HasIndex(c => c.TokenHash).IsUnique();
        b.HasIndex(c => c.ExpiresAt);

        b.HasOne<ParentUser>().WithMany().HasForeignKey(c => c.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class RecoveryCodeConfiguration : IEntityTypeConfiguration<RecoveryCode>
{
    public void Configure(EntityTypeBuilder<RecoveryCode> b)
    {
        b.ToTable("recovery_codes", IdentitySchema.Name, t =>
            t.HasCheckConstraint("ck_recovery_codes_code_hash_length", $"octet_length(\"CodeHash\") = {RecoveryCode.HashLength}"));
        b.HasKey(c => c.Id);
        b.Property(c => c.Id).ValueGeneratedNever();
        b.Property(c => c.CodeHash).IsRequired().HasMaxLength(RecoveryCode.HashLength);

        b.HasIndex(c => new { c.UserId, c.CodeHash }).IsUnique();

        b.HasOne<ParentUser>().WithMany().HasForeignKey(c => c.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
