using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Persistence;
using FamilySafety.Api.Modules.Identity.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Modules.Identity.Registration;

public abstract record RegistrationOutcome
{
    public sealed record Registered(Guid UserId, Guid FamilyId, IssuedSession Session) : RegistrationOutcome;

    public sealed record EmailAlreadyRegistered : RegistrationOutcome;

    /// <summary>Field name to Identity-style error codes (never descriptions).</summary>
    public sealed record Invalid(IDictionary<string, string[]> Errors) : RegistrationOutcome;
}

/// <summary>
/// Creates a parent account with its family and Owner membership, plus the <c>auth.registered</c> audit event,
/// and a pre-enrollment session with its first refresh token, in one transaction (ADR-0004).
/// </summary>
public sealed class ParentRegistration(
    AppDbContext db,
    UserManager<ParentUser> userManager,
    SessionIssuer sessionIssuer,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    ILogger<ParentRegistration> logger)
{
    public const string AuditEventType = AuthAuditEvents.Registered;

    private static readonly HashSet<string> DuplicateCodes = new(StringComparer.Ordinal)
    {
        nameof(IdentityErrorDescriber.DuplicateEmail),
        nameof(IdentityErrorDescriber.DuplicateUserName),
    };

    /// <param name="email">Already validated by <see cref="EmailAddressRules"/>.</param>
    public async Task<RegistrationOutcome> RegisterAsync(string email, string password, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();
        var user = ParentUser.Create(email, now);

        // The Identity user store shares this scoped DbContext, so its SaveChanges runs inside the transaction.
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);

        IdentityResult created;
        try
        {
            created = await userManager.CreateAsync(user, password);
        }
        catch (DbUpdateException ex) when (IsDuplicateUser(ex, out var indexName))
        {
            // Two registrations for the same email passed the validator concurrently; the unique index decided.
            IdentityLog.RegistrationUniqueConflict(logger, indexName);
            return new RegistrationOutcome.EmailAlreadyRegistered();
        }

        if (!created.Succeeded)
        {
            return Rejected(created.Errors);
        }

        var family = Family.Create(now);
        db.Add(family);
        db.Add(new FamilyMembership
        {
            FamilyId = family.Id,
            UserId = user.Id,
            Role = FamilyRole.Owner,
            CreatedAt = now,
        });
        // Registration leads straight into enrollment (ADR-0002): a pre-enrollment session in the same transaction.
        var issued = sessionIssuer.CreatePreEnrollmentSession(user.Id, family.Id, FamilyRole.Owner);
        auditLog.Record(new AuditEntry(AuditEventType, AuditOutcome.Success)
        {
            ActorType = AuditActorType.Parent,
            ActorUserId = user.Id,
            FamilyId = family.Id,
            SessionId = issued.Session.Id,
        });

        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        IdentityLog.ParentRegistered(logger, user.Id, family.Id);
        IdentityLog.RegistrationSessionIssued(logger, user.Id, issued.Session.Id);
        return new RegistrationOutcome.Registered(user.Id, family.Id, issued);
    }

    private RegistrationOutcome Rejected(IEnumerable<IdentityError> identityErrors)
    {
        var codes = identityErrors.Select(e => e.Code).Distinct(StringComparer.Ordinal).ToArray();
        if (codes.Any(DuplicateCodes.Contains))
        {
            IdentityLog.RegistrationRejected(logger, "email_already_registered");
            return new RegistrationOutcome.EmailAlreadyRegistered();
        }

        IdentityLog.RegistrationValidationFailed(logger, string.Join(",", codes));
        var errors = codes
            .GroupBy(FieldFor)
            .ToDictionary(g => g.Key, g => g.ToArray());
        return new RegistrationOutcome.Invalid(errors);
    }

    private static string FieldFor(string identityErrorCode) => identityErrorCode switch
    {
        _ when identityErrorCode.StartsWith("Password", StringComparison.Ordinal) => "password",
        nameof(IdentityErrorDescriber.InvalidEmail) or nameof(IdentityErrorDescriber.InvalidUserName) => "email",
        _ => "request",
    };

    private static bool IsDuplicateUser(DbUpdateException ex, out string indexName)
    {
        foreach (var candidate in new[] { IdentitySchema.UsersNormalizedEmailIndex, IdentitySchema.UsersNormalizedUserNameIndex })
        {
            if (ex.IsUniqueViolation(candidate))
            {
                indexName = candidate;
                return true;
            }
        }

        indexName = string.Empty;
        return false;
    }
}
