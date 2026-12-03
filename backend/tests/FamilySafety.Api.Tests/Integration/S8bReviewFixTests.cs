using System.Net;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S8b review M1: the <c>sessionsRevoked</c> value rule must never be tighter than what the revoke-all write path can
/// produce (ADR-0005 decision 4). Until S8c caps sessions and counts live ones only, revoke-all counts every
/// unrevoked row, expired ones included; a count above the old 10,000 bound made the audit write throw inside the
/// revocation transaction and rolled the revocation back (logout-all 500).
/// </summary>
[Collection(PostgresCollection.Name)]
public class S8bReviewFixTests(PostgresFixture postgres)
{
    private const int ExpiredUnrevokedSessions = 10_050;

    [Fact]
    public async Task Logout_all_with_more_than_10000_unrevoked_sessions_revokes_them_all_and_writes_the_audit_row()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var familyId = await host.DbAsync(db => db.Set<FamilyMembership>().AsNoTracking()
            .Where(m => m.UserId == parent.UserId).Select(m => m.FamilyId).SingleAsync());
        var liveBefore = await UnrevokedCountAsync(host, parent.UserId);
        Assert.True(liveBefore >= 1); // the session behind parent.AccessToken

        // Expired but never revoked: the shape that accumulates without a session cap. SQL for speed.
        var past = host.Clock.GetUtcNow().AddDays(-30);
        await host.DbAsync(db => db.Database.ExecuteSqlRawAsync(
            """
            INSERT INTO identity.auth_sessions
                ("Id", "UserId", "FamilyId", "CreatedAt", "AuthenticatedAt", "MfaSatisfiedAt", "LastRefreshedAt", "IdleExpiresAt", "AbsoluteExpiresAt")
            SELECT gen_random_uuid(), {0}, {1}, {2}, {2}, {2}, {2}, {2}, {2}
            FROM generate_series(1, {3})
            """,
            parent.UserId, familyId, past, ExpiredUnrevokedSessions));
        var expected = liveBefore + ExpiredUnrevokedSessions;
        Assert.Equal(expected, await UnrevokedCountAsync(host, parent.UserId));

        var response = await host.PostAsync(RefreshTestData.LogoutAllRoute, null, parent.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(0, await UnrevokedCountAsync(host, parent.UserId));
        var revokedAll = Assert.Single(
            await host.AuditAsync(parent.UserId, AuthAuditEvents.SessionsRevokedAll),
            e => e.Reason() == SessionRevokedReasons.LogoutAll); // enrollment wrote its own mfa_enrolled row
        Assert.Equal(expected, revokedAll.Int("sessionsRevoked"));
        Assert.Equal(familyId, revokedAll.FamilyId);
    }

    private static Task<int> UnrevokedCountAsync(MfaTestHost host, Guid userId) =>
        host.DbAsync(db => db.Set<AuthSession>().AsNoTracking().CountAsync(s => s.UserId == userId && s.RevokedAt == null));
}
