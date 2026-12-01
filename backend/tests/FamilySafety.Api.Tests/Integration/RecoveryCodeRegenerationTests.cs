using System.Net;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S7: <c>mfa/recovery-codes/regenerate</c> (ADR-0002 "Recovery codes").</summary>
[Collection(PostgresCollection.Name)]
public class RecoveryCodeRegenerationTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Regenerate_replaces_the_whole_set_and_the_old_codes_stop_working()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var oldRows = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).ToHashSet();

        var response = await host.RegenerateAsync(parent.AccessToken, host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Null(response.RefreshCookieHeader());
        var codes = (await response.ReadJsonAsync()).GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToArray();
        Assert.Equal(10, codes.Length);
        Assert.Empty(codes.Intersect(parent.RecoveryCodes));
        var rows = await host.RecoveryCodeRowsAsync(parent.UserId);
        Assert.Equal(10, rows.Count);
        Assert.DoesNotContain(rows, r => oldRows.Contains(r.Id));
        Assert.Equal(TotpCodes.StepAt(host.Clock.GetUtcNow()), (await host.UserAsync(parent.UserId)).TotpLastUsedStep);
        var audit = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
        Assert.Equal(RefreshTestData.SessionIdOf(parent.AccessToken), audit.SessionId);

        var withOld = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: parent.RecoveryCodes[0]);
        var withNew = await host.LoginMfaAsync(await host.ChallengeAsync(parent), recoveryCode: codes[0]);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(withOld));
        Assert.Equal(HttpStatusCode.OK, withNew.StatusCode);
    }

    [Fact]
    public async Task The_same_code_cannot_regenerate_twice()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var code = host.CurrentCode(parent.Secret);
        Assert.Equal(HttpStatusCode.OK, (await host.RegenerateAsync(parent.AccessToken, code)).StatusCode);
        var rows = (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray();

        var replay = await host.RegenerateAsync(parent.AccessToken, code);

        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(replay));
        Assert.Equal(rows, (await host.RecoveryCodeRowsAsync(parent.UserId)).Select(r => r.Id).Order().ToArray());
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }

    [Fact]
    public async Task A_wrong_code_is_401_counted_and_audited_with_the_set_unchanged()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var response = await host.RegenerateAsync(parent.AccessToken, host.WrongCode(parent.Secret));

        Assert.Equal(ProblemCodes.InvalidMfaCode, await MfaTestHost.CodeOf(response));
        Assert.Equal(1, (await host.UserAsync(parent.UserId)).AccessFailedCount);
        var failed = Assert.Single(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaChallengeFailed));
        Assert.Equal("bad_code", failed.Reason());
        Assert.Equal("parent", failed.ActorType);
        Assert.Empty(await host.AuditAsync(parent.UserId, AuthAuditEvents.MfaRecoveryCodesRegenerated));
    }

    [Fact]
    public async Task A_pwd_only_token_is_403_mfa_required_on_the_real_parent_mfa_endpoint()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, _, token, _) = await host.RegisterAsync();

        var response = await host.RegenerateAsync(token, "123456");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(ProblemCodes.MfaRequired, await MfaTestHost.CodeOf(response));
        Assert.Equal(0, (await host.UserAsync(userId)).AccessFailedCount); // authorization runs before any verification
    }

    [Fact]
    public async Task Missing_or_oversized_codes_are_400_and_not_counted()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var missing = await host.PostAsync(MfaTestHost.RegenerateRoute, new { }, parent.AccessToken);
        var oversized = await host.RegenerateAsync(parent.AccessToken, new string('1', 17));

        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, oversized.StatusCode);
        Assert.Equal(0, (await host.UserAsync(parent.UserId)).AccessFailedCount);
    }
}
