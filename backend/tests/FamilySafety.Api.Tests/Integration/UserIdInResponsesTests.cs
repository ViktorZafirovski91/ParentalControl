using System.Net;
using System.Text.Json;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>S-UID (ADR-0008 section 8): every authenticated response carries the caller's own <c>userId</c>, in lower-case "D" format.</summary>
[Collection(PostgresCollection.Name)]
public class UserIdInResponsesTests(PostgresFixture postgres)
{
    private static void AssertUserId(JsonElement body, Guid expected)
    {
        var value = body.GetProperty("userId");
        Assert.Equal(JsonValueKind.String, value.ValueKind);
        var text = value.GetString()!;
        Assert.Equal(expected.ToString("D"), text); // Guid.ToString("D") is lower-case
        Assert.Equal(text.ToLowerInvariant(), text);
        Assert.Equal(36, text.Length);
    }

    [Fact]
    public async Task Register_returns_the_new_accounts_user_id()
    {
        await using var host = MfaTestHost.Create(postgres);

        var response = await host.Client.RegisterAsync(TestData.UniqueEmail(), TestData.StrongPassword());

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await response.ReadJsonAsync();
        var sub = MfaTestHost.UserIdOf(body.GetProperty("accessToken").GetString()!);
        AssertUserId(body, sub);
        var user = await host.UserAsync(sub);
        Assert.Equal(user.Id, Guid.Parse(body.GetProperty("userId").GetString()!));
    }

    [Fact]
    public async Task Login_without_mfa_returns_the_callers_user_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, _, _) = await host.RegisterAsync();

        var response = await host.Client.LoginAsync(email, password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadJsonAsync();
        Assert.Equal("authenticated", body.GetProperty("status").GetString());
        AssertUserId(body, userId);
        var accessToken = body.GetProperty("accessToken").GetString()!;
        Assert.Equal(userId, MfaTestHost.UserIdOf(accessToken));

        var me = await host.Client.GetWithBearerAsync(TestData.MeRoute, accessToken);
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Equal(body.GetProperty("userId").GetString(), (await me.ReadJsonAsync()).GetProperty("userId").GetString());
    }

    [Fact]
    public async Task Login_mfa_returns_the_callers_user_id_and_the_challenge_response_has_none()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();

        var challenge = await host.Client.LoginAsync(parent.Email, parent.Password);
        var challengeBody = await challenge.ReadJsonAsync();
        Assert.Equal("mfa_required", challengeBody.GetProperty("status").GetString());
        Assert.False(challengeBody.TryGetProperty("userId", out _));
        Assert.DoesNotContain(parent.UserId.ToString(), challengeBody.GetRawText(), StringComparison.OrdinalIgnoreCase);

        var response = await host.LoginMfaAsync(challengeBody.GetProperty("mfaToken").GetString(), host.CurrentCode(parent.Secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadJsonAsync();
        AssertUserId(body, parent.UserId);
        Assert.Equal(parent.UserId, MfaTestHost.UserIdOf(body.GetProperty("accessToken").GetString()!));
    }

    [Fact]
    public async Task Refresh_returns_the_same_user_id_as_register_and_after_a_second_rotation()
    {
        await using var host = MfaTestHost.Create(postgres);
        var client = host.Factory.CreateManualCookieClient();
        var registered = await client.RegisterAsync(TestData.UniqueEmail(), TestData.StrongPassword());
        var userId = Guid.Parse((await registered.ReadJsonAsync()).GetProperty("userId").GetString()!);

        var first = await client.RefreshAsync(registered.RefreshCookieValue());
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        AssertUserId(await first.ReadJsonAsync(), userId);

        var second = await client.RefreshAsync(first.RefreshCookieValue());
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        var secondBody = await second.ReadJsonAsync();
        AssertUserId(secondBody, userId);
        Assert.Equal(userId, MfaTestHost.UserIdOf(secondBody.GetProperty("accessToken").GetString()!));
    }

    [Fact]
    public async Task Confirm_returns_the_same_user_id_as_before_enrollment()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);

        var response = await host.ConfirmAsync(token, host.CurrentCode(secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadJsonAsync();
        AssertUserId(body, userId);
        Assert.Equal(userId, MfaTestHost.UserIdOf(body.GetProperty("accessToken").GetString()!));
        Assert.True(body.TryGetProperty("recoveryCodes", out _));
    }

    [Fact]
    public async Task Error_bodies_of_register_login_and_login_mfa_never_contain_a_user_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var needle = parent.UserId.ToString();
        var responses = new List<(string Where, HttpResponseMessage Response)>
        {
            ("register 409", await host.Client.RegisterAsync(parent.Email, TestData.StrongPassword())),
            ("login 401", await host.Client.LoginAsync(parent.Email, "Wrong-password-1234")),
            ("login/mfa bad token", await host.LoginMfaAsync("not-a-real-token", "000000")),
        };
        var mfaToken = await host.ChallengeAsync(parent);
        responses.Add(("login/mfa bad code", await host.LoginMfaAsync(mfaToken, host.WrongCode(parent.Secret))));

        Assert.Equal(HttpStatusCode.Conflict, responses[0].Response.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, responses[1].Response.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, responses[2].Response.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, responses[3].Response.StatusCode);

        // 423: the earlier 401 and bad-MFA-code failures also count toward MaxFailedAccessAttempts, so the account
        // is locked within this loop (the last iteration answers 423), and a correct password after it answers 423 too.
        HttpResponseMessage locked = null!;
        for (var i = 0; i < 10; i++)
        {
            locked = await host.Client.LoginAsync(parent.Email, "Wrong-password-1234");
        }

        Assert.Equal((HttpStatusCode)423, locked.StatusCode);
        responses.Add(("login 423", locked));
        var lockedCorrect = await host.Client.LoginAsync(parent.Email, parent.Password);
        Assert.Equal((HttpStatusCode)423, lockedCorrect.StatusCode);
        responses.Add(("login 423 correct password", lockedCorrect));

        foreach (var (where, response) in responses)
        {
            var text = await response.Content.ReadAsStringAsync();
            Assert.False(text.Contains(needle, StringComparison.OrdinalIgnoreCase), where);
            Assert.False(text.Contains("userId", StringComparison.OrdinalIgnoreCase), where);
        }
    }

    [Fact]
    public async Task Refresh_error_bodies_for_an_invalid_and_a_reused_token_contain_no_user_id()
    {
        await using var host = MfaTestHost.Create(postgres);
        var client = host.Factory.CreateManualCookieClient();
        var registered = await client.RegisterAsync(TestData.UniqueEmail(), TestData.StrongPassword());
        var userId = (await registered.ReadJsonAsync()).GetProperty("userId").GetString()!;
        var original = registered.RefreshCookieValue();
        Assert.Equal(HttpStatusCode.OK, (await client.RefreshAsync(original)).StatusCode); // rotates; "original" is now spent

        var invalid = await client.RefreshAsync("not-a-real-refresh-token");
        var reused = await client.RefreshAsync(original);

        foreach (var (where, response) in new[] { ("refresh invalid", invalid), ("refresh reused", reused) })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            var text = await response.Content.ReadAsStringAsync();
            Assert.False(text.Contains(userId, StringComparison.OrdinalIgnoreCase), where);
            Assert.False(text.Contains("userId", StringComparison.OrdinalIgnoreCase), where);
        }
    }

    [Fact]
    public async Task Login_429_body_contains_no_user_id()
    {
        await using var host = MfaTestHost.Create(postgres, new Dictionary<string, string?> { ["Auth:RateLimits:Login:PermitLimit"] = "3" });
        HttpResponseMessage? limited = null;
        for (var i = 0; i < 10 && limited is null; i++)
        {
            var response = await host.Client.LoginAsync(TestData.UniqueEmail(), "Wrong-password-1234");
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                limited = response;
            }
        }

        Assert.NotNull(limited);
        Assert.DoesNotContain("userId", await limited.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Contract_shapes_MfaRequiredResponse_has_no_user_id_or_session_id_and_the_authenticated_records_have_only_user_id()
    {
        Assert.Null(typeof(MfaRequiredResponse).GetProperty("UserId"));
        Assert.Null(typeof(MfaRequiredResponse).GetProperty("SessionId"));
        Assert.Equal(typeof(Guid), typeof(AuthenticatedResponse).GetProperty("UserId")?.PropertyType);
        Assert.Equal(typeof(Guid), typeof(TotpEnrolledResponse).GetProperty("UserId")?.PropertyType);
        Assert.Null(typeof(AuthenticatedResponse).GetProperty("SessionId"));
        Assert.Null(typeof(TotpEnrolledResponse).GetProperty("SessionId"));
    }
}
