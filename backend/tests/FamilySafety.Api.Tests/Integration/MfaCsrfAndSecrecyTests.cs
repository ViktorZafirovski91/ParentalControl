using System.Net;
using System.Net.Http.Headers;
using System.Text;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace FamilySafety.Api.Tests.Integration;

/// <summary>
/// S6/S7 M4 (CSRF on confirm and <c>login/mfa</c>), the 8 KB body cap on the MFA routes, and the rule that no
/// MFA secret (password, TOTP secret, otpauth URI, codes, recovery codes, mfaToken, tokens, email) is ever logged
/// or written to audit data.
/// </summary>
[Collection(PostgresCollection.Name)]
public class MfaCsrfAndSecrecyTests(PostgresFixture postgres)
{
    private static HttpClient WithoutCsrf(WebApplicationFactory<Program> factory)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });
        client.DefaultRequestHeaders.Remove(CsrfProtection.HeaderName);
        return client;
    }

    [Fact]
    public async Task Confirm_without_the_csrf_header_is_403_and_enables_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, _, password, token, _) = await host.RegisterAsync();
        var secret = await host.StartSetupAsync(token, password);

        var response = await host.PostAsync(MfaTestHost.ConfirmRoute, new { code = host.CurrentCode(secret) }, token, client: WithoutCsrf(host.Factory));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(ProblemCodes.CsrfHeaderMissing, await MfaTestHost.CodeOf(response));
        Assert.Null(response.RefreshCookieHeader());
        Assert.False((await host.UserAsync(userId)).TwoFactorEnabled);
        Assert.Null((await host.SessionsAsync(userId)).Single().RevokedAt);
    }

    [Fact]
    public async Task Login_mfa_without_the_csrf_header_is_403_and_consumes_nothing()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var mfaToken = await host.ChallengeAsync(parent);

        var response = await host.PostAsync(MfaTestHost.LoginMfaRoute, new { mfaToken, code = host.CurrentCode(parent.Secret) },
            client: WithoutCsrf(host.Factory));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(ProblemCodes.CsrfHeaderMissing, await MfaTestHost.CodeOf(response));
        Assert.Null(response.RefreshCookieHeader());
        var challenge = Assert.Single(await host.ChallengesAsync(parent.UserId));
        Assert.Null(challenge.ConsumedAt);
        Assert.Equal(0, challenge.FailedAttempts);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginMfaAsync(mfaToken, host.CurrentCode(parent.Secret))).StatusCode);
    }

    [Fact]
    public async Task Bearer_only_mfa_endpoints_do_not_require_the_csrf_header()
    {
        await using var host = MfaTestHost.Create(postgres);
        var parent = await host.EnrollAsync();
        var (_, _, password, token, _) = await host.RegisterAsync();
        var noCsrf = WithoutCsrf(host.Factory);

        Assert.Equal(HttpStatusCode.OK, (await host.PostAsync(MfaTestHost.SetupRoute, new { currentPassword = password }, token, client: noCsrf)).StatusCode);
        Assert.Equal(HttpStatusCode.OK,
            (await host.PostAsync(MfaTestHost.RegenerateRoute, new { code = host.CurrentCode(parent.Secret) }, parent.AccessToken, client: noCsrf)).StatusCode);
    }

    [Theory]
    [InlineData(MfaTestHost.SetupRoute)]
    [InlineData(MfaTestHost.ConfirmRoute)]
    [InlineData(MfaTestHost.LoginMfaRoute)]
    [InlineData(MfaTestHost.RegenerateRoute)]
    public async Task Oversized_bodies_are_413_on_every_mfa_route(string route)
    {
        await using var host = MfaTestHost.Create(postgres);
        var request = new HttpRequestMessage(HttpMethod.Post, route)
        {
            Content = new StringContent($"{{\"code\":\"{new string('1', AuthEndpoints.MaxRequestBodyBytes)}\"}}", Encoding.UTF8, "application/json"),
        };

        var response = await host.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(ProblemCodes.PayloadTooLarge, await MfaTestHost.CodeOf(response));
    }

    [Fact]
    public async Task Mfa_routes_share_the_auth_mfa_rate_limit()
    {
        await using var host = MfaTestHost.Create(postgres, new Dictionary<string, string?>
        {
            ["Auth:RateLimits:Mfa:PermitLimit"] = "3",
            ["Auth:RateLimits:Mfa:Window"] = "01:00:00",
        });
        var (_, _, password, token, _) = await host.RegisterAsync();

        var statuses = new List<HttpStatusCode>
        {
            (await host.LoginMfaAsync("unknown", "123456")).StatusCode,
            (await host.SetupAsync(token, password)).StatusCode,
            (await host.ConfirmAsync(token, "123456")).StatusCode,
        };
        var limited = await host.RegenerateAsync(token, "123456");

        Assert.DoesNotContain((HttpStatusCode)429, statuses);
        Assert.Equal((HttpStatusCode)429, limited.StatusCode);
        Assert.Equal(ProblemCodes.RateLimited, await MfaTestHost.CodeOf(limited));
        Assert.NotNull(limited.Headers.RetryAfter);
    }

    [Fact]
    public async Task No_mfa_secret_reaches_the_logs_or_the_audit_trail()
    {
        await using var host = MfaTestHost.Create(postgres);
        var (userId, email, password, preToken, preCookie) = await host.RegisterAsync();
        var setup = await (await host.SetupAsync(preToken, password)).ReadJsonAsync();
        var secret = setup.GetProperty("secret").GetString()!;
        var otpauthUri = setup.GetProperty("otpauthUri").GetString()!;
        var wrongConfirm = host.WrongCode(secret);
        await host.ConfirmAsync(preToken, wrongConfirm);
        var confirmCode = host.CurrentCode(secret);
        var confirm = await host.ConfirmAsync(preToken, confirmCode);
        var confirmBody = await confirm.ReadJsonAsync();
        var recoveryCodes = confirmBody.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToList();
        var mfaAccessToken = confirmBody.GetProperty("accessToken").GetString()!;
        var parent = new EnrolledParent(userId, email, password, secret, mfaAccessToken, confirm.RefreshCookieValue(), recoveryCodes, preToken, preCookie);
        host.NextStep();

        var mfaToken = await host.ChallengeAsync(parent);
        var wrongLogin = host.WrongCode(secret);
        await host.LoginMfaAsync(mfaToken, wrongLogin);
        var loginCode = host.CurrentCode(secret);
        var login = await host.LoginMfaAsync(mfaToken, loginCode);
        var loginToken = (await login.ReadJsonAsync()).GetProperty("accessToken").GetString()!;
        var mfaToken2 = await host.ChallengeAsync(parent);
        var recoveryLogin = await host.LoginMfaAsync(mfaToken2, recoveryCode: recoveryCodes[1]);
        host.NextStep();
        var regenerateCode = host.CurrentCode(secret);
        var regenerated = await (await host.RegenerateAsync(loginToken, regenerateCode)).ReadJsonAsync();
        var newCodes = regenerated.GetProperty("recoveryCodes").EnumerateArray().Select(c => c.GetString()!).ToList();

        var secrets = new List<string>
        {
            password, secret, otpauthUri, email, wrongConfirm, confirmCode, wrongLogin, loginCode, regenerateCode, mfaToken, mfaToken2,
            preToken, preCookie, mfaAccessToken, parent.Cookie, loginToken, login.RefreshCookieValue(), recoveryLogin.RefreshCookieValue(),
            Uri.EscapeDataString(email),
        };
        secrets.AddRange(recoveryCodes);
        secrets.AddRange(recoveryCodes.Select(c => c.Replace("-", "")));
        secrets.AddRange(newCodes);
        secrets.AddRange(newCodes.Select(c => c.Replace("-", "")));

        // Whole-token matches: a six-digit code can occur by chance inside a hex trace id (for example "000000"
        // inside "ParentId:0000000000000000"), which is not a leak of the code.
        var logs = host.Logs.AllText();
        var leaked = secrets.Where(s => ContainsToken(logs, s)).Select(s => secrets.IndexOf(s)).ToList();
        Assert.True(leaked.Count == 0, "secrets found in logs (index in the list): " + string.Join(", ", leaked));
        var audit = string.Join('\n', (await host.AuditAsync(userId)).Select(e => e.Data));
        Assert.DoesNotContain(secrets, s => ContainsToken(audit, s));
        Assert.Contains("bad_code", audit, StringComparison.Ordinal); // the trail is there, just without secrets
    }

    private static bool ContainsToken(string text, string value) =>
        System.Text.RegularExpressions.Regex.IsMatch(
            text, $"(?<![0-9A-Za-z]){System.Text.RegularExpressions.Regex.Escape(value)}(?![0-9A-Za-z])",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
}
