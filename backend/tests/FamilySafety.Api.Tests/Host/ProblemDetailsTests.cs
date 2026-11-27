using System.Net;
using System.Text;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>Host-level behaviour that needs no database: the problem contract every client relies on.</summary>
public sealed class ProblemDetailsTests : IClassFixture<NoDatabaseApiFactory>
{
    private readonly HttpClient _client;

    public ProblemDetailsTests(NoDatabaseApiFactory factory) => _client = factory.CreateApiClient();

    [Fact]
    public async Task Unknown_route_returns_problem_with_code_type_and_trace_id()
    {
        // An authenticated MFA parent: anonymous callers get a bare 401 for unknown routes (fallback policy).
        var response = await _client.GetWithBearerAsync("/api/does-not-exist", new TokenForge().Create());

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.NotFound, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.NotFound, problem.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
    }

    [Fact]
    public async Task Validation_problem_carries_field_errors_and_stable_code()
    {
        var response = await _client.RegisterAsync("not-an-email", "");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.ValidationFailed, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.ValidationFailed, problem.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
        var errors = problem.GetProperty("errors");
        Assert.Equal("InvalidEmail", errors.GetProperty("email")[0].GetString());
        Assert.Equal("PasswordRequired", errors.GetProperty("password")[0].GetString());
    }

    [Fact]
    public async Task Malformed_json_body_returns_invalid_request_problem()
    {
        var response = await _client.PostAsync(
            TestData.RegisterRoute,
            new StringContent("{ \"email\": ", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.InvalidRequest, problem.GetProperty("code").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
    }

    [Fact]
    public async Task Empty_body_is_a_validation_failure_for_both_fields()
    {
        var response = await _client.PostAsync(
            TestData.RegisterRoute,
            new StringContent("{}", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var errors = (await response.ReadJsonAsync()).GetProperty("errors");
        Assert.Equal("EmailRequired", errors.GetProperty("email")[0].GetString());
        Assert.Equal("PasswordRequired", errors.GetProperty("password")[0].GetString());
    }

    [Fact]
    public async Task Auth_responses_are_never_cached_even_on_errors()
    {
        var response = await _client.RegisterAsync("", "");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Oversized_password_is_rejected_before_hashing()
    {
        // Over PasswordPolicy.MaxLength but under the 8 KB body cap, so the endpoint (not the body limit) rejects it.
        var response = await _client.RegisterAsync(TestData.UniqueEmail(), new string('x', 5_000));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var errors = (await response.ReadJsonAsync()).GetProperty("errors");
        Assert.Equal("PasswordTooLong", errors.GetProperty("password")[0].GetString());
    }
}
