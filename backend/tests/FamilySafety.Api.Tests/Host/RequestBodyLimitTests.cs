using System.Net;
using System.Text;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Host;

/// <summary>The 8 KB body cap on /api/auth/* (413 payload_too_large problem, no-store, no echo). No database needed.</summary>
public sealed class RequestBodyLimitTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private const string Marker = "zz9bodylimit";

    private readonly HttpClient _client = factory.CreateApiClient();

    /// <summary>A registration body of exactly <paramref name="totalBytes"/> UTF-8 bytes, padded through an ignored property.</summary>
    private static string BodyOfSize(int totalBytes)
    {
        const string prefix = "{\"email\":\"\",\"password\":\"\",\"pad\":\"" + Marker;
        const string suffix = "\"}";
        var body = prefix + new string('x', totalBytes - prefix.Length - suffix.Length) + suffix;
        Assert.Equal(totalBytes, Encoding.UTF8.GetByteCount(body));
        return body;
    }

    [Fact]
    public async Task Body_at_the_limit_reaches_the_endpoint()
    {
        var response = await _client.PostAsync(TestData.RegisterRoute,
            new StringContent(BodyOfSize(AuthEndpoints.MaxRequestBodyBytes), Encoding.UTF8, "application/json"));

        // Validation failure from the endpoint, so the body was read and bound.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ProblemCodes.ValidationFailed, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Body_one_byte_over_the_limit_is_413_problem_with_no_store_and_no_echo()
    {
        var response = await _client.PostAsync(TestData.RegisterRoute,
            new StringContent(BodyOfSize(AuthEndpoints.MaxRequestBodyBytes + 1), Encoding.UTF8, "application/json"));

        await AssertPayloadTooLarge(response);
    }

    [Fact]
    public async Task Body_of_unknown_length_over_the_limit_is_413()
    {
        // No Content-Length (chunked), so the cap must be enforced while reading.
        var bytes = Encoding.UTF8.GetBytes(BodyOfSize(AuthEndpoints.MaxRequestBodyBytes * 4));
        using var content = new UnknownLengthContent(bytes);

        var response = await _client.PostAsync(TestData.RegisterRoute, content);

        await AssertPayloadTooLarge(response);
    }

    [Fact]
    public async Task Body_of_unknown_length_under_the_limit_reaches_the_endpoint()
    {
        using var content = new UnknownLengthContent(Encoding.UTF8.GetBytes("{\"email\":\"\",\"password\":\"\"}"));

        var response = await _client.PostAsync(TestData.RegisterRoute, content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ProblemCodes.ValidationFailed, (await response.ReadJsonAsync()).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Limit_does_not_apply_outside_api_auth()
    {
        // /health has no POST endpoint: 405, not 413, proves the cap did not run for this path.
        var response = await _client.PostAsync("/health",
            new StringContent(BodyOfSize(AuthEndpoints.MaxRequestBodyBytes * 2), Encoding.UTF8, "application/json"));

        Assert.NotEqual(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    private static async Task AssertPayloadTooLarge(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(Marker, response + raw, StringComparison.OrdinalIgnoreCase);
        var problem = await response.ReadJsonAsync();
        Assert.Equal(ProblemCodes.PayloadTooLarge, problem.GetProperty("code").GetString());
        Assert.Equal(ApiProblem.TypeBaseUri + ProblemCodes.PayloadTooLarge, problem.GetProperty("type").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
    }

    private sealed class UnknownLengthContent : HttpContent
    {
        private readonly byte[] _bytes;

        public UnknownLengthContent(byte[] bytes)
        {
            _bytes = bytes;
            Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(_bytes, 0, _bytes.Length);

        protected override bool TryComputeLength(out long length)
        {
            length = -1;
            return false;
        }
    }
}
