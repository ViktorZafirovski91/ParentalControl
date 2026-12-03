using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Network;
using FamilySafety.Api.Infrastructure.Options;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Endpoints;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// All "now" values come from here so tests can substitute FakeTimeProvider (ADR-0003/0004).
builder.Services.AddSingleton(TimeProvider.System);

// G-testing-env (ADR-0005): the Testing environment is honoured only inside the test factory.
builder.Services.AddEnvironmentGuard();

builder.Services.AddControllers();
builder.Services.AddApiProblemDetails();
builder.Services.AddApiRateLimiting();
builder.Services.AddForwardedHeadersSettings();
builder.Services.AddTransportSecurity();

builder.Services.AddValidatedOptions<DatabaseOptions, DatabaseOptionsValidator>(DatabaseOptions.SectionPath);

// The connection is opened lazily, so the app (and its smoke tests) start without a database.
// EnableSensitiveDataLogging stays off in every environment (ADR-0001 logging rules).
builder.Services.AddDbContext<AppDbContext>((services, options) =>
    options.UseNpgsql(services.GetRequiredService<IOptions<DatabaseOptions>>().Value.Default));

builder.Services.AddAuditModule();
builder.Services.AddIdentityModule();

var app = builder.Build();

// First, so every later component (rate limiter, audit, sessions) sees the resolved client address (ADR-0001 M1).
app.UseConfiguredForwardedHeaders();
app.UseNoStoreFor(AuthEndpoints.RoutePrefix);
app.UseNoStoreFor(MeEndpoints.Route);
app.UseExceptionHandler();
app.UseStatusCodePages();
// L4 (ADR-0005): HSTS outside Development/Testing; AllowedHosts filtering is added by the framework ahead of everything.
app.UseConfiguredHsts();
app.UseHttpsRedirection();
app.UseRouting();
app.UseCors();
// Precedence (ADR-0001 C2): rate limit (429), then body cap (413), then authentication/authorization, then CSRF (403).
app.UseRateLimiter();
app.UseRequestBodyLimitFor(AuthEndpoints.RoutePrefix, AuthEndpoints.MaxRequestBodyBytes);
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapIdentityEndpoints();
app.MapControllers();

app.Run();

// Exposed for WebApplicationFactory in integration tests.
public partial class Program;
