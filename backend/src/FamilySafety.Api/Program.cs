using FamilySafety.Api.Infrastructure.Http;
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

builder.Services.AddControllers();
builder.Services.AddApiProblemDetails();
builder.Services.AddApiRateLimiting();

builder.Services.AddValidatedOptions<DatabaseOptions, DatabaseOptionsValidator>(DatabaseOptions.SectionPath);

// The connection is opened lazily, so the app (and its smoke tests) start without a database.
// EnableSensitiveDataLogging stays off in every environment (ADR-0001 logging rules).
builder.Services.AddDbContext<AppDbContext>((services, options) =>
    options.UseNpgsql(services.GetRequiredService<IOptions<DatabaseOptions>>().Value.Default));

builder.Services.AddAuditModule();
builder.Services.AddIdentityModule();

var app = builder.Build();

app.UseNoStoreFor(AuthEndpoints.RoutePrefix);
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseHttpsRedirection();
app.UseRateLimiter();
app.UseRequestBodyLimitFor(AuthEndpoints.RoutePrefix, AuthEndpoints.MaxRequestBodyBytes);
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapAuthEndpoints();
app.MapControllers();

app.Run();

// Exposed for WebApplicationFactory in integration tests.
public partial class Program;
