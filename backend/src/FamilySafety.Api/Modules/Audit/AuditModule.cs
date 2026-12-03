using FamilySafety.Api.Infrastructure.Options;

namespace FamilySafety.Api.Modules.Audit;

public static class AuditModule
{
    public static IServiceCollection AddAuditModule(this IServiceCollection services)
    {
        services.AddValidatedOptions<AuditOptions>(AuditOptions.SectionPath);
        services.AddHttpContextAccessor();
        services.AddSingleton<AuditSchemaRegistry>();
        services.AddScoped<IAuditLog, AuditLog>();

        // Build the registry at startup, so a duplicate registration (thrown by the registry constructor) or a host
        // with no schemas at all fails on start instead of at the first audit write. This check only verifies
        // Count > 0: it cannot tell that one event type is missing. A missing registration is guarded by the
        // schema-matrix tests in AuditSchemaTests (every Identity event type has exactly one schema; the running
        // host registers exactly those schemas).
        services.AddOptions<AuditSchemaStartupCheck>()
            .Validate<AuditSchemaRegistry>((_, registry) => registry.Schemas.Count > 0, "No audit event schemas are registered.")
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Registers a module's audit event schemas (ADR-0005 decision 4, L2). Every event type a module records must be
    /// registered here; an event type registered twice fails startup.
    /// </summary>
    public static IServiceCollection AddAuditSchemas(this IServiceCollection services, IEnumerable<AuditEventSchema> schemas)
    {
        ArgumentNullException.ThrowIfNull(schemas);
        foreach (var schema in schemas)
        {
            services.AddSingleton(schema);
        }

        return services;
    }

    /// <summary>Options marker that only exists to run the registry check on start.</summary>
    internal sealed class AuditSchemaStartupCheck;
}
