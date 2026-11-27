using FamilySafety.Api.Infrastructure.Options;

namespace FamilySafety.Api.Modules.Audit;

public static class AuditModule
{
    public static IServiceCollection AddAuditModule(this IServiceCollection services)
    {
        services.AddValidatedOptions<AuditOptions>(AuditOptions.SectionPath);
        services.AddHttpContextAccessor();
        services.AddScoped<IAuditLog, AuditLog>();
        return services;
    }
}
