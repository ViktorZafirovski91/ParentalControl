using System.Threading.RateLimiting;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Options;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.RateLimiting;
using FamilySafety.Api.Modules.Identity.Registration;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity;

public static class IdentityModule
{
    public static IServiceCollection AddIdentityModule(this IServiceCollection services)
    {
        services.AddValidatedOptions<AuthRateLimitOptions, AuthRateLimitOptionsValidator>(AuthRateLimitOptions.SectionPath);

        services.AddIdentityCore<ParentUser>(ConfigureIdentity)
            .AddSignInManager()
            .AddEntityFrameworkStores<AppDbContext>()
            .AddPasswordValidator<PasswordPolicyValidator>();

        // SignInManager depends on the authentication services; schemes are added with token issuance.
        services.AddAuthentication();

        services.AddScoped<ParentRegistration>();

        services.Configure<RateLimiterOptions>(options =>
            options.AddPolicy(AuthRateLimitPolicies.Register, http =>
            {
                var limit = http.RequestServices.GetRequiredService<IOptions<AuthRateLimitOptions>>().Value.Register;
                return RateLimitPartition.GetFixedWindowLimiter(
                    RateLimitingSetup.ClientPartitionKey(http),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = limit.PermitLimit,
                        Window = limit.Window,
                        QueueLimit = 0,
                    });
            }));

        return services;
    }

    private static void ConfigureIdentity(IdentityOptions options)
    {
        // UserName = Email (ADR-0001). Emails are validated by EmailAddressRules, so the username character
        // allow-list is disabled; otherwise valid addresses (for example with an apostrophe) would be rejected.
        options.User.RequireUniqueEmail = true;
        options.User.AllowedUserNameCharacters = string.Empty;

        // NIST SP 800-63B style: length plus blocklist (PasswordPolicyValidator), no composition rules.
        options.Password.RequiredLength = PasswordPolicy.MinLength;
        options.Password.RequireDigit = false;
        options.Password.RequireLowercase = false;
        options.Password.RequireUppercase = false;
        options.Password.RequireNonAlphanumeric = false;
        options.Password.RequiredUniqueChars = 1;

        options.Lockout.MaxFailedAccessAttempts = 10;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        options.Lockout.AllowedForNewUsers = true;
    }
}
