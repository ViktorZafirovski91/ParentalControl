using System.Threading.RateLimiting;
using FamilySafety.Api.Infrastructure.Http;
using FamilySafety.Api.Infrastructure.Options;
using FamilySafety.Api.Infrastructure.Persistence;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Authorization;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Endpoints;
using FamilySafety.Api.Modules.Identity.Lockout;
using FamilySafety.Api.Modules.Identity.Login;
using FamilySafety.Api.Modules.Identity.Mfa;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using FamilySafety.Api.Modules.Identity.Passwords;
using FamilySafety.Api.Modules.Identity.RateLimiting;
using FamilySafety.Api.Modules.Identity.Registration;
using FamilySafety.Api.Modules.Identity.Sessions;
using FamilySafety.Api.Modules.Identity.Tokens;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity;

public static class IdentityModule
{
    /// <summary>Preflight responses may be cached this long (ADR-0001 M4).</summary>
    public static readonly TimeSpan CorsPreflightMaxAge = TimeSpan.FromMinutes(10);

    public static readonly string LockoutDurationMessage =
        $"Identity lockout duration must be positive and at most the audit retryAfterSeconds cap ({IdentityAuditSchemas.MaxRetryAfterSeconds} s).";

    /// <summary>Startup rule: 0 &lt; lockout duration &lt;= <see cref="IdentityAuditSchemas.MaxRetryAfterSeconds"/>.</summary>
    public static bool LockoutFitsAuditSchema(IdentityOptions options) =>
        options.Lockout.DefaultLockoutTimeSpan > TimeSpan.Zero
        && options.Lockout.DefaultLockoutTimeSpan <= TimeSpan.FromSeconds(IdentityAuditSchemas.MaxRetryAfterSeconds);

    public static IServiceCollection AddIdentityModule(this IServiceCollection services)
    {
        services.AddValidatedOptions<AuthRateLimitOptions, AuthRateLimitOptionsValidator>(AuthRateLimitOptions.SectionPath);
        services.AddValidatedOptions<AuthOptions, AuthOptionsValidator>(AuthOptions.SectionPath);
        services.AddValidatedOptions<SupportOptions, SupportOptionsValidator>(SupportOptions.SectionPath);

        // Second SupportOptions validator (same ValidateOnStart): no operator ids outside Development/Testing until the
        // operator-authenticated invocation path exists (ADR-0005 decision 4 R7, S8b gate L-2).
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<SupportOptions>, SupportEnvironmentGuard>());
        services.AddAuditSchemas(IdentityAuditSchemas.All);

        // Second AuthOptions validator (same ValidateOnStart): the key-ring directory must exist or be creatable and
        // be writable. Kept apart from AuthOptionsValidator because it touches the file system.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<AuthOptions>, KeyRingDirectoryValidator>());

        // No AddSignInManager (ADR-0001 H1): its password check calls a TwoFactorRememberMe cookie scheme this
        // host does not have, which throws for every MFA user. The password step lives on UserManager.
        services.AddIdentityCore<ParentUser>(ConfigureIdentity)
            .AddEntityFrameworkStores<AppDbContext>()
            .AddPasswordValidator<PasswordPolicyValidator>();

        // The lockout duration bounds retryAfterSeconds of auth.lockout.started. Keep it within the audit rule, or a
        // lockout would make the audit write throw and roll the counter back (ADR-0005 decision 4, S8b gate L-1).
        services.AddOptions<IdentityOptions>()
            .Validate(LockoutFitsAuditSchema, LockoutDurationMessage)
            .ValidateOnStart();

        services.AddSingleton<SigningKeyRing>();
        services.AddSingleton<AccessTokenIssuer>();
        services.AddScoped<SessionIssuer>();
        services.AddScoped<SessionRevocation>();
        services.AddScoped<SessionRefresh>();
        services.AddScoped<ParentLogout>();
        services.AddScoped<ParentRegistration>();
        services.AddScoped<ParentLogin>();
        services.AddSingleton<DummyPasswordHash>();
        services.AddScoped<AccountAttemptGuard>();
        services.AddOptions<AccountAttemptOptions>()
            .Validate(
                o => o.RowLockTimeout >= AccountAttemptOptions.MinRowLockTimeout && o.RowLockTimeout <= AccountAttemptOptions.MaxRowLockTimeout,
                AccountAttemptOptions.InvalidTimeoutMessage)
            .ValidateOnStart();
        services.AddScoped<ICurrentParent, CurrentParent>();
        services.AddScoped<ParentMfaLogin>();
        services.AddScoped<MfaCodeVerifier>();
        services.AddScoped<TotpEnrollment>();
        services.AddScoped<RecoveryCodeRegeneration>();
        services.AddScoped<MfaReset>();
        services.AddSingleton<TotpSecretProtector>();
        AddTotpDataProtection(services);

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
        services.AddSingleton<IConfigureOptions<JwtBearerOptions>, JwtBearerOptionsSetup>();
        services.AddAuthorization(AuthPolicies.Configure);
        services.Replace(ServiceDescriptor.Singleton<IAuthorizationMiddlewareResultHandler, MfaRequiredResultHandler>());

        services.AddCors();
        services.AddOptions<CorsOptions>().Configure<IOptions<AuthOptions>>((cors, auth) =>
            cors.AddDefaultPolicy(policy => policy
                .WithOrigins([.. auth.Value.Cors.AllowedOrigins])
                .AllowCredentials()
                .WithHeaders("Authorization", "Content-Type", CsrfProtection.HeaderName)
                .WithMethods(HttpMethods.Get, HttpMethods.Post)
                .SetPreflightMaxAge(CorsPreflightMaxAge)));

        services.Configure<RateLimiterOptions>(options =>
        {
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
            });
            options.AddPolicy(AuthRateLimitPolicies.Refresh, http =>
            {
                var limit = http.RequestServices.GetRequiredService<IOptions<AuthRateLimitOptions>>().Value.Refresh;
                return RateLimitPartition.GetFixedWindowLimiter(
                    RateLimitingSetup.ClientPartitionKey(http),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = limit.PermitLimit,
                        Window = limit.Window,
                        QueueLimit = 0,
                    });
            });
            options.AddPolicy(AuthRateLimitPolicies.Mfa, http =>
            {
                var limit = http.RequestServices.GetRequiredService<IOptions<AuthRateLimitOptions>>().Value.Mfa;
                return RateLimitPartition.GetFixedWindowLimiter(
                    RateLimitingSetup.ClientPartitionKey(http),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = limit.PermitLimit,
                        Window = limit.Window,
                        QueueLimit = 0,
                    });
            });
            options.AddPolicy(AuthRateLimitPolicies.Login, http =>
            {
                var limit = http.RequestServices.GetRequiredService<IOptions<AuthRateLimitOptions>>().Value.Login;

                // Sliding-window leases carry no RetryAfter metadata; the full window is the conservative wait.
                RateLimitingSetup.SetRetryAfterFallback(http, limit.Window);
                return RateLimitPartition.GetSlidingWindowLimiter(
                    RateLimitingSetup.ClientPartitionKey(http),
                    _ => new SlidingWindowRateLimiterOptions
                    {
                        PermitLimit = limit.PermitLimit,
                        Window = limit.Window,
                        SegmentsPerWindow = limit.SegmentsPerWindow,
                        QueueLimit = 0,
                    });
            });
        });

        return services;
    }

    public static IEndpointRouteBuilder MapIdentityEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapAuthEndpoints();
        app.MapMeEndpoints();
        return app;
    }

    /// <summary>Data Protection application name: keys are shared by every instance of this application.</summary>
    public const string DataProtectionApplicationName = "FamilySafety";

    /// <summary>
    /// ADR-0002 "Secret storage": a stable application name and a file-system key ring at
    /// <c>Auth:DataProtection:KeysPath</c> (a mounted volume). The path is mandatory outside Development
    /// (<see cref="AuthOptionsValidator"/>, validated at startup); without it Development keeps the framework default.
    /// Key-at-rest protection (certificate or KMS) is a pre-production gate.
    /// </summary>
    private static void AddTotpDataProtection(IServiceCollection services)
    {
        services.AddDataProtection().SetApplicationName(DataProtectionApplicationName);
        services.AddOptions<KeyManagementOptions>().Configure<IOptions<AuthOptions>, ILoggerFactory>((keys, auth, loggerFactory) =>
        {
            if (auth.Value.DataProtection.KeysPath is { Length: > 0 } path)
            {
                keys.XmlRepository = new FileSystemXmlRepository(new DirectoryInfo(path), loggerFactory);
            }
        });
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
