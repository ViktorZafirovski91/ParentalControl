using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>Startup validation of <see cref="AuthOptions"/>. Messages never contain secret values.</summary>
public sealed class AuthOptionsValidator(IHostEnvironment environment) : IValidateOptions<AuthOptions>
{
    public const string TestingEnvironment = "Testing";

    public static readonly TimeSpan MaxAccessTokenLifetime = TimeSpan.FromHours(1);

    public static readonly TimeSpan MaxRotationGracePeriod = TimeSpan.FromSeconds(60);

    public ValidateOptionsResult Validate(string? name, AuthOptions options)
    {
        var failures = new List<string>();
        var jwt = options.Jwt ?? new JwtOptions();
        var session = options.Session ?? new SessionLifetimeOptions();

        if (string.IsNullOrWhiteSpace(jwt.Issuer))
        {
            failures.Add("Auth:Jwt:Issuer is not configured.");
        }

        if (string.IsNullOrWhiteSpace(jwt.Audience))
        {
            failures.Add("Auth:Jwt:Audience is not configured.");
        }

        if (jwt.AccessTokenLifetime <= TimeSpan.Zero || jwt.AccessTokenLifetime > MaxAccessTokenLifetime)
        {
            failures.Add("Auth:Jwt:AccessTokenLifetime must be positive and at most 1 hour.");
        }

        // Development uses its own key from user-secrets; committed test keys are for the test hosts only.
        var allowTestKeys = environment.IsEnvironment(TestingEnvironment);
        failures.AddRange(SigningKeyRules.Validate(jwt.SigningKeys, allowTestKeys));

        if (session.IdleTimeout <= TimeSpan.Zero || session.AbsoluteLifetime <= TimeSpan.Zero
            || session.PreEnrollmentLifetime <= TimeSpan.Zero || session.RotationGracePeriod < TimeSpan.Zero)
        {
            failures.Add("Auth:Session lifetimes must be positive (RotationGracePeriod may be zero).");
        }
        else
        {
            if (session.IdleTimeout > session.AbsoluteLifetime)
            {
                failures.Add("Auth:Session:IdleTimeout must not exceed AbsoluteLifetime.");
            }

            if (session.PreEnrollmentLifetime > session.AbsoluteLifetime)
            {
                failures.Add("Auth:Session:PreEnrollmentLifetime must not exceed AbsoluteLifetime.");
            }
        }

        // A bare "15" binds as 15 days, which would turn the grace window into a reuse-detection hole.
        if (session.RotationGracePeriod < TimeSpan.Zero || session.RotationGracePeriod > MaxRotationGracePeriod)
        {
            failures.Add("Auth:Session:RotationGracePeriod must be between 00:00:00 and 00:01:00 (hh:mm:ss).");
        }

        failures.AddRange(CorsOriginRules.Validate(options.Cors?.AllowedOrigins, environment.IsDevelopment()));

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
