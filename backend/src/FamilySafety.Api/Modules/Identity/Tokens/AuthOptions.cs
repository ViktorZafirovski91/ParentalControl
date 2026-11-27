namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>
/// Bound from <c>Auth</c> (ADR-0001). Secrets (signing keys) are never in committed appsettings: user-secrets in
/// Development, environment or secret store elsewhere, a fixed key injected by the test factory. Validated at
/// startup by <see cref="AuthOptionsValidator"/>. <c>Auth:RateLimits</c> is bound separately.
/// </summary>
public sealed class AuthOptions
{
    public const string SectionPath = "Auth";

    public JwtOptions Jwt { get; set; } = new();

    public SessionLifetimeOptions Session { get; set; } = new();

    public AuthCorsOptions Cors { get; set; } = new();
}

public sealed class JwtOptions
{
    public string Issuer { get; set; } = string.Empty;

    public string Audience { get; set; } = string.Empty;

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Rotation: add the new key as inactive, deploy, flip it to active, remove the old key after one
    /// access-token lifetime. Exactly one key is active (signs); all listed keys verify (by <c>kid</c> only).
    /// </summary>
    public List<SigningKeyOptions> SigningKeys { get; set; } = [];
}

public sealed class SigningKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Base64, at least 32 bytes from a CSPRNG (for example <c>openssl rand -base64 48</c>). Never logged.</summary>
    public string Secret { get; set; } = string.Empty;

    public bool Active { get; set; }
}

public sealed class SessionLifetimeOptions
{
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromDays(7);

    public TimeSpan AbsoluteLifetime { get; set; } = TimeSpan.FromDays(30);

    /// <summary>Absolute lifetime of a session issued before TOTP enrollment (ADR-0002).</summary>
    public TimeSpan PreEnrollmentLifetime { get; set; } = TimeSpan.FromHours(1);

    public TimeSpan RotationGracePeriod { get; set; } = TimeSpan.FromSeconds(15);
}

public sealed class AuthCorsOptions
{
    /// <summary>
    /// Exact origins (scheme + host + port) allowed to call the API with credentials. Empty means no
    /// cross-origin access, which is right for the recommended same-origin topology (ADR-0001 M4).
    /// </summary>
    public List<string> AllowedOrigins { get; set; } = [];
}
