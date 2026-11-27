namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Fixed, public JWT keys for the test hosts (ADR-0001: "a fixed test key injected by the test factory"). The
/// API refuses <see cref="PrimarySecret"/> outside Development/Testing by its SHA-256 fingerprint.
/// </summary>
public static class TestSigningKeys
{
    public const string PrimaryKeyId = "test-2026-11";
    public const string PrimarySecret = "aG39Wu7BJ4OPUy19HXHvzqKxBLocxbbKyN/M3fgEWqpdyBmlCdZcHbyHJ3wFCBdh";

    /// <summary>A second valid-looking key that the test hosts do not know (wrong-key tests, production config).</summary>
    public const string OtherSecret = "J1GD5NZuov7D4niF4f5JgFpPkaBZVJVj6LbE827YovtBBh74finSJfg64rhhzuEW";

    public const string Issuer = "familysafety-api";
    public const string Audience = "familysafety-dashboard";
}
