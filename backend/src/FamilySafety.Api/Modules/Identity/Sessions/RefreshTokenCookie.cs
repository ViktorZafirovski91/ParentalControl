namespace FamilySafety.Api.Modules.Identity.Sessions;

/// <summary>
/// The only carrier of the refresh token (ADR-0001): <c>__Secure-fs_rt</c>; HttpOnly; Secure; SameSite=Strict;
/// Path=/api/auth; Max-Age = time until the session's absolute expiry. Never in a response body.
/// </summary>
public static class RefreshTokenCookie
{
    public const string Name = "__Secure-fs_rt";
    public const string Path = "/api/auth";

    /// <summary>Deletes the cookie (same name, path, and flags, so the browser matches and the prefix rules hold).</summary>
    public static void Clear(HttpResponse response) =>
        response.Cookies.Delete(Name, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = Path,
            IsEssential = true,
        });

    public static string? Read(HttpRequest request) => request.Cookies[Name];

    /// <summary>Max-Age is measured from the instant the session or token was issued, so it equals the configured lifetime.</summary>
    public static void Append(HttpResponse response, IssuedSession issued)
    {
        var maxAge = issued.Session.AbsoluteExpiresAt - issued.IssuedAt;
        response.Cookies.Append(Name, issued.RefreshToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = Path,
            MaxAge = maxAge > TimeSpan.Zero ? maxAge : TimeSpan.Zero,
            IsEssential = true,
        });
    }
}
