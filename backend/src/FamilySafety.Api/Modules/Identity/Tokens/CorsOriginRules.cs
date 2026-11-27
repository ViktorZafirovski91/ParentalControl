namespace FamilySafety.Api.Modules.Identity.Tokens;

/// <summary>
/// Validates <c>Auth:Cors:AllowedOrigins</c> (ADR-0001 M4): exact origins only. Rejects <c>*</c>, anything with
/// a path, query, fragment or user info, and non-https origins outside Development.
/// </summary>
public static class CorsOriginRules
{
    public static IReadOnlyList<string> Validate(IReadOnlyList<string>? origins, bool isDevelopment)
    {
        const string path = "Auth:Cors:AllowedOrigins";
        var failures = new List<string>();
        if (origins is null)
        {
            return failures;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < origins.Count; i++)
        {
            var origin = origins[i];
            var entry = $"{path}:{i}";
            if (string.IsNullOrWhiteSpace(origin) || origin.Contains('*', StringComparison.Ordinal))
            {
                failures.Add($"{entry} must be an exact origin; wildcards are not allowed.");
                continue;
            }

            if (!IsExactOrigin(origin, out var scheme))
            {
                failures.Add($"{entry} must be an origin of the form scheme://host[:port] without path, query, or fragment.");
                continue;
            }

            if (scheme != Uri.UriSchemeHttps && !isDevelopment)
            {
                failures.Add($"{entry} must use https outside Development.");
            }

            if (!seen.Add(origin))
            {
                failures.Add($"{entry} is listed twice.");
            }
        }

        return failures;
    }

    private static bool IsExactOrigin(string origin, out string scheme)
    {
        scheme = string.Empty;
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            return false;
        }

        scheme = uri.Scheme;

        // Uri reports "/" as the path for both "https://a.test" and "https://a.test/"; the browser's Origin
        // header never has a trailing slash, so the configured string must equal the serialized origin exactly.
        return string.Equals(origin, uri.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
    }
}
