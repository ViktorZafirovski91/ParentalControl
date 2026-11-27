namespace FamilySafety.Api.Modules.Identity.Passwords;

/// <summary>
/// Embedded blocklist of commonly used passwords (local-list-only check, ADR-0001; no external HIBP call).
/// Source: SecLists (MIT) "100k-most-used-passwords-NCSC" plus "10k-most-common", reduced to entries of
/// 12–128 characters (shorter ones are already rejected by the length rule), lowercased, deduplicated.
/// Matching is case-insensitive.
/// </summary>
public static class CommonPasswordList
{
    private const string ResourceName = "FamilySafety.Api.Modules.Identity.Passwords.common-passwords.txt";

    private static readonly Lazy<HashSet<string>> Entries = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);

    public static int Count => Entries.Value.Count;

    public static bool Contains(string password) => Entries.Value.Contains(password.ToLowerInvariant());

    private static HashSet<string> Load()
    {
        using var stream = typeof(CommonPasswordList).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Embedded resource '{ResourceName}' is missing.");
        using var reader = new StreamReader(stream);

        var set = new HashSet<string>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 0)
            {
                set.Add(line.ToLowerInvariant());
            }
        }

        return set;
    }
}
