using FamilySafety.Api.Modules.Identity.Tokens;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Startup check that the Data Protection key-ring directory (<c>Auth:DataProtection:KeysPath</c>) exists or can be
/// created, and is writable (ADR-0002 "Secret storage", QA S6S7-2, security L-7). Runs with the
/// <see cref="AuthOptions"/> validation, so <c>ValidateOnStart</c> fails startup.
/// <para>
/// Why: a read-only or missing mount would otherwise start fine, then fail at the first key creation or rotation;
/// worse, a key created only in memory protects TOTP secrets that become undecryptable at the next restart. A path
/// that names a file fails as well. Writability is proven by creating, writing, and deleting a probe file.
/// </para>
/// <para>
/// Messages never contain the path or an exception message (which would contain the path): the configuration key
/// is enough to find the setting. Missing or relative paths are reported by <see cref="AuthOptionsValidator"/>.
/// </para>
/// </summary>
public sealed class KeyRingDirectoryValidator : IValidateOptions<AuthOptions>
{
    public const string PathIsFileMessage =
        "Auth:DataProtection:KeysPath points to a file; it must be a directory for the Data Protection key ring.";

    public const string NotWritableMessage =
        "Auth:DataProtection:KeysPath is not a writable directory: it could not be created, or a probe file could not be written and deleted there. Check the volume mount and its permissions.";

    private const string ProbePrefix = ".write-probe-";

    public ValidateOptionsResult Validate(string? name, AuthOptions options)
    {
        var path = options.DataProtection?.KeysPath;
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
        {
            return ValidateOptionsResult.Skip;
        }

        if (File.Exists(path))
        {
            return ValidateOptionsResult.Fail(PathIsFileMessage);
        }

        return IsWritableDirectory(path) ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(NotWritableMessage);
    }

    private static bool IsWritableDirectory(string path)
    {
        try
        {
            Directory.CreateDirectory(path);
            var probe = Path.Combine(path, ProbePrefix + Guid.NewGuid().ToString("N"));
            using (var stream = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.WriteByte(0);
                stream.Flush(flushToDisk: true);
            }

            File.Delete(probe);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException)
        {
            return false;
        }
    }
}
