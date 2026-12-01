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
/// that names a file fails as well. Writability is proven by creating and writing a probe file. Deleting the probe
/// afterwards is best effort: a delete that fails (an antivirus or indexer holding the file, a mount that allows
/// create but not delete) does not make the directory unusable for the key ring, so it never fails startup. A probe
/// whose write or flush failed after creation is deleted best effort before the not-writable failure is reported, and
/// a successful probe also sweeps stale probe files left by earlier runs (best effort, older than
/// <see cref="StaleProbeAge"/> so a concurrent startup's live probe is never touched).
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
        "Auth:DataProtection:KeysPath is not a writable directory: it could not be created, or a probe file could not be created and written there. Check the volume mount and its permissions.";

    internal const string ProbePrefix = ".write-probe-";

    private readonly ILogger<KeyRingDirectoryValidator> _logger;
    private readonly Action<string> _deleteProbe;
    private readonly Action<Stream> _writeProbe;

    internal static readonly TimeSpan StaleProbeAge = TimeSpan.FromMinutes(10);

    public KeyRingDirectoryValidator(ILogger<KeyRingDirectoryValidator> logger)
        : this(logger, File.Delete)
    {
    }

    /// <param name="deleteProbe">Test seam for the best-effort delete; production uses <see cref="File.Delete"/>.</param>
    /// <param name="writeProbe">Test seam for the write and flush of the probe; production writes one byte and flushes to disk.</param>
    internal KeyRingDirectoryValidator(ILogger<KeyRingDirectoryValidator> logger, Action<string> deleteProbe, Action<Stream>? writeProbe = null)
    {
        _logger = logger;
        _deleteProbe = deleteProbe;
        _writeProbe = writeProbe ?? WriteAndFlush;
    }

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

        if (!TryWriteProbe(path, out var probe))
        {
            return ValidateOptionsResult.Fail(NotWritableMessage);
        }

        TryDeleteProbe(probe);
        SweepStaleProbes(path);
        return ValidateOptionsResult.Success;
    }

    private static void WriteAndFlush(Stream stream)
    {
        stream.WriteByte(0);
        if (stream is FileStream file)
        {
            file.Flush(flushToDisk: true);
        }
        else
        {
            stream.Flush();
        }
    }

    private bool TryWriteProbe(string path, out string probe)
    {
        probe = Path.Combine(path, ProbePrefix + Guid.NewGuid().ToString("N"));
        var created = false;
        try
        {
            Directory.CreateDirectory(path);
            using (var stream = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                _writeProbe(stream);
            }

            return true;
        }
        catch (Exception ex) when (IsFileSystemFailure(ex))
        {
            // The stream is closed by now. Do not leave the half-written probe behind; failing to delete is only logged.
            if (created)
            {
                TryDeleteProbe(probe);
            }

            return false;
        }
    }

    /// <summary>Best effort: probes from earlier runs whose own delete failed would otherwise accumulate.</summary>
    private void SweepStaleProbes(string path)
    {
        try
        {
            var cutoff = DateTime.UtcNow - StaleProbeAge;
            foreach (var file in Directory.EnumerateFiles(path, ProbePrefix + "*"))
            {
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                {
                    TryDeleteProbe(file);
                }
            }
        }
        catch (Exception ex) when (IsFileSystemFailure(ex))
        {
            IdentityLog.KeyRingProbeNotDeleted(_logger, ex.GetType().Name);
        }
    }

    private void TryDeleteProbe(string probe)
    {
        try
        {
            _deleteProbe(probe);
        }
        catch (Exception ex) when (IsFileSystemFailure(ex))
        {
            IdentityLog.KeyRingProbeNotDeleted(_logger, ex.GetType().Name);
        }
    }

    private static bool IsFileSystemFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException;
}
