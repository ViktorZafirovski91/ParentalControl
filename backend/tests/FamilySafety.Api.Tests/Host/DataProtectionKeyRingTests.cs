using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Tests.Host;

/// <summary>
/// ADR-0002 "Secret storage": the Data Protection key ring is persisted to <c>Auth:DataProtection:KeysPath</c>,
/// proven by a test rather than assumed from configuration (security M-A), and startup fails fast when that
/// directory is a file, cannot be created, or is not writable (QA S6S7-2, security L-7). Every host here uses its
/// own fresh directory (never the shared test key ring) and no database.
/// </summary>
public sealed class DataProtectionKeyRingTests : IDisposable
{
    private readonly List<string> _directories = [];

    public void Dispose()
    {
        foreach (var directory in _directories)
        {
            try
            {
                if (Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
                else if (File.Exists(directory))
                {
                    File.Delete(directory);
                }
            }
            catch (IOException)
            {
                // Best effort: a leftover temp directory must not fail the test run.
            }
        }
    }

    /// <summary>A path under the temp directory that does not exist yet (deleted after the test).</summary>
    private string FreshPath()
    {
        var path = Path.Combine(Path.GetTempPath(), "familysafety-tests", "dp-keyring-probe", Guid.NewGuid().ToString("N"));
        _directories.Add(path);
        return path;
    }

    private static ApiFactory HostOn(string keysPath) => new(ApiFactory.UnreachableDatabase, new Dictionary<string, string?>
    {
        ["Auth:DataProtection:KeysPath"] = keysPath,
    });

    private static string StartupFailure(string keysPath)
    {
        using var factory = HostOn(keysPath);
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        return StartupValidationTests.AllMessages(ex);
    }

    // ----- persistence proof -----

    [Fact]
    public void A_fresh_key_ring_path_receives_the_key_file_on_first_protect_and_is_the_configured_repository()
    {
        var path = FreshPath();
        Directory.CreateDirectory(path);
        Assert.Empty(Directory.GetFiles(path));

        using var factory = HostOn(path);
        _ = factory.CreateClient(); // startup (including the writability probe) succeeds on an empty directory

        // The framework's hosted service may already create the key at startup; either way, after a Protect the
        // key that protected the value must be on disk in this directory (not only in memory).
        var userId = Guid.NewGuid();
        var protector = factory.Services.GetRequiredService<TotpSecretProtector>();
        var ciphertext = protector.Protect(userId, [1, 2, 3, 4]);

        Assert.NotEmpty(ciphertext);
        Assert.Single(Directory.GetFiles(path, "key-*.xml"));
        Assert.Empty(Directory.GetFiles(path, ".write-probe-*")); // the startup probe cleaned up after itself

        var repository = Assert.IsType<FileSystemXmlRepository>(
            factory.Services.GetRequiredService<IOptions<KeyManagementOptions>>().Value.XmlRepository);
        Assert.Equal(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)),
            Path.TrimEndingDirectorySeparator(repository.Directory.FullName),
            StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_value_protected_by_one_host_is_readable_by_a_new_host_on_the_same_path_and_not_on_another()
    {
        var path = FreshPath();
        var userId = Guid.NewGuid();
        byte[] secret = [9, 8, 7, 6, 5];
        string ciphertext;
        using (var first = HostOn(path))
        {
            _ = first.CreateClient();
            ciphertext = first.Services.GetRequiredService<TotpSecretProtector>().Protect(userId, secret);
        }

        using (var restarted = HostOn(path))
        {
            _ = restarted.CreateClient();
            Assert.True(restarted.Services.GetRequiredService<TotpSecretProtector>().TryUnprotect(userId, ciphertext, out var roundTripped));
            Assert.Equal(secret, roundTripped);
        }

        using var elsewhere = HostOn(FreshPath());
        _ = elsewhere.CreateClient();
        Assert.False(elsewhere.Services.GetRequiredService<TotpSecretProtector>().TryUnprotect(userId, ciphertext, out _));
    }

    // ----- startup writability check -----

    [Fact]
    public void A_missing_but_creatable_key_ring_directory_is_created_at_startup()
    {
        var path = FreshPath();

        using var factory = HostOn(path);
        _ = factory.CreateClient();

        Assert.True(Directory.Exists(path));
        Assert.Empty(Directory.GetFiles(path, ".write-probe-*"));
    }

    [Fact]
    public void A_key_ring_path_that_points_to_a_file_fails_startup_without_echoing_the_path()
    {
        var path = FreshPath();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "not a directory");

        var messages = StartupFailure(path);

        Assert.Contains(KeyRingDirectoryValidator.PathIsFileMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain(path, messages, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Path.GetFileName(path), messages, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_key_ring_directory_that_cannot_be_created_fails_startup_without_echoing_the_path()
    {
        // The parent is a file, so the directory can never be created (portable "missing and not creatable").
        var parent = FreshPath();
        Directory.CreateDirectory(Path.GetDirectoryName(parent)!);
        File.WriteAllText(parent, "blocks directory creation");
        var path = Path.Combine(parent, "keys");

        var messages = StartupFailure(path);

        Assert.Contains(KeyRingDirectoryValidator.NotWritableMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain(Path.GetFileName(parent), messages, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_read_only_key_ring_directory_fails_startup()
    {
        var path = FreshPath();
        Directory.CreateDirectory(path);
        using var readOnly = ReadOnlyDirectory.Apply(path);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(readOnly.Effective); // the ACL deny must bite, or this test would prove nothing
        }
        else if (!readOnly.Effective)
        {
            // Unix as root ignores permission bits; the file and not-creatable cases above still cover startup.
            return;
        }

        var messages = StartupFailure(path);

        Assert.Contains(KeyRingDirectoryValidator.NotWritableMessage, messages, StringComparison.Ordinal);
        Assert.DoesNotContain(Path.GetFileName(path), messages, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Makes a directory non-writable for the current user (Windows ACL deny, Unix mode bits) and restores it.</summary>
    private sealed class ReadOnlyDirectory : IDisposable
    {
        private readonly Action _restore;

        private ReadOnlyDirectory(bool effective, Action restore)
        {
            Effective = effective;
            _restore = restore;
        }

        /// <summary>False when the OS still lets this process write (for example root on Unix).</summary>
        public bool Effective { get; }

        public static ReadOnlyDirectory Apply(string path)
        {
            Action restore = OperatingSystem.IsWindows() ? DenyWritesOnWindows(path) : DenyWritesOnUnix(path);
            return new ReadOnlyDirectory(!CanWrite(path), restore);
        }

        public void Dispose() => _restore();

        private static bool CanWrite(string path)
        {
            try
            {
                var probe = Path.Combine(path, "can-write");
                File.WriteAllText(probe, "x");
                File.Delete(probe);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        [SupportedOSPlatform("windows")]
        private static Action DenyWritesOnWindows(string path)
        {
            var directory = new DirectoryInfo(path);
            var user = WindowsIdentity.GetCurrent().User!;
            var rule = new FileSystemAccessRule(
                user, FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories | FileSystemRights.WriteData,
                InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny);
            var security = directory.GetAccessControl();
            security.AddAccessRule(rule);
            directory.SetAccessControl(security);
            return () =>
            {
                var current = directory.GetAccessControl();
                current.RemoveAccessRule(rule);
                directory.SetAccessControl(current);
            };
        }

        [UnsupportedOSPlatform("windows")]
        private static Action DenyWritesOnUnix(string path)
        {
            var original = File.GetUnixFileMode(path);
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            return () => File.SetUnixFileMode(path, original);
        }
    }
}
