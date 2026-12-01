using FamilySafety.Api.Modules.Identity;
using Microsoft.AspNetCore.DataProtection;

namespace FamilySafety.Api.Tests.Infrastructure;

/// <summary>
/// Ephemeral Data Protection key ring for the test run (ADR-0003), under the temp path and never committed. All
/// test hosts of one run share it, so a TOTP secret protected by one host can be read by another host on the same
/// database (derived factories with fake clocks). The key is created once, before any host starts, so parallel
/// hosts never race to create competing keys.
/// </summary>
public static class TestDataProtectionKeys
{
    private static readonly Lazy<string> Path = new(Create, LazyThreadSafetyMode.ExecutionAndPublication);

    public static string Directory => Path.Value;

    private static string Create()
    {
        var directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "familysafety-tests", "dp-keys", Guid.NewGuid().ToString("N"));
        var provider = DataProtectionProvider.Create(new DirectoryInfo(directory), b => b.SetApplicationName(IdentityModule.DataProtectionApplicationName));
        _ = provider.CreateProtector("warm-up").Protect("x");

        // Throwaway key material: remove it when the test process ends so runs do not pile up keys under %TEMP%.
        AppDomain.CurrentDomain.ProcessExit += (_, _) => DeleteQuietly(directory);
        return directory;
    }

    private static void DeleteQuietly(string directory)
    {
        try
        {
            if (System.IO.Directory.Exists(directory))
            {
                System.IO.Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort at exit: a leftover temp directory is harmless and must not crash the test host.
        }
    }
}
