using FamilySafety.Api.Modules.Identity.Mfa;
using FamilySafety.Api.Modules.Identity.Tokens;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.Extensions.Logging;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// Code review (S6/S7 re-gate): the startup probe proves writability by create + write. A delete that fails
/// afterwards must not fail startup; it is logged at Information with the exception type only (no path, no message).
/// A probe whose write fails after creation is cleaned up before the not-writable failure, and stale probes are swept.
/// </summary>
public sealed class KeyRingProbeDeleteTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "fs-keyring-probe-" + Guid.NewGuid().ToString("N"));
    private readonly CapturingLoggerProvider _logs = new();

    public void Dispose()
    {
        if (Directory.Exists(_path))
        {
            Directory.Delete(_path, recursive: true);
        }
    }

    [Fact]
    public void A_probe_delete_that_throws_does_not_fail_validation_and_logs_without_the_path()
    {
        var validator = Validator(_ => throw new IOException("sharing violation on " + _path));

        var result = validator.Validate(null, Options());

        Assert.True(result.Succeeded);
        var record = Assert.Single(_logs.Records, r => r.EventId.Id == 1040);
        Assert.Equal(LogLevel.Information, record.Level);
        Assert.Contains(nameof(IOException), record.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(_path, _logs.AllText(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(KeyRingDirectoryValidator.ProbePrefix, _logs.AllText(), StringComparison.Ordinal);
    }

    [Fact]
    public void A_probe_held_open_by_another_handle_does_not_fail_validation()
    {
        // A real File.Delete failure on Windows: another handle without FileShare.Delete holds the probe (an
        // antivirus or indexer in production). On Unix the unlink succeeds anyway; validation must pass on both.
        FileStream? holder = null;
        var validator = Validator(probe =>
        {
            holder = new FileStream(probe, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            File.Delete(probe);
        });

        try
        {
            var result = validator.Validate(null, Options());

            Assert.True(result.Succeeded);
            if (OperatingSystem.IsWindows())
            {
                Assert.Contains(_logs.Records, r => r.EventId.Id == 1040);
            }
        }
        finally
        {
            holder?.Dispose();
        }
    }

    [Fact]
    public void A_successful_probe_leaves_no_file_and_logs_nothing()
    {
        var validator = new KeyRingDirectoryValidator(Logger());

        Assert.True(validator.Validate(null, Options()).Succeeded);
        Assert.Empty(Directory.GetFiles(_path, KeyRingDirectoryValidator.ProbePrefix + "*"));
        Assert.DoesNotContain(_logs.Records, r => r.EventId.Id == 1040);
    }

    [Fact]
    public void A_write_failure_after_the_probe_was_created_deletes_the_probe_and_reports_not_writable()
    {
        var validator = new KeyRingDirectoryValidator(Logger(), File.Delete, _ => throw new IOException("disk full on " + _path));

        var result = validator.Validate(null, Options());

        Assert.True(result.Failed);
        Assert.Equal(KeyRingDirectoryValidator.NotWritableMessage, result.FailureMessage);
        Assert.Empty(Directory.GetFiles(_path, KeyRingDirectoryValidator.ProbePrefix + "*"));
        Assert.DoesNotContain(_path, _logs.AllText(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_write_failure_whose_cleanup_also_fails_still_reports_not_writable_and_logs_1040_without_the_path()
    {
        var validator = new KeyRingDirectoryValidator(
            Logger(), _ => throw new UnauthorizedAccessException("denied " + _path), _ => throw new IOException("disk full"));

        var result = validator.Validate(null, Options());

        Assert.True(result.Failed);
        var record = Assert.Single(_logs.Records, r => r.EventId.Id == 1040);
        Assert.Equal(LogLevel.Information, record.Level);
        Assert.Contains(nameof(UnauthorizedAccessException), record.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(_path, _logs.AllText(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_successful_probe_sweeps_stale_probe_files_but_keeps_fresh_ones_and_other_files()
    {
        Directory.CreateDirectory(_path);
        var stale = Path.Combine(_path, KeyRingDirectoryValidator.ProbePrefix + "stale");
        var fresh = Path.Combine(_path, KeyRingDirectoryValidator.ProbePrefix + "fresh");
        var key = Path.Combine(_path, "key-1.xml");
        foreach (var file in new[] { stale, fresh, key })
        {
            File.WriteAllText(file, "x");
        }

        File.SetLastWriteTimeUtc(stale, DateTime.UtcNow - KeyRingDirectoryValidator.StaleProbeAge - TimeSpan.FromMinutes(1));

        Assert.True(new KeyRingDirectoryValidator(Logger()).Validate(null, Options()).Succeeded);

        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(fresh));
        Assert.True(File.Exists(key));
    }

    private KeyRingDirectoryValidator Validator(Action<string> deleteProbe) => new(Logger(), deleteProbe);

    private ILogger<KeyRingDirectoryValidator> Logger() => new LoggerFactory([_logs]).CreateLogger<KeyRingDirectoryValidator>();

    private AuthOptions Options() => new() { DataProtection = new DataProtectionKeyOptions { KeysPath = _path } };
}
