using System.Text.RegularExpressions;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// Architecture rule (S4 follow-up): account lockout state is changed and read only through
/// <c>Modules/Identity/Lockout</c> (the per-user row lock and the injected clock). Identity's own lockout APIs
/// race under concurrency and use the system clock, so they must not be called anywhere else in the API.
/// </summary>
public partial class LockoutArchitectureTests
{
    [GeneratedRegex(@"\b(IsLockedOutAsync|AccessFailedAsync|ResetAccessFailedCountAsync|SetLockoutEndDateAsync)\b")]
    private static partial Regex ForbiddenLockoutApi();

    private static string ApiSourceRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "src", "FamilySafety.Api");
            if (File.Exists(Path.Combine(candidate, "FamilySafety.Api.csproj")))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException("Could not locate backend/src/FamilySafety.Api from the test output directory.");
    }

    [Fact]
    public void Identity_lockout_apis_are_not_referenced_outside_the_lockout_module()
    {
        var root = ApiSourceRoot();
        var lockoutDir = Path.Combine(root, "Modules", "Identity", "Lockout") + Path.DirectorySeparatorChar;
        var files = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                        && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                        && !f.StartsWith(lockoutDir, StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.NotEmpty(files);

        var violations = files
            .SelectMany(f => File.ReadLines(f).Select((line, i) => (File: f, Line: i + 1, Text: line)))
            .Where(l => !l.Text.TrimStart().StartsWith("//", StringComparison.Ordinal)
                        && !l.Text.TrimStart().StartsWith("///", StringComparison.Ordinal)
                        && ForbiddenLockoutApi().IsMatch(l.Text))
            .Select(l => $"{Path.GetRelativePath(root, l.File)}:{l.Line}")
            .ToList();

        Assert.True(violations.Count == 0, "Identity lockout APIs referenced outside Modules/Identity/Lockout: " + string.Join(", ", violations));
    }

    [Fact]
    public void The_rule_detects_a_reference()
    {
        Assert.Matches(ForbiddenLockoutApi(), "await userManager.AccessFailedAsync(user);");
        Assert.DoesNotMatch(ForbiddenLockoutApi(), "await attempt.RecordFailureAsync(none);");
    }
}
