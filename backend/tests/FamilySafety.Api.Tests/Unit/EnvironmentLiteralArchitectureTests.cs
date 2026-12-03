namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// Environment checks go through <c>HostEnvironments</c>; a stray "Testing" literal elsewhere in the API source
/// would be a second, unguarded definition of the reserved environment.
/// </summary>
public class EnvironmentLiteralArchitectureTests
{
    private static readonly string HomeFile =
        Path.Combine("Infrastructure", "Hosting", "EnvironmentGuard.cs");

    [Fact]
    public void The_testing_literal_appears_only_in_host_environments()
    {
        var offenders = SourceFiles()
            .Where(f => !f.EndsWith(HomeFile, StringComparison.Ordinal))
            .Where(f => File.ReadAllText(f).Contains("\"Testing\"", StringComparison.Ordinal))
            .Select(f => Path.GetFileName(f))
            .ToList();

        Assert.True(offenders.Count == 0, "\"Testing\" literal outside HostEnvironments: " + string.Join(", ", offenders));
    }

    [Fact]
    public void The_scan_finds_the_literal_in_its_home_file_control_case()
    {
        var home = SourceFiles().Single(f => f.EndsWith(HomeFile, StringComparison.Ordinal));

        Assert.Contains("\"Testing\"", File.ReadAllText(home), StringComparison.Ordinal);
    }

    private static IEnumerable<string> SourceFiles()
    {
        var sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateFiles(Path.Combine(FindBackendRoot(), "src", "FamilySafety.Api"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{sep}obj{sep}") && !f.Contains($"{sep}bin{sep}"));
    }

    private static string FindBackendRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "FamilySafety.Api")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("backend root not found");
    }
}
