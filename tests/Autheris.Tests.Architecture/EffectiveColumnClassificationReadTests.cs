using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// <c>TableMetadata.ColumnClassifications</c> carries the global classification rows only. Data product code and the federated execution
/// services decide from the effective classifications (global plus local) of <c>EffectiveColumnClassifications</c> and never read the metadata member.
/// </summary>
[Trait("Category", "Security")]
public sealed class EffectiveColumnClassificationReadTests
{
    private static readonly string[] CheckedDirectories =
    [
        "src/Autheris.Application/Products",
        "src/Autheris.Application/Sql/Services"
    ];

    private static readonly Regex MemberRead = new(@"\.ColumnClassifications\b", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    private static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return dir.FullName;
    }

    [Fact]
    public void Product_and_federation_code_do_not_read_the_global_only_classification_member()
    {
        var root = RepositoryRoot();
        var offenders = CheckedDirectories
            .SelectMany(d => Directory.EnumerateFiles(Path.Combine(root, d), "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .SelectMany(f => File.ReadLines(f)
                .Select((line, i) => (File: Path.GetRelativePath(root, f), Line: i + 1, Text: line.TrimStart()))
                .Where(x => !x.Text.StartsWith("//", StringComparison.Ordinal) && MemberRead.IsMatch(x.Text)))
            .Select(x => $"{x.File}:{x.Line}")
            .ToList();

        offenders.ShouldBeEmpty("Read the effective classifications through EffectiveColumnClassifications instead.");
    }
}
