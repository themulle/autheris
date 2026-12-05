using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// WP-OI-CI-4: every Testcontainers image comes from one digest-pinned list (<c>TestImages</c>) that the CI workflow pre-pulls
/// from <c>tests/test-images.txt</c>.
/// </summary>
public sealed partial class TestImagesArchitectureTests
{
    private const string TestImagesPath = "tests/Autheris.Tests.Common/TestImages.cs";
    private const string ImageListPath = "tests/test-images.txt";
    private const string OnDemandListPath = "tests/test-images-on-demand.txt";

    // Images only a dedicated CI job starts; they are pinned like the others but kept out of the list every shard pre-pulls.
    private static readonly string[] OnDemandNames = ["SqlServer2019"];

    [GeneratedRegex(@"(?<!String)Builder\(\s*\$?@?""|\bWithImage\(\s*\$?@?""")]
    private static partial Regex ImageLiteralRegex();

    [GeneratedRegex(@"\bconst string \w*Image\w*\s*=\s*\$?@?""|\bnew DockerImage\(\s*\$?@?""")]
    private static partial Regex ImageConstantRegex();

    [GeneratedRegex("""public const string (\w+) = "([^"]+)";""")]
    private static partial Regex ConstantRegex();

    private static List<(string Name, string Value)> Constants() =>
        ConstantRegex().Matches(RepositoryScan.ReadText(TestImagesPath)).Select(m => (m.Groups[1].Value, m.Groups[2].Value))
            .Where(c => !c.Item1.EndsWith("EnvironmentVariable", StringComparison.Ordinal)).ToList();

    private static List<string> ReadList(string path) =>
        RepositoryScan.ReadText(path)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !l.StartsWith('#'))
            .Order(StringComparer.Ordinal)
            .ToList();

    [Fact]
    public void Every_testcontainers_image_comes_from_TestImages()
    {
        var offenders = RepositoryScan.EnumerateFiles("tests", "*.cs")
            .Where(p => !p.EndsWith("/TestImages.cs", StringComparison.Ordinal) && !p.EndsWith("/TestImagesArchitectureTests.cs", StringComparison.Ordinal))
            .Where(p => RepositoryScan.CodeLines(RepositoryScan.ReadText(p)).Any(l =>
                ImageLiteralRegex().IsMatch(l) || (ImageConstantRegex().IsMatch(l) && !l.Contains("DerivedImage", StringComparison.Ordinal))))
            .ToList();

        offenders.ShouldBeEmpty("Use TestImages constants instead of image string literals: " + string.Join(", ", offenders));
    }

    [Fact]
    public void Every_image_is_digest_pinned()
    {
        var constants = Constants();
        constants.Count.ShouldBeGreaterThanOrEqualTo(5);
        foreach (var (name, value) in constants)
        {
            Regex.IsMatch(value, "@sha256:[0-9a-f]{64}$").ShouldBeTrue($"TestImages.{name} must be pinned by @sha256 digest: {value}");
        }
    }

    [Fact]
    public void Workflow_prepull_list_matches_TestImages()
    {
        var listed = ReadList(ImageListPath);
        var expected = Constants().Where(c => !OnDemandNames.Contains(c.Name)).Select(c => c.Value).Order(StringComparer.Ordinal).ToList();

        listed.ShouldBe(expected);
        ReadList(OnDemandListPath).ShouldBe(Constants().Where(c => OnDemandNames.Contains(c.Name)).Select(c => c.Value).Order(StringComparer.Ordinal).ToList());
        var workflow = RepositoryScan.ReadText(".github/workflows/ci.yml");
        workflow.ShouldContain(ImageListPath);

        var ryuk = Constants().Single(c => c.Name == "Ryuk").Value;
        var envLines = workflow.Split('\n').Where(l => l.TrimStart().StartsWith("TESTCONTAINERS_RYUK_CONTAINER_IMAGE:", StringComparison.Ordinal)).ToList();
        envLines.Count.ShouldBeGreaterThanOrEqualTo(2);
        envLines.ShouldAllBe(l => l.Substring(l.IndexOf(':') + 1).Trim() == ryuk);
    }
}
