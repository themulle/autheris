using System.Text;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Skip ratchet for the Integration and Parity test trees (#1573 point 18). A permanently skipped test reports a fake green, so the
/// per-file number of skip sites is a shrink-only baseline (Baselines/skipped-test-counts.txt, one <c>path|count</c> line per file).
/// A file that is not in the baseline but carries a skip fails, a higher count fails, and a lower count fails until the baseline is
/// regenerated locally (<c>AUTHERIS_UPDATE_BASELINES=1</c>; that variable must never be set in a workflow). Counted sites are
/// <c>Skip =</c>, <c>SkipUnless =</c>, <c>SkipWhen =</c> (which also covers <c>[Fact(Skip = ...)]</c>) and <c>Assert.Skip*(</c> and <c>Skip.If/IfNot/Unless/When(</c>.
/// </summary>
[Trait("Category", "Security")]
public sealed partial class SkippedTestRatchetTests(ITestOutputHelper output)
{
    private const string BaselineFile = "skipped-test-counts.txt";
    private const string RemovedSecurityTestsFile = "removed-security-tests.txt";
    private static readonly string[] Trees = ["tests/Autheris.Tests.Integration", "tests/Autheris.Tests.Parity"];

    [GeneratedRegex(@"\bSkip(Unless|When)?\s*=|\bAssert\.Skip(Unless|When)?\s*\(|\bSkip\.(If|IfNot|Unless|When)\s*\(")]
    private static partial Regex SkipSite();

    private static readonly string[] RemovedObsoleteSkips =
    [
        "Autheris.Tests.Integration.GovernedDialectEndToEndBase.ProviderError_IsReducedToAStableCode_WithAFixedMessage",
        "Autheris.Tests.Integration.GovernedDialectEndToEndBase.Dml_IsTenantScoped_ThroughTheCheckedExecutor",
        "Autheris.Tests.Integration.GovernedDialectEndToEndBase.Dml_AboveMaxAffectedRows_IsRejectedAndRolledBack"
    ];

    private static SortedDictionary<string, int> Measure()
    {
        var measured = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (var tree in Trees)
        {
            foreach (var file in RepositoryScan.EnumerateFiles(tree, "*.cs"))
            {
                int count = SkipSite().Count(RepositoryScan.ReadText(file));
                if (count > 0)
                {
                    measured[file] = count;
                }
            }
        }

        return measured;
    }

    private static void WriteBaselineIfRequested(SortedDictionary<string, int> measured)
    {
        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") != "1")
        {
            return;
        }

        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", BaselineFile);
        var header = "# Skip sites (Skip =, SkipUnless =, SkipWhen =, Assert.Skip*) per file under tests/Autheris.Tests.Integration and tests/Autheris.Tests.Parity.\n" +
                     "# Format: path|count. Counts may only fall; a new file with a skip is rejected. Regenerate locally with AUTHERIS_UPDATE_BASELINES=1.\n";
        File.WriteAllText(path, header + string.Concat(measured.Select(m => $"{m.Key}|{m.Value}\n")));
    }

    [Fact]
    public void SkipCounts_NeverExceedBaseline()
    {
        var measured = Measure();
        WriteBaselineIfRequested(measured);
        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(BaselineFile));

        var problems = new List<string>();
        foreach (var (file, count) in measured)
        {
            if (baseline.TryGetValue(file, out var allowed) && count > allowed)
            {
                problems.Add($"{file}: {count} skip sites, baseline allows {allowed}");
            }
        }

        foreach (var (file, allowed) in baseline)
        {
            measured.TryGetValue(file, out var count);
            if (count < allowed)
            {
                problems.Add($"{file}: baseline lists {allowed} but only {count} remain; lower or remove the entry (AUTHERIS_UPDATE_BASELINES=1)");
            }
        }

        foreach (var problem in problems)
        {
            output.WriteLine(problem);
        }

        problems.ShouldBeEmpty("Do not add skipped tests; delete an obsolete test or make it run. Baseline counts may only fall.");
    }

    [Fact]
    public void NewFileWithSkip_IsRejected()
    {
        var measured = Measure();
        var baseline = RepositoryScan.ParseCountBaseline(RepositoryScan.ReadBaseline(BaselineFile));

        measured.Keys.Where(f => !baseline.ContainsKey(f)).ShouldBeEmpty(
            "A test file that is not in Baselines/skipped-test-counts.txt must not contain Skip/SkipUnless/SkipWhen/Assert.Skip.");
        baseline.Keys.ShouldAllBe(k => k.StartsWith("tests/Autheris.Tests.Integration/", StringComparison.Ordinal) ||
                                       k.StartsWith("tests/Autheris.Tests.Parity/", StringComparison.Ordinal));
        baseline.Values.ShouldAllBe(v => v > 0);
        SkipSite().IsMatch("[Fact(Skip = \"x\")]").ShouldBeTrue();
        SkipSite().IsMatch("Assert.SkipUnless(ok, \"x\");").ShouldBeTrue();
        SkipSite().IsMatch("Skip.IfNot(ok, \"x\");").ShouldBeTrue();
    }

    [Fact]
    public void RemovedSecurityTests_AreListedInBaseline()
    {
        var listed = RepositoryScan.ReadBaseline(RemovedSecurityTestsFile)
            .Select(l => l.Split('\t', 3))
            .ToDictionary(p => p[0].Trim(), p => p, StringComparer.Ordinal);

        foreach (var fqn in RemovedObsoleteSkips)
        {
            listed.ShouldContainKey(fqn);
            listed[fqn].Length.ShouldBe(3);
            listed[fqn][1].Trim().ShouldBe("#1573");
            listed[fqn][2].Trim().ShouldNotBeEmpty();
        }

        // The deleted tests are gone, and the refusal tests that replace their coverage stay.
        var source = RepositoryScan.ReadText("tests/Autheris.Tests.Integration/GovernedDialectEndToEndTests.cs");
        foreach (var fqn in RemovedObsoleteSkips)
        {
            source.ShouldNotContain(fqn[(fqn.LastIndexOf('.') + 1)..]);
        }

        source.ShouldContain("public async Task Dml_IsRefused_WithoutAWriteDecision()");
        source.ShouldContain("public async Task Dml_WithoutWriterRole_IsRejected()");
    }
}
