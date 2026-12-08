using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>Static assertions on the non-blocking shard timing report step (#1696).</summary>
public sealed partial class CiWorkflowArchitectureTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void Integration_shards_publish_a_non_blocking_timing_report()
    {
        var lines = Job("ci.yml", "integration-tests");
        var job = string.Join('\n', lines);

        int testIndex = Array.FindIndex(lines, l => l.Contains("- name: Test integration shard", StringComparison.Ordinal));
        int reportIndex = Array.FindIndex(lines, l => l.Contains("- name: Shard timing report", StringComparison.Ordinal));
        testIndex.ShouldBeGreaterThanOrEqualTo(0);
        reportIndex.ShouldBeGreaterThan(testIndex, "the report step must follow the test step");

        var steps = Regex.Split(job, @"(?m)^      - name: ");
        var test = steps.Single(s => s.StartsWith("Test integration shard", StringComparison.Ordinal));
        var report = steps.Single(s => s.StartsWith("Shard timing report", StringComparison.Ordinal));

        report.ShouldContain("continue-on-error: true");
        var reportIf = Regex.Match(report, @"(?m)^        if: (?<c>.+)$").Groups["c"].Value;
        reportIf.ShouldContain("always()");
        reportIf.ShouldContain("needs.changes.outputs.dotnet != 'false'");
        var run = Regex.Match(report, @"(?m)^        run: (?<c>.+)$").Groups["c"].Value;
        run.ShouldContain("update-shard-weights.py --shard-report");
        run.ShouldNotContain("dotnet");
        report.ShouldNotContain("FILTER");
        report.ShouldNotContain("secrets.");

        test.ShouldNotContain("continue-on-error");
        test.ShouldNotContain("|| true");
        test.ShouldContain("integration-shard-filter.py", Case.Sensitive);
        Regex.Count(job, "continue-on-error").ShouldBe(1, "only the report step may be non-blocking");
    }
}
