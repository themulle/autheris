namespace Autheris.Tests.Architecture;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Shouldly;
using Xunit;

public sealed class FootprintBudgetTests
{
    [Fact]
    public void Budgets_file_has_all_required_metrics_with_positive_budgets()
    {
        var budgetsPath = Path.Combine(RepositoryScan.RepoRoot, "benchmarks", "budgets.json");
        File.Exists(budgetsPath).ShouldBeTrue("benchmarks/budgets.json must exist.");

        using var doc = JsonDocument.Parse(File.ReadAllText(budgetsPath));
        var root = doc.RootElement;

        root.GetProperty("schemaVersion").GetInt32().ShouldBe(1);
        root.GetProperty("tolerancePercent").GetDouble().ShouldBe(10.0);

        var metrics = root.GetProperty("metrics");
        var keys = metrics.EnumerateObject().Select(p => p.Name).OrderBy(k => k).ToList();
        keys.ShouldBe(
        [
            "ciPrCriticalPathMedianMinutes",
            "coldStartP50Seconds",
            "coreImageUncompressedMB",
            "governedQueryWarmP50Milliseconds",
            "governedQueryWarmP99Milliseconds",
            "warmP99Milliseconds"
        ]);

        foreach (var prop in metrics.EnumerateObject())
        {
            var budget = prop.Value.GetProperty("budget").GetDouble();
            budget.ShouldBeGreaterThan(0.0, $"Metric '{prop.Name}' must have a positive budget.");
            prop.Value.GetProperty("unit").GetString().ShouldNotBeNullOrWhiteSpace();
            prop.Value.GetProperty("source").GetString().ShouldNotBeNullOrWhiteSpace();
        }

        metrics.GetProperty("coreImageUncompressedMB").GetProperty("budget").GetDouble().ShouldBe(430.0); // interim for v1.9.0 (owner decision 2026-11-19); target 325 (OD-37)
        metrics.GetProperty("coldStartP50Seconds").GetProperty("budget").GetDouble().ShouldBe(5.0); // interim; target 3.0 (OD-37)
        metrics.GetProperty("warmP99Milliseconds").GetProperty("budget").GetDouble().ShouldBe(3.47);

        // Provisional values until the three calibration runs are recorded (budget = max of 3 runs x 1.25, see protocol section 6).
        foreach (var key in new[] { "governedQueryWarmP50Milliseconds", "governedQueryWarmP99Milliseconds" })
        {
            metrics.GetProperty(key).GetProperty("source").GetString().ShouldBe("governed-query");
            metrics.GetProperty(key).GetProperty("unit").GetString().ShouldBe("ms");
            metrics.GetProperty(key).TryGetProperty("tolerancePercent", out _).ShouldBeFalse($"{key} uses the global tolerance.");
        }

        metrics.GetProperty("governedQueryWarmP50Milliseconds").GetProperty("budget").GetDouble().ShouldBe(50.0);
        metrics.GetProperty("governedQueryWarmP99Milliseconds").GetProperty("budget").GetDouble().ShouldBe(200.0);

        var ciMetric = metrics.GetProperty("ciPrCriticalPathMedianMinutes");
        ciMetric.GetProperty("budget").GetDouble().ShouldBe(20.0); // median PR critical path of 30 runs (13.88 min, 2026-12-10) + 20 %, rounded up to 5 min (#1769)
        ciMetric.GetProperty("tolerancePercent").GetDouble().ShouldBe(0.0);
        ciMetric.GetProperty("comparison").GetString().ShouldBe("lessThan");
    }

    [Fact]
    public void Footprint_workflow_runs_nightly_and_on_release()
    {
        var workflowPath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "footprint-budget.yml");
        File.Exists(workflowPath).ShouldBeTrue(".github/workflows/footprint-budget.yml must exist.");
        var workflowText = File.ReadAllText(workflowPath);

        workflowText.ShouldNotContain("schedule:");
        workflowText.ShouldContain("workflow_dispatch:");
        workflowText.ShouldContain("workflow_call:");
        workflowText.ShouldContain("benchmarks/scripts/footprint.sh");
        workflowText.ShouldContain("benchmarks/scripts/ci-duration.sh");
        workflowText.ShouldContain("benchmarks/scripts/check-budgets.sh");

        var nightlyPath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "footprint-budget-nightly.yml");
        File.Exists(nightlyPath).ShouldBeTrue(".github/workflows/footprint-budget-nightly.yml must exist.");
        var nightlyText = File.ReadAllText(nightlyPath);
        nightlyText.ShouldContain("schedule:");
        nightlyText.ShouldContain("cron:");
        nightlyText.ShouldContain("workflow_dispatch:");
        nightlyText.ShouldContain("uses: ./.github/workflows/footprint-budget.yml");
        nightlyText.ShouldContain("report-failure:");

        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        File.Exists(releasePath).ShouldBeTrue();
        var releaseText = File.ReadAllText(releasePath);
        releaseText.ShouldContain("footprint-budget.yml");
    }

    [Fact]
    public void Ci_duration_measures_critical_path_not_queue_time()
    {
        var scripts = Path.Combine(RepositoryScan.RepoRoot, "benchmarks", "scripts");
        var script = File.ReadAllText(Path.Combine(scripts, "ci-duration.sh"));
        script.ShouldContain("/jobs");
        script.ShouldContain("ci-duration.jq");
        script.ShouldContain(".github/workflows/ci.yml");
        script.ShouldContain("ciPrCriticalPathMedianMinutes");
        File.ReadAllText(Path.Combine(scripts, "ci-duration.jq")).ShouldContain("critical_path_minutes");
        File.Exists(Path.Combine(scripts, "ci-duration.test.sh")).ShouldBeTrue();

        var workflow = File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "footprint-budget.yml"));
        workflow.ShouldContain("ci-duration.test.sh");
        workflow.ShouldContain("check-budgets.test.sh");
    }

    [Fact]
    public void Governed_query_workflow_runs_on_dispatch_and_nightly_only()
    {
        var workflows = ParityIsolationArchitectureTests.ReadWorkflows(ParityIsolationArchitectureTests.FindRepoRoot());
        workflows.ShouldContainKey("governed-query-budget.yml");

        var governed = workflows["governed-query-budget.yml"];
        ParityIsolationArchitectureTests.TriggerKeys(governed).ShouldBe(["workflow_call", "workflow_dispatch"], ignoreOrder: true);
        governed.ShouldContain("governed-query.sh");
        governed.ShouldContain("governed-query.test.sh");
        governed.ShouldContain("check-budgets.test.sh");
        governed.ShouldContain("--source governed-query");

        workflows["footprint-budget-nightly.yml"].ShouldContain("uses: ./.github/workflows/governed-query-budget.yml");

        var footprint = workflows["footprint-budget.yml"];
        footprint.ShouldContain("--source footprint");
        footprint.ShouldContain("--source ci-duration");

        workflows["release.yml"].ShouldNotContain("governed-query-budget.yml");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Workflow_permissions_are_read_only()
    {
        foreach (var name in new[] { "footprint-budget.yml", "governed-query-budget.yml" })
        {
            var workflowPath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", name);
            File.Exists(workflowPath).ShouldBeTrue($".github/workflows/{name} must exist.");
            var workflowText = File.ReadAllText(workflowPath);

            workflowText.ShouldContain("contents: read");
            workflowText.ShouldNotContain("write", Case.Insensitive);
        }

        var governedText = File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "governed-query-budget.yml"));
        governedText.ShouldNotContain("pull_request");
        governedText.ShouldNotContain("push:");
        governedText.ShouldNotContain("schedule");
        governedText.ShouldNotContain("secrets.");
        governedText.ShouldNotContain("secrets:");
        governedText.ShouldNotContain("${{ inputs.");
        governedText.ShouldNotContain("${{ github.event.");
        governedText.ShouldNotContain("${{ github.head_ref");
        governedText.ShouldContain("timeout-minutes:");
        governedText.ShouldContain("persist-credentials: false");
    }
}
