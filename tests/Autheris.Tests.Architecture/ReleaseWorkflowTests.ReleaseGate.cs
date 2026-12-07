using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

// Pins the release gate: tag releases and release images are gated on green runs of the exact commit (looked up by
// .github/scripts/release-gate.py) instead of re-running the test suites.
public sealed partial class ReleaseWorkflowTests
{
    private const string FormerReleaseTestFilter =
        "Category!=Spark&Category!=NightlyGate&Category!=Metamorphic&Category!=Fuzz&Category!=Mutant&Category!=Parity&FullyQualifiedName!~Autheris.Tests.Integration.";

    private static string ReadGateScript() => ReadRepoFile(".github/scripts/release-gate.py");

    private static string DockerBuildAndPushJob() =>
        JobBlocks(ReadRepoFile(".github/workflows/docker-publish.yml")).Single(j => j.Name == "build-and-push").Block;

    private static string ReleaseBuildJob() =>
        JobBlocks(ReadRepoFile(".github/workflows/release.yml")).Single(j => j.Name == "build").Block;

    private static string StepByName(string jobBlock, string name) =>
        StepBlocks(jobBlock).Single(s => s.StartsWith($"      - name: {name}\n", StringComparison.Ordinal));

    [Fact]
    [Trait("Category", "Security")]
    public void ReleaseGate_script_enforces_run_identity_constants()
    {
        var script = ReadGateScript();

        script.ShouldContain("^[0-9a-f]{40}$");
        script.ShouldContain("head_sha");
        script.ShouldContain("head_branch");
        script.ShouldContain("head_repository");
        script.ShouldContain("full_name");
        script.ShouldContain("\"completed\"");
        script.ShouldContain("\"success\"");
        script.ShouldContain("\"main\"");
        script.ShouldContain("CI_EVENTS = (\"push\",)");
        script.ShouldContain("NIGHTLY_EVENTS = (\"schedule\", \"workflow_dispatch\")");
        script.ShouldContain("split(\"@\")[0]");
        script.ShouldContain(".github/workflows/");
        script.ShouldContain("BRANCH = \"main\"");
        script.ShouldContain("branch={BRANCH}");
        script.ShouldContain("PER_PAGE = 100");
        script.ShouldContain("per_page={PER_PAGE}");
        script.ShouldNotContain("pull_request");
        Regex.IsMatch(script, @"workflow_run\b").ShouldBeFalse("workflow_run events must never satisfy the gate");
        script.ShouldContain("ACCEPTED_SQLGATE_PROFILES = (\"cutover\",)");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReleaseGate_script_requires_success_jobs_and_latest_attempt()
    {
        var script = ReadGateScript();

        script.ShouldContain("filter=latest");
        script.ShouldContain("/jobs?");
        script.ShouldContain("total_count");
        script.ShouldContain("conclusion");
        script.ShouldContain("!= \"success\"");
        script.ShouldContain("truncated");
        script.ShouldContain("_decide_latest");
        script.ShouldContain("run_started_at");
        script.ShouldContain("reverse=True");
        script.ShouldContain("is not completed");
        script.ShouldContain("did not conclude with success");
        script.Contains("status=success", StringComparison.Ordinal).ShouldBeFalse("newer failed runs must stay visible to the gate");
        script.ShouldContain("subprocess.run(");
        script.ShouldContain("[\"gh\", \"api\", path]");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReleaseGate_script_required_sets_match_workflow_job_names()
    {
        var script = ReadGateScript();
        var ci = ReadRepoFile(".github/workflows/ci.yml");
        var parity = ReadRepoFile(".github/workflows/parity-nightly.yml");
        var sqlGate = ReadRepoFile(".github/workflows/sql-compiler-gate-nightly.yml");

        ci.ShouldContain("name: CI Build & Test\n");
        script.ShouldContain("\"CI Build & Test\"");
        ci.ShouldNotContain("run-name:");

        Regex.IsMatch(ci, @"(?m)^    name: Build & Test All Suites$").ShouldBeTrue();
        script.ShouldContain("\"Build & Test All Suites\"");
        Regex.IsMatch(ci, @"(?m)^    name: SQL Compiler Gate$").ShouldBeTrue();
        script.ShouldContain("\"SQL Compiler Gate\"");
        Regex.IsMatch(ci, @"(?m)^    name: Integration Tests \(shard \$\{\{ matrix\.shard \}\}/6\)$").ShouldBeTrue();
        ci.ShouldContain("shard: [1, 2, 3, 4, 5, 6]");
        script.ShouldContain("CI_SHARDS = 6");
        script.ShouldContain("f\"Integration Tests (shard {n}/{CI_SHARDS})\"");

        parity.ShouldContain("name: Parity (PostgreSQL container)${{ inputs['filter'] && ', filtered' || '' }}");
        script.ShouldContain("\"Parity (PostgreSQL container)\"");

        sqlGate.ShouldContain("name: SQL Compiler Gate (${{ inputs.profile || 'nightly' }})");
        sqlGate.ShouldContain("name: SQL Compiler Gate G7 aggregate (${{ inputs.profile || 'nightly' }})");
        sqlGate.ShouldContain("- cutover");
        script.ShouldContain("f\"SQL Compiler Gate ({profile})\"");
        script.ShouldContain("f\"SQL Compiler Gate G7 aggregate ({profile})\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReleaseGate_script_has_no_write_or_dispatch_calls()
    {
        var script = ReadGateScript();

        script.ShouldNotContain("workflow run");
        script.ShouldNotContain("dispatches");
        script.ShouldNotContain("shell=True");
        script.ShouldNotContain("--method");
        script.Contains("POST", StringComparison.Ordinal).ShouldBeFalse("the gate performs GET requests only");
        script.ShouldNotContain("urllib");
        script.ShouldNotContain("os.system");
        script.ShouldNotContain("GITHUB_TOKEN");

        foreach (var path in new[] { ".github/workflows/release.yml", ".github/workflows/docker-publish.yml" })
        {
            var workflow = ReadRepoFile(path);
            workflow.ShouldNotContain("actions: write");
            workflow.ShouldNotContain("gh workflow run");
            workflow.ShouldNotContain("/dispatches");
            workflow.ShouldNotContain("gh run rerun");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Parity_job_name_marks_filtered_runs()
    {
        var parity = ReadRepoFile(".github/workflows/parity-nightly.yml");

        parity.ShouldContain("    name: Parity (PostgreSQL container)${{ inputs['filter'] && ', filtered' || '' }}\n");
        // The seed must not change the selection, so it never needs a marker; the filter is the only narrowing input.
        parity.ShouldContain("FILTER=\"Category=Parity&Dialect=Container\"");
        parity.ShouldContain("FILTER=\"$FILTER&($PARITY_FILTER_INPUT)\"");
        Regex.Count(parity, @"FILTER=""\$FILTER").ShouldBe(1);
        parity.ShouldContain("export AUTHERIS_PARITY_SEED=\"$PARITY_SEED_INPUT\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_and_docker_gates_run_before_publish_and_sign()
    {
        var releaseBuild = ReleaseBuildJob();
        var checkout = releaseBuild.IndexOf("ref: refs/tags/", StringComparison.Ordinal);
        var releaseMain = releaseBuild.IndexOf("- name: Main CI gate", StringComparison.Ordinal);
        var releaseNightly = releaseBuild.IndexOf("- name: Nightly gate", StringComparison.Ordinal);
        checkout.ShouldBeGreaterThan(0);
        releaseMain.ShouldBeGreaterThan(checkout);
        releaseNightly.ShouldBeGreaterThan(releaseMain);
        foreach (var later in new[] { "dotnet restore", "dotnet publish", "attest-build-provenance", "cosign sign-blob", "actions/upload-artifact" })
        {
            var index = releaseBuild.IndexOf(later, StringComparison.Ordinal);
            index.ShouldBeGreaterThan(releaseNightly, $"release.yml: '{later}' must come after both gates.");
        }

        var docker = DockerBuildAndPushJob();
        var dockerCheckout = docker.IndexOf("actions/checkout@", StringComparison.Ordinal);
        var dockerMain = docker.IndexOf("- name: Main CI gate", StringComparison.Ordinal);
        var dockerNightly = docker.IndexOf("- name: Nightly gate", StringComparison.Ordinal);
        dockerMain.ShouldBeGreaterThan(dockerCheckout);
        dockerNightly.ShouldBeGreaterThan(dockerMain);
        foreach (var later in new[] { "dotnet restore", "dotnet publish", "docker/login-action@", "docker/build-push-action@", "cosign sign" })
        {
            var index = docker.IndexOf(later, StringComparison.Ordinal);
            index.ShouldBeGreaterThan(dockerNightly, $"docker-publish.yml: '{later}' must come after both gates.");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_and_docker_gate_steps_have_actions_read_and_no_actions_write()
    {
        var release = ReadRepoFile(".github/workflows/release.yml");
        var docker = ReadRepoFile(".github/workflows/docker-publish.yml");
        release.ShouldNotContain("actions: write");
        docker.ShouldNotContain("actions: write");
        release.ShouldMatch(@"permissions:\s*\{\}");
        docker.ShouldMatch(@"permissions:\s*\{\}");

        foreach (var (job, steps) in new[] { (ReleaseBuildJob(), new[] { "Main CI gate", "Nightly gate" }), (DockerBuildAndPushJob(), new[] { "Main CI gate", "Nightly gate" }) })
        {
            var header = job[..job.IndexOf("\n    steps:\n", StringComparison.Ordinal)];
            header.ShouldContain("actions: read");
            header.ShouldContain("contents: read");
            header.ShouldNotContain("GH_TOKEN");
            header.ShouldNotContain("GITHUB_TOKEN");

            foreach (var name in steps)
            {
                var step = StepByName(job, name);
                step.ShouldContain("GH_TOKEN: ${{ github.token }}");
                step.ShouldContain("GH_REPO: ${{ github.repository }}");
                step.ShouldNotContain("secrets.");
                step.ShouldNotContain("GITHUB_TOKEN");
                step.ShouldNotContain("continue-on-error");
                step.ShouldNotContain("|| true");
                step.ShouldContain("set -euo pipefail");
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_does_not_rerun_test_suite_but_keeps_release_only_checks()
    {
        var release = ReadRepoFile(".github/workflows/release.yml");

        release.ShouldNotContain("dotnet test Autheris.sln");
        release.ShouldNotContain("- name: Run Test Suite");
        release.ShouldNotContain("docker pull apache/spark");
        release.ShouldContain("dotnet restore Autheris.sln --locked-mode");
        release.ShouldContain("--vulnerable --include-transitive");
        release.ShouldContain("--filter \"FullyQualifiedName~ReleaseBuildExcludesTestAuthTests\"");
        release.ShouldContain("needs: footprint");
        release.ShouldContain("validate-release-version.sh");

        var docker = DockerBuildAndPushJob();
        docker.ShouldNotContain("dotnet test Autheris.sln");
        docker.ShouldNotContain("- name: Run Test Suite");
        docker.ShouldContain("dotnet restore Autheris.sln --locked-mode");
        docker.ShouldContain("--vulnerable --include-transitive");
        docker.ShouldContain("--filter \"FullyQualifiedName~ReleaseBuildExcludesTestAuthTests\"");
        docker.ShouldContain("aquasecurity/trivy-action@");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DockerPublish_nightly_gate_only_for_tags_and_main_ci_gate_for_all_non_pr()
    {
        var docker = DockerBuildAndPushJob();
        var main = StepByName(docker, "Main CI gate");
        var nightly = StepByName(docker, "Nightly gate");

        // The job never runs for pull_request; the main CI gate has no step condition, so it covers every other event.
        docker.ShouldContain("github.event_name != 'pull_request'");
        main.ShouldNotContain("\n        if:");
        main.ShouldContain("release-gate.py main-ci --sha \"$TARGET_SHA\"");
        main.ShouldContain("TARGET_SHA: ${{ github.event.workflow_run.head_sha || github.sha }}");

        nightly.ShouldContain("\n        if: github.ref_type == 'tag'\n");
        nightly.ShouldContain("release-gate.py nightly --sha \"$TARGET_SHA\"");
        nightly.ShouldContain("TARGET_SHA: ${{ github.event.workflow_run.head_sha || github.sha }}");

        // Main-push and workflow_run images stay main-CI-gated only: the nightly gate is the only conditional gate.
        Regex.Count(docker, @"release-gate\.py nightly").ShouldBe(1);
        docker.ShouldContain("actions: read");
        docker.ShouldNotContain("actions: write");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CiBuildAndTest_filter_equals_former_release_filter()
    {
        var ci = ReadRepoFile(".github/workflows/ci.yml");

        const string baseFilter = "FILTER=\"Category!=Spark&Category!=NightlyGate&Category!=Metamorphic&Category!=Fuzz&Category!=Mutant&FullyQualifiedName!~Autheris.Tests.Integration.\"";
        ci.ShouldContain(baseFilter);
        ci.ShouldContain("dotnet test Autheris.sln -c Release --no-restore -p:AutherisIncludeTestAuth=true --filter \"$FILTER&Category!=Parity\"");

        var ciConditions = baseFilter["FILTER=\"".Length..^1].Split('&').Append("Category!=Parity").ToHashSet(StringComparer.Ordinal);
        var formerConditions = FormerReleaseTestFilter.Split('&').ToHashSet(StringComparer.Ordinal);
        ciConditions.SetEquals(formerConditions).ShouldBeTrue("ci.yml build-and-test must run exactly the suite the release workflows used to re-run.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CiPush_is_never_narrowed_by_classifier()
    {
        var classifier = ReadRepoFile(".github/scripts/ci-changes.py");
        classifier.ShouldContain("Only pull_request events are ever narrowed; push and every other event yield dotnet=true.");
        classifier.ShouldContain("if event == \"pull_request\":");
        classifier.ShouldContain("# push (main) is never narrowed");

        ReadRepoFile(".github/scripts/test_ci_changes.py").ShouldContain("def test_push_event_always_runs_dotnet(self):");
        ReadRepoFile(".github/workflows/ci.yml").ShouldContain("python3 -m unittest discover -s .github/scripts -p 'test_*.py'");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_gate_steps_pass_sha_via_env_only()
    {
        foreach (var job in new[] { ReleaseBuildJob(), DockerBuildAndPushJob() })
        {
            foreach (var name in new[] { "Main CI gate", "Nightly gate" })
            {
                var step = StepByName(job, name);
                var runIndex = step.IndexOf("        run: |\n", StringComparison.Ordinal);
                runIndex.ShouldBeGreaterThan(0);
                var script = step[runIndex..];
                script.ShouldNotContain("${{");
                script.ShouldContain("python3 -I .github/scripts/release-gate.py");
                script.ShouldContain("--sha \"$TARGET_SHA\"");
                script.ShouldNotContain("eval ");
                script.ShouldNotContain("bash -c");
            }
        }
    }
}
