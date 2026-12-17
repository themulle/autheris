using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

public sealed partial class ReleaseWorkflowTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void Release_passes_tag_version_to_publish_and_helm_package()
    {
        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        File.Exists(releasePath).ShouldBeTrue();
        var content = File.ReadAllText(releasePath);

        content.ShouldContain("-p:Version=");
        content.ShouldContain("--app-version \"$VERSION\"");
        content.ShouldContain("validate-release-version.sh");
        content.ShouldNotContain("generate_release_notes: true");
    }

    [Fact]
    public void Release_exports_and_checksums_query_language_references()
    {
        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        File.Exists(releasePath).ShouldBeTrue();
        var content = File.ReadAllText(releasePath);

        content.ShouldContain("./dist/linux-x64/Autheris.Api export-query-reference --out artifacts --version \"$RELEASE_TAG\"");
        content.ShouldContain("sha256sum Autheris-* autheris-* websql-reference.md graphql-reference.md > SHA256SUMS");

        var exportIndex = content.IndexOf("export-query-reference", StringComparison.Ordinal);
        var checksumIndex = content.IndexOf("sha256sum Autheris-*", StringComparison.Ordinal);
        exportIndex.ShouldBeGreaterThan(0);
        checksumIndex.ShouldBeGreaterThan(exportIndex, "Query language references must be exported before generating SHA256SUMS.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Docker_publish_passes_version_and_never_tags_prerelease_latest_or_getting_started()
    {
        var dockerPublishPath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "docker-publish.yml");
        File.Exists(dockerPublishPath).ShouldBeTrue();
        var content = File.ReadAllText(dockerPublishPath);

        // Both publish steps must specify -p:Version=
        var matches = Regex.Matches(content, @"dotnet publish[^\n]*\n(?:\s+[^\n]*\n)*?\s+-p:Version=");
        matches.Count.ShouldBeGreaterThanOrEqualTo(2, "Both dotnet publish calls in docker-publish.yml must pass -p:Version=");

        // Pre-release tags must not add :latest or :getting-started
        content.ShouldContain("[[ \"$VERSION\" != *-* ]]");
        content.ShouldContain("TAGS+=(\"${IMAGE}:latest\")");
        content.ShouldContain("TAGS+=(\"${IMAGE}:getting-started\")");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Default_rendered_image_tag_is_a_pushed_tag()
    {
        var dockerPublishPath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "docker-publish.yml");
        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        var helpersPath = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", "templates", "_helpers.tpl");
        var validateScriptPath = Path.Combine(RepositoryScan.RepoRoot, "scripts", "release", "validate-release-version.sh");

        var dockerContent = File.ReadAllText(dockerPublishPath);
        var releaseContent = File.ReadAllText(releasePath);
        var helpersContent = File.ReadAllText(helpersPath);
        var scriptContent = File.ReadAllText(validateScriptPath);

        // docker-publish pushes both ${IMAGE}:${REF_NAME} and ${IMAGE}:${VERSION}
        dockerContent.ShouldContain("TAGS+=(\"${IMAGE}:${REF_NAME}\")");
        dockerContent.ShouldContain("TAGS+=(\"${IMAGE}:${VERSION}\")");

        // release.yml packages chart with --app-version "$VERSION"
        releaseContent.ShouldContain("--app-version \"$VERSION\"");

        // _helpers.tpl falls back to .Chart.AppVersion
        helpersContent.ShouldContain("default .Chart.AppVersion .Values.image.tag");

        // validate-release-version.sh contains helm template image check and registry existence check
        scriptContent.ShouldContain("helm template");
        scriptContent.ShouldContain("docker buildx imagetools inspect");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_blocked_when_last_nightly_failed()
    {
        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        var content = File.ReadAllText(releasePath);

        content.ShouldContain("Nightly gate");
        content.ShouldContain("GITHUB_SHA");
        content.ShouldContain("release-gate.py nightly --sha \"$TARGET_SHA\"");

        // The lookup logic lives in the gate script; the identity, branch and conclusion rules are pinned there.
        var script = ReadGateScript();
        script.ShouldContain("parity-nightly.yml");
        script.ShouldContain("sql-compiler-gate-nightly.yml");
        script.ShouldContain("head_sha");
        script.ShouldContain("conclusion");
        script.ShouldContain("success");
        script.ShouldContain("\"main\"");
        script.ShouldContain("head_repository");
        script.ShouldContain("filter=latest");
        script.ShouldContain("SQL Compiler Gate (");
        script.ShouldContain("Parity (PostgreSQL container)");
        script.ShouldContain("ACCEPTED_SQLGATE_PROFILES");

        // Verify Nightly gate step appears before the publish step
        var nightlyGateIndex = content.IndexOf("Nightly gate", StringComparison.Ordinal);
        var publishIndex = content.IndexOf("dotnet publish", StringComparison.Ordinal);

        nightlyGateIndex.ShouldBeGreaterThan(0);
        publishIndex.ShouldBeGreaterThan(0);
        nightlyGateIndex.ShouldBeLessThan(publishIndex, "Nightly gate must run before dotnet publish.");
    }

    private static string ReadReleaseWorkflow() =>
        File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml"));

    private static string MainCiGateStep()
    {
        var content = ReadReleaseWorkflow();
        var start = content.IndexOf("- name: Main CI gate", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, "release.yml must contain a 'Main CI gate' step.");
        var end = content.IndexOf("- name: Nightly gate", StringComparison.Ordinal);
        end.ShouldBeGreaterThan(start, "Main CI gate must be placed directly before Nightly gate.");
        return content.Substring(start, end - start);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MainCiGate_RunsBeforePublish_AndFiltersEventPushBranchMainAndWorkflowPath()
    {
        var content = ReadReleaseWorkflow();
        var gate = MainCiGateStep();

        var checkoutIndex = content.IndexOf("ref: refs/tags/", StringComparison.Ordinal);
        var gateIndex = content.IndexOf("- name: Main CI gate", StringComparison.Ordinal);
        var publishIndex = content.IndexOf("dotnet publish", StringComparison.Ordinal);
        checkoutIndex.ShouldBeGreaterThan(0);
        gateIndex.ShouldBeGreaterThan(checkoutIndex, "Main CI gate must run after the tag checkout.");
        publishIndex.ShouldBeGreaterThan(gateIndex, "Main CI gate must run before dotnet publish.");

        gate.ShouldContain("release-gate.py main-ci --sha \"$TARGET_SHA\"");
        gate.ShouldContain("git rev-parse HEAD");
        gate.ShouldContain("GITHUB_SHA");

        // Every property of the former jq predicate is enforced by the gate script (plus the required job set).
        var script = ReadGateScript();
        script.ShouldContain("ci.yml");
        script.ShouldContain("\"push\"");
        script.ShouldContain("\"main\"");
        script.ShouldContain("head_sha");
        script.ShouldContain("\"completed\"");
        script.ShouldContain("\"success\"");
        script.ShouldContain("CI Build & Test");
        script.ShouldContain("Build & Test All Suites");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MainCiGate_FailsClosedOnEmptyOrMismatchedRun()
    {
        var gate = MainCiGateStep();

        gate.ShouldContain("set -euo pipefail");
        gate.ShouldNotContain("|| true");
        gate.ShouldNotContain("continue-on-error");
        gate.ShouldNotContain("${{ secrets.");

        var script = ReadGateScript();
        script.ShouldContain("::error::");
        script.ShouldContain("return 1");
        script.ShouldContain("::error::Release gate");
        script.ShouldContain("gh run rerun");
        script.ShouldNotContain("workflow run");
        script.ShouldNotContain("dispatches");
        script.ShouldNotContain("shell=True");
        // No handler may turn a failure into a pass: the first statement of every except clause raises (or re-raises) or returns 1.
        var handlers = Regex.Count(script, @"(?m)^\s*except [^\n]*:\s*$");
        var failingHandlers = Regex.Count(script, @"(?m)^\s*except [^\n]*:\s*\n\s+(?:raise(?: GateError)?\b|return 1|return _fail\()");
        handlers.ShouldBeGreaterThan(0);
        failingHandlers.ShouldBe(handlers);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MainCiGate_HasNoSkipInput_AndKeepsMinimalPermissions()
    {
        var content = ReadReleaseWorkflow();

        Regex.IsMatch(content, @"(?im)^\s*skip[_a-z]*\s*:").ShouldBeFalse("release.yml must not define skip inputs.");
        content.ShouldNotContain("SKIP_MAIN_CI");
        content.ShouldMatch(@"permissions:\s*\{\}");

        var buildJobIndex = content.IndexOf("build:", StringComparison.Ordinal);
        var releaseJobIndex = content.IndexOf("release:", StringComparison.Ordinal);
        var buildJobBlock = content.Substring(buildJobIndex, releaseJobIndex - buildJobIndex);
        buildJobBlock.ShouldContain("actions: read");
        buildJobBlock.ShouldContain("contents: read");
        buildJobBlock.ShouldNotContain("contents: write");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReleaseWorkflow_TagInput_NeverInterpolatedIntoRunScripts()
    {
        var lines = ReadReleaseWorkflow().Split('\n');
        var runIndent = -1;
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].TrimEnd('\r');
            if (line.Trim().Length == 0)
            {
                continue;
            }

            var indent = line.Length - line.TrimStart().Length;
            if (runIndent >= 0 && indent <= runIndent)
            {
                runIndent = -1;
            }

            if (runIndent >= 0 && line.Contains("${{", StringComparison.Ordinal))
            {
                Assert.Fail($"release.yml line {i + 1} interpolates an expression inside a run script: {line.Trim()}");
            }

            var trimmed = line.TrimStart().TrimStart('-', ' ');
            if (trimmed.StartsWith("run:", StringComparison.Ordinal))
            {
                if (trimmed.Contains("${{", StringComparison.Ordinal))
                {
                    Assert.Fail($"release.yml line {i + 1} interpolates an expression inside a run script: {line.Trim()}");
                }

                runIndent = line.Length - line.TrimStart().Length + (line.TrimStart().StartsWith("- ", StringComparison.Ordinal) ? 2 : 0);
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Release_workflow_permissions_stay_least_privilege()
    {
        var releasePath = Path.Combine(RepositoryScan.RepoRoot, ".github", "workflows", "release.yml");
        var content = File.ReadAllText(releasePath);

        // Top-level permissions must be empty
        content.ShouldMatch(@"permissions:\s*\{\}");

        // No pull_request_target
        content.ShouldNotContain("pull_request_target");

        // Job-level permissions check
        var buildJobIndex = content.IndexOf("build:", StringComparison.Ordinal);
        var releaseJobIndex = content.IndexOf("release:", StringComparison.Ordinal);
        buildJobIndex.ShouldBeGreaterThan(0);
        releaseJobIndex.ShouldBeGreaterThan(0);

        var buildJobBlock = content.Substring(buildJobIndex, releaseJobIndex - buildJobIndex);
        var releaseJobBlock = content.Substring(releaseJobIndex);

        // build job permissions: read contents and actions, token/attestation write for provenance
        buildJobBlock.ShouldContain("actions: read");
        buildJobBlock.ShouldNotContain("contents: write");
        buildJobBlock.ShouldNotContain("packages: write");

        // contents: write only in release job
        releaseJobBlock.ShouldContain("contents: write");
    }

    [Fact]
    public void Changelog_exists_with_unreleased_section()
    {
        var changelogPath = Path.Combine(RepositoryScan.RepoRoot, "CHANGELOG.md");
        File.Exists(changelogPath).ShouldBeTrue();
        var content = File.ReadAllText(changelogPath);

        content.ShouldContain("# Changelog");
        content.ShouldContain("## [Unreleased]");
        content.ShouldContain("### BREAKING");
        content.ShouldContain("### Removed");
        content.ShouldContain("### Moved to modules");
        content.ShouldContain("### Fixed");
        content.ShouldContain("### Security");

        // Backfill sections 1.0 to 1.7 must exist
        string[] versions = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0"];
        foreach (var v in versions)
        {
            content.ShouldContain($"## [{v}]");
        }

        // 1.0.0 through 1.4.0 must mark unsupported upgrade base
        string[] unsupportedVersions = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"];
        foreach (var uv in unsupportedVersions)
        {
            var sectionStart = content.IndexOf($"## [{uv}]", StringComparison.Ordinal);
            sectionStart.ShouldBeGreaterThan(0);
            var sectionChunk = content.Substring(sectionStart, Math.Min(300, content.Length - sectionStart));
            sectionChunk.ShouldContain("> Unsupported upgrade base. Oldest supported migration base: v1.5.0.");
        }
    }

    private const string SigningKeySecret = "AUTHERIS_MODULE_SIGNING_KEY_PEM";

    [Fact]
    [Trait("Category", "Security")]
    public void Image_build_rejects_unsigned_module()
    {
        var dockerfile = ReadRepoFile("Dockerfile");

        dockerfile.ShouldContain("ARG FLAVOR=core");
        dockerfile.ShouldContain("FROM dotnet-base AS modules-core");
        dockerfile.ShouldContain("FROM dotnet-base AS modules-full");
        dockerfile.ShouldContain("FROM modules-${FLAVOR} AS modules-selected");
        dockerfile.ShouldContain("core|full) ;; *) echo \"Error: FLAVOR must be core or full\"");

        var core = StageBlock(dockerfile, "modules-core");
        core.ShouldNotContain("dist/modules");
        core.ShouldNotContain("/payload/modules");

        // The full stage verifies every module and aborts the build on a non-zero verify, on an empty set and on any unsigned module.
        var full = StageBlock(dockerfile, "modules-full");
        full.ShouldContain("COPY dist/modules/ /payload/modules/");
        full.ShouldContain("set -eu");
        full.ShouldContain("Autheris.ModuleSigner.dll verify --pub /tools/module-release-pub.pem --dir \"$module_dir\" || exit 1");
        full.ShouldContain("[ \"$count\" -gt 0 ]");
        full.IndexOf("verify --pub", StringComparison.Ordinal).ShouldBeLessThan(full.IndexOf("chmod 0555", StringComparison.Ordinal));
        full.ShouldContain("chmod 0555");
        full.ShouldContain("chmod 0444");

        // Only the selected flavor payload reaches the runtime image, root-owned; no unconditional module copy remains.
        dockerfile.ShouldContain("COPY --from=modules-selected --chown=0:0 /payload/ /app/");
        dockerfile.ShouldNotContain("COPY dist/modules/ /app/modules/");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Image_verify_uses_embedded_release_key()
    {
        var dockerfile = ReadRepoFile("Dockerfile");
        var full = StageBlock(dockerfile, "modules-full");

        // The pinned key is the file embedded into Autheris.Api as the Keys/module-release-*.pem resource.
        var apiProject = ReadRepoFile("src/Autheris.Api/Autheris.Api.csproj");
        apiProject.ShouldContain("Hosting\\Keys\\module-release-");
        File.Exists(Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Api", "Hosting", "Keys", "module-release-pub.pem")).ShouldBeTrue();
        full.ShouldContain("COPY src/Autheris.Api/Hosting/Keys/module-release-pub.pem /tools/module-release-pub.pem");

        // No key material or key location can be injected through build args, environment or secrets.
        foreach (var line in dockerfile.Split('\n'))
        {
            var trimmed = line.TrimStart();
            if (trimmed.StartsWith("ARG ", StringComparison.Ordinal) || trimmed.StartsWith("ENV ", StringComparison.Ordinal))
            {
                trimmed.ShouldNotContain("PEM", Case.Insensitive);
                trimmed.ShouldNotContain("KEY", Case.Insensitive);
                trimmed.ShouldNotContain("PUB", Case.Insensitive);
            }
        }

        dockerfile.ShouldNotContain("--mount=type=secret");
        dockerfile.ShouldNotContain("--mount=type=bind");
        full.ShouldNotContain("$PUB");
        full.ShouldNotContain("${PUB");
        ReadRepoFile(".github/workflows/docker-publish.yml").ShouldNotContain("build-args: |\n            PUB");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Signing_key_secret_only_in_protected_environment_jobs()
    {
        string[] workflows = ["docker-publish.yml", "release.yml"];
        var referencing = 0;
        foreach (var workflow in workflows)
        {
            var content = ReadRepoFile(".github/workflows/" + workflow);
            foreach (var (name, block) in JobBlocks(content))
            {
                if (!block.Contains($"secrets.{SigningKeySecret}", StringComparison.Ordinal))
                {
                    continue;
                }

                referencing++;
                Regex.IsMatch(block, @"(?m)^    environment:\s*module-release\s*$")
                    .ShouldBeTrue($"{workflow} job '{name}' references the module signing key without the protected 'module-release' environment");
            }
        }

        // Modules are signed once per tag: release.yml module-package is the only job with the signing key.
        referencing.ShouldBe(1);
        JobBlocks(ReadRepoFile(".github/workflows/release.yml")).Single(j => j.Name == "module-package").Block
            .ShouldContain($"secrets.{SigningKeySecret}");

        var dockerJobs = JobBlocks(ReadRepoFile(".github/workflows/docker-publish.yml")).ToDictionary(j => j.Name, j => j.Block);
        dockerJobs.TryGetValue("build-and-push", out var coreJobBlock).ShouldBeTrue();
        coreJobBlock!.ShouldNotContain($"secrets.{SigningKeySecret}");
        coreJobBlock.ShouldNotContain("environment: module-release");

        dockerJobs.TryGetValue("build-and-push-full", out var fullJobBlock).ShouldBeTrue();
        fullJobBlock!.ShouldNotContain($"secrets.{SigningKeySecret}");
        Regex.IsMatch(fullJobBlock, @"(?m)^    environment:\s*module-release\s*$")
            .ShouldBeFalse("build-and-push-full only verifies release modules and needs no access to the signing environment");
        Regex.IsMatch(fullJobBlock, @"(?m)^    needs:\s*build-and-push\s*$").ShouldBeTrue();
        Regex.IsMatch(fullJobBlock, @"(?m)^    if:.*github\.event_name\s*!=\s*'pull_request'\s*&&\s*startsWith\(github\.ref,\s*'refs/tags/v'\)\s*$")
            .ShouldBeTrue("build-and-push-full must gate strictly on non-PR refs/tags/v*");

        dockerJobs.TryGetValue("module-e2e", out var e2eBlock).ShouldBeTrue();
        Regex.IsMatch(e2eBlock!, @"(?m)^    needs:\s*build-and-push-full\s*$").ShouldBeTrue();
        e2eBlock!.ShouldContain("needs.build-and-push-full.outputs.image_digest_full");

        dockerJobs.TryGetValue("module-e2e-branch", out var branchE2eBlock).ShouldBeTrue();
        branchE2eBlock!.ShouldNotContain($"secrets.{SigningKeySecret}");
        branchE2eBlock.ShouldNotContain("environment: module-release");

        // No other workflow, script or composite action may read the signing key.
        foreach (var path in Directory.EnumerateFiles(Path.Combine(RepositoryScan.RepoRoot, ".github"), "*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(path);
            if (name is "docker-publish.yml" or "release.yml")
            {
                continue;
            }

            File.ReadAllText(path).ShouldNotContain($"secrets.{SigningKeySecret}", customMessage: path);
        }

        // Only tag, dispatch or main-bound triggers: no pull_request_target and no fork-reachable trigger carries the secret.
        ReadRepoFile(".github/workflows/release.yml").ShouldNotContain("pull_request_target");
        ReadRepoFile(".github/workflows/docker-publish.yml").ShouldNotContain("pull_request_target");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ghsa_ff36_36r5_regression()
    {
        string[] workflows = ["docker-publish.yml", "release.yml"];
        var secretSteps = 0;

        foreach (var workflow in workflows)
        {
            var content = ReadRepoFile(".github/workflows/" + workflow);
            foreach (var (jobName, jobBlock) in JobBlocks(content))
            {
                foreach (var stepBlock in StepBlocks(jobBlock))
                {
                    if (!stepBlock.Contains($"secrets.{SigningKeySecret}", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    secretSteps++;
                    stepBlock.Contains("Autheris.ModuleSigner.dll", StringComparison.Ordinal).ShouldBeTrue(
                        $"{workflow} job '{jobName}' must execute only the prebuilt signer DLL inside steps with the signing secret");
                    stepBlock.ShouldNotContain("dotnet build");
                    stepBlock.ShouldNotContain("dotnet publish");
                    stepBlock.ShouldNotContain("dotnet restore");
                    stepBlock.ShouldNotContain("dotnet test");
                    stepBlock.ShouldNotContain("dotnet run");
                }
            }
        }

        secretSteps.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Docker_publish_and_release_package_all_modules_and_trim_runtimes()
    {
        var dockerPublish = ReadRepoFile(".github/workflows/docker-publish.yml");
        dockerPublish.ShouldNotContain("modules/Autheris.Modules.Lakehouse/Autheris.Modules.Lakehouse.csproj");
        Regex.Count(dockerPublish, Regex.Escape("for csproj in modules/*/*.csproj; do"))
            .ShouldBe(1, "Only module-e2e-branch (ephemeral test key) builds modules in docker-publish.yml; releases consume release.yml's archive");
        dockerPublish.ShouldContain("! -name linux-x64");

        var releaseWorkflow = ReadRepoFile(".github/workflows/release.yml");
        releaseWorkflow.ShouldContain("for csproj in modules/*/*.csproj; do");
        releaseWorkflow.ShouldContain("! -name linux-x64 ! -name linux-arm64");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Docker_publish_full_image_verifies_release_modules_and_never_signs()
    {
        var dockerJobs = JobBlocks(ReadRepoFile(".github/workflows/docker-publish.yml")).ToDictionary(j => j.Name, j => j.Block);
        var full = dockerJobs["build-and-push-full"];

        // No module build and no signing in the full-image job: the modules come from the signed release archive.
        full.ShouldNotContain("for csproj in modules/");
        full.ShouldNotContain("dotnet publish \"$csproj\"");
        full.ShouldNotContain("--host-version");
        full.ShouldNotContain("SIGNING_KEY");
        Regex.Count(full, @"Autheris\.ModuleSigner\.dll(?! verify --pub)")
            .ShouldBe(0, "build-and-push-full may run the module signer only in verify mode");

        // It downloads exactly release.yml's archive for this tag and verifies it fail-closed before the image build.
        full.ShouldContain("gh release download \"$RELEASE_TAG\"");
        full.ShouldContain("archive=\"Autheris-modules-${VERSION}.tar.gz\"");
        ReadRepoFile(".github/workflows/release.yml").ShouldContain("archive=\"artifacts/Autheris-modules-${VERSION}.tar.gz\"");
        full.ShouldContain("sha256sum -c");
        full.ShouldContain("grep -v '^[-d]'");
        full.ShouldContain("verify --pub src/Autheris.Api/Hosting/Keys/module-release-pub.pem --dir \"$module_dir\"");
        full.ShouldContain("jq -r '.version'");
        full.ShouldContain("jq -r '.hostVersion'");
        full.ShouldContain("[ \"$count\" -gt 0 ]");

        var verifyIndex = full.IndexOf("name: Verify signed release modules", StringComparison.Ordinal);
        verifyIndex.ShouldBeGreaterThan(full.IndexOf("name: Download signed release modules", StringComparison.Ordinal));
        full.IndexOf("name: Build local full image for scanning", StringComparison.Ordinal).ShouldBeGreaterThan(verifyIndex);
        full.IndexOf("name: Build and push full Docker image", StringComparison.Ordinal).ShouldBeGreaterThan(verifyIndex);
    }

    private static string ReadRepoFile(string relativePath) =>
        File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, relativePath.Replace('/', Path.DirectorySeparatorChar)));

    private static string StageBlock(string dockerfile, string stage)
    {
        var start = dockerfile.IndexOf($" AS {stage}\n", StringComparison.Ordinal);
        start.ShouldBeGreaterThan(0, $"stage {stage} not found");
        var next = dockerfile.IndexOf("\nFROM ", start, StringComparison.Ordinal);
        return next < 0 ? dockerfile[start..] : dockerfile[start..next];
    }

    private static IEnumerable<(string Name, string Block)> JobBlocks(string workflow)
    {
        var jobsStart = workflow.IndexOf("\njobs:\n", StringComparison.Ordinal);
        jobsStart.ShouldBeGreaterThan(0);
        var matches = Regex.Matches(workflow[jobsStart..], @"(?m)^  ([A-Za-z0-9_-]+):\s*$");
        for (var i = 0; i < matches.Count; i++)
        {
            var begin = matches[i].Index;
            var end = i + 1 < matches.Count ? matches[i + 1].Index : workflow.Length - jobsStart;
            yield return (matches[i].Groups[1].Value, workflow.Substring(jobsStart + begin, end - begin));
        }
    }

    private static IEnumerable<string> StepBlocks(string jobBlock)
    {
        var stepsStart = jobBlock.IndexOf("\n    steps:\n", StringComparison.Ordinal);
        if (stepsStart < 0)
        {
            yield break;
        }

        var matches = Regex.Matches(jobBlock[stepsStart..], @"(?m)^      - (?:name|uses|run):");
        for (var i = 0; i < matches.Count; i++)
        {
            var begin = matches[i].Index;
            var end = i + 1 < matches.Count ? matches[i + 1].Index : jobBlock.Length - stepsStart;
            yield return jobBlock.Substring(stepsStart + begin, end - begin);
        }
    }
}
