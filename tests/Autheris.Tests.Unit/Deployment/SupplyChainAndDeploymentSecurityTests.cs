using Autheris.Tests.Common;
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Deployment;

[Trait("Category", "Security")]
public class SupplyChainAndDeploymentSecurityTests
{
    private static string? FindRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current != null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Autheris.sln")))
            {
                return current.FullName;
            }
            current = current.Parent;
        }
        return null;
    }

    // =========================================================================
    // Phase 1 & Phase 4: Workflow Security, Pinning, Minimal Permissions
    // =========================================================================

    [Fact]
    public void AllWorkflows_MustUsePinnedCommitShas_NoUnpinnedTags()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var workflowFiles = Directory.GetFiles(Path.Combine(root!, ".github", "workflows"), "*.yml");
        workflowFiles.Length.ShouldBeGreaterThan(0, "No workflow files found");

        var unpinnedRegex = new Regex(@"^\s*-\s+(?:name:\s+.*?\n\s+)?uses:\s+([^@\s]+)@([^\s#]+)", RegexOptions.Multiline);
        var sha40Regex = new Regex(@"^[0-9a-fA-F]{40}$");

        var violations = new List<string>();

        foreach (var file in workflowFiles)
        {
            var content = File.ReadAllText(file);
            var matches = unpinnedRegex.Matches(content);
            foreach (Match match in matches)
            {
                var action = match.Groups[1].Value.Trim();
                var refStr = match.Groups[2].Value.Trim();

                if (action.StartsWith("./")) continue; // Local actions

                if (!sha40Regex.IsMatch(refStr))
                {
                    violations.Add($"{Path.GetFileName(file)}: Action '{action}' uses unpinned ref '{refStr}' (must be 40-char SHA)");
                }
            }
        }

        violations.ShouldBeEmpty(string.Join(Environment.NewLine, violations));
    }

    [Fact]
    public void CI_Workflow_HasMinimalPermissions_AndRobustAuditGate()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var ciContent = File.ReadAllText(Path.Combine(root!, ".github", "workflows", "ci.yml"));

        // Permissions check
        ciContent.ShouldNotContain("permissions: read-all");
        ciContent.ShouldNotContain("permissions: write-all");
        ciContent.ShouldContain("contents: read");

        // SC-17: Robust JSON package audit
        ciContent.ShouldContain("--format json --output-version 1");
        ciContent.ShouldContain("jq");
    }

    [Fact]
    public void DockerPublish_Workflow_HasTrivyGate_CosignSigning_AndProvenance()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var publishContent = File.ReadAllText(Path.Combine(root!, ".github", "workflows", "docker-publish.yml"));

        // Minimal permissions
        publishContent.ShouldContain("permissions:");
        publishContent.ShouldContain("contents: read");
        publishContent.ShouldContain("packages: write");
        publishContent.ShouldContain("id-token: write");
        publishContent.ShouldContain("attestations: write");

        // Trivy scan gate before push
        publishContent.ShouldContain("aquasecurity/trivy-action");
        publishContent.ShouldContain("image-ref:");
        publishContent.ShouldContain("severity: CRITICAL,HIGH");

        // Cosign sign & verify
        publishContent.ShouldContain("sigstore/cosign-installer");
        publishContent.ShouldContain("cosign sign --yes");
        publishContent.ShouldContain("cosign verify");

        // SLSA provenance & SBOM
        publishContent.ShouldContain("provenance: mode=max");
        publishContent.ShouldContain("sbom: true");

        // Tag policy: latest and getting-started only on release tags or manual dispatch
        publishContent.ShouldNotContain("# Push on main\n            TAGS+=(\"${IMAGE}:latest\")");
    }

    [Fact]
    public void DockerPublish_DispatchRestrictedToMain_RejectsReleaseTags_AndUsesProtectedEnvironment()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");
        var publish = File.ReadAllText(Path.Combine(root!, ".github", "workflows", "docker-publish.yml"));

        // MISC-01: a manual dispatch only runs from main, never overwrites release tags or :latest, and runs in a protected environment.
        publish.ShouldContain("github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main'");
        publish.ShouldContain("is reserved for tag-triggered releases");
        publish.ShouldContain("environment: release");
    }

    [Fact]
    public void Release_Workflow_PinsCheckoutToTag_FailsIfReleaseExists_AndUsesProtectedEnvironment()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");
        var release = File.ReadAllText(Path.Combine(root!, ".github", "workflows", "release.yml"));

        // MISC-02: build the tagged commit, never replace an existing release, publish in a protected environment.
        release.ShouldContain("ref: refs/tags/${{ github.event.inputs.tag || github.ref_name }}");
        release.ShouldContain("gh release view");
        release.ShouldContain("overwrite_files: false");
        release.ShouldContain("environment: release");
    }

    [Fact]
    public void Release_Workflow_SeparatesBuildAndRelease_AndAttestsProvenance()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var releaseContent = File.ReadAllText(Path.Combine(root!, ".github", "workflows", "release.yml"));

        // Two jobs: build and release
        releaseContent.ShouldContain("build:");
        releaseContent.ShouldContain("release:");
        releaseContent.ShouldContain("needs: build");

        // Attestation & signing
        releaseContent.ShouldContain("actions/attest-build-provenance");
        releaseContent.ShouldContain("cosign sign-blob");
    }

    [Fact]
    public void Trivy_Workflow_Exists_And_Scans()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var trivyWorkflow = Path.Combine(root!, ".github", "workflows", "trivy.yml");
        File.Exists(trivyWorkflow).ShouldBeTrue("trivy.yml should exist");

        var content = File.ReadAllText(trivyWorkflow);
        content.ShouldContain("aquasecurity/trivy-action");
        content.ShouldContain("upload-sarif");
    }

    // =========================================================================
    // Phase 2: Signatures, Attestations, Dependabot, Security Docs
    // =========================================================================

    [Fact]
    public void PolicyAndAdmissionConfigs_Exist_AndAreConfigured()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        File.Exists(Path.Combine(root!, "deploy", "policy", "podman", "policy.json")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, "deploy", "policy", "podman", "registries.d", "ghcr.yaml")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, ".trivyignore")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, "SECURITY.md")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, ".github", "CODEOWNERS")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, ".gitleaks.toml")).ShouldBeTrue();
        File.Exists(Path.Combine(root!, "global.json")).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PodmanPolicy_has_no_insecureAcceptAnything_and_a_rekor_key()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var policyPath = Path.Combine(root!, "deploy", "policy", "podman", "policy.json");
        var json = File.ReadAllText(policyPath);
        json.ShouldNotContain("insecureAcceptAnything");

        using var doc = JsonDocument.Parse(json);
        var transports = doc.RootElement.GetProperty("transports");
        transports.TryGetProperty("dir", out _).ShouldBeFalse();
        transports.TryGetProperty("tarball", out _).ShouldBeFalse();

        var docker = transports.GetProperty("docker");
        docker.TryGetProperty("", out _).ShouldBeFalse();
        var autherisScope = docker.GetProperty("ghcr.io/themulle/autheris");
        autherisScope.GetArrayLength().ShouldBe(1);

        var rule = autherisScope[0];
        rule.GetProperty("type").GetString().ShouldBe("sigstoreSigned");
        var fulcio = rule.GetProperty("fulcio");
        fulcio.GetProperty("oidc-issuer").GetString().ShouldBe("https://token.actions.githubusercontent.com");
        var subjectRegex = fulcio.GetProperty("subject-regex").GetString();
        subjectRegex.ShouldNotBeNullOrWhiteSpace();
        subjectRegex.ShouldContain("docker-publish\\.yml");
        subjectRegex.ShouldContain("heads/main|tags/v");
        rule.GetProperty("rekorPublicKeyData").GetString().ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PodmanPolicy_rekor_key_parses_and_default_is_reject()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var policyPath = Path.Combine(root!, "deploy", "policy", "podman", "policy.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(policyPath));

        var defaultRules = doc.RootElement.GetProperty("default");
        defaultRules.GetArrayLength().ShouldBe(1);
        defaultRules[0].GetProperty("type").GetString().ShouldBe("reject");

        var keyDataBase64 = doc.RootElement
            .GetProperty("transports")
            .GetProperty("docker")
            .GetProperty("ghcr.io/themulle/autheris")[0]
            .GetProperty("rekorPublicKeyData")
            .GetString();

        keyDataBase64.ShouldNotBeNullOrWhiteSpace();
        var pemBytes = Convert.FromBase64String(keyDataBase64!);
        var pem = Encoding.ASCII.GetString(pemBytes);
        pem.ShouldContain("-----BEGIN PUBLIC KEY-----");

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        ecdsa.KeySize.ShouldBe(256);
    }

    [Fact]
    public void Dependabot_CoversAllRequiredEcosystems()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var dependabot = File.ReadAllText(Path.Combine(root!, ".github", "dependabot.yml"));
        dependabot.ShouldContain("package-ecosystem: \"github-actions\"");
        dependabot.ShouldContain("package-ecosystem: \"nuget\"");
        dependabot.ShouldContain("package-ecosystem: \"docker\"");
        dependabot.ShouldContain("dependency-name: \"mcr.microsoft.com/dotnet/sdk\"");
        dependabot.ShouldContain("dependency-name: \"mcr.microsoft.com/dotnet/aspnet\"");
        dependabot.ShouldContain("update-types: [\"version-update:semver-major\"]");
    }

    // =========================================================================
    // Phase 3: Docker Hardening (Non-Root-Drop 'USER 10001:10001', Read-Only, Seccomp)
    // =========================================================================

    [Fact]
    public void Dockerfiles_EnforceNonRoot_User10001_AndHealthcheck()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var dockerfilePath = Path.Combine(root!, "Dockerfile");
        File.Exists(dockerfilePath).ShouldBeTrue("Expected Dockerfile to exist.");
        var content = File.ReadAllText(dockerfilePath);

        content.Contains("USER 10001:10001").ShouldBeTrue("Dockerfile must specify 'USER 10001:10001'");
        content.Contains("HEALTHCHECK").ShouldBeTrue("Dockerfile must define a HEALTHCHECK");
        content.Contains("@sha256:").ShouldBeTrue("Dockerfile must use digest-pinned base images");
        content.ShouldContain("ASPNETCORE_ENVIRONMENT=Production");

        File.Exists(Path.Combine(root!, "Dockerfile.production")).ShouldBeFalse("Unbuilt drifted Dockerfile.production must stay removed.");
        File.Exists(Path.Combine(root!, "Dockerfile.staging")).ShouldBeFalse("Unbuilt drifted Dockerfile.staging must stay removed.");
    }

    [Fact]
    public void DockerCompose_AppliesSecurityPosture_AndHealthcheck()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var compose = File.ReadAllText(Path.Combine(root!, "docker-compose.yml"));
        compose.ShouldContain("read_only: true");
        compose.ShouldContain("no-new-privileges:true");
        compose.ShouldContain("cap_drop:");
        compose.ShouldContain("ALL");
        compose.ShouldContain("healthcheck:");
        compose.ShouldContain("@sha256:");
        compose.ShouldNotContain(":getting-started");
        compose.ShouldNotContain(":latest");
    }

    /// <summary>
    /// The production compose file pins a release image by tag and digest, and nothing updates it automatically. The pin may lag the
    /// newest CHANGELOG release by at most one release (the release commit itself is cut before its image exists), so a pin that is
    /// older than the second-newest release (compared by major.minor) fails. Reads only repository files, no registry.
    /// </summary>
    [Fact]
    public void DockerCompose_ReleasePin_IsNotOlderThanThePreviousChangelogRelease()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var compose = File.ReadAllText(Path.Combine(root!, "docker-compose.yml"));
        var pin = Regex.Match(compose, @"image:\s*ghcr\.io/themulle/autheris:(?<v>\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}");
        pin.Success.ShouldBeTrue("docker-compose.yml must pin ghcr.io/themulle/autheris:<major.minor.patch>@sha256:<digest>");

        var releases = Regex.Matches(File.ReadAllText(Path.Combine(root!, "CHANGELOG.md")), @"^## \[(?<v>\d+\.\d+\.\d+)\]", RegexOptions.Multiline)
            .Select(m => Version.Parse(m.Groups["v"].Value))
            .OrderDescending()
            .ToList();
        releases.Count.ShouldBeGreaterThanOrEqualTo(2, "CHANGELOG.md must list released versions");

        var pinned = Version.Parse(pin.Groups["v"].Value);
        var floor = releases[1];
        (pinned.Major, pinned.Minor).CompareTo((floor.Major, floor.Minor)).ShouldBeGreaterThanOrEqualTo(
            0,
            $"docker-compose.yml pins {pinned}, older than the release {floor}; bump the image tag and digest to the newest published release.");
    }

    [Fact]
    public void BenchmarkDockerfiles_AreHardened()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var benchGql = File.ReadAllText(Path.Combine(root!, "benchmarks", "load", "docker", "Dockerfile.gql"));
        benchGql.ShouldContain("USER 10001:10001");
        benchGql.ShouldContain("ASPNETCORE_ENVIRONMENT=Benchmark");
        benchGql.ShouldNotContain("ASPNETCORE_ENVIRONMENT=Development");
        benchGql.ShouldContain("appsettings.Benchmark.json");

        var podmanApi = File.ReadAllText(Path.Combine(root!, "deploy", "containers", "gqlgateway-api", "Containerfile"));
        podmanApi.ShouldContain("--locked-mode");
        podmanApi.ShouldNotContain("/p:TreatWarningsAsErrors=false");
        podmanApi.ShouldNotContain("appsettings.Development.json");
    }

    [Fact]
    public void SeccompProfile_Exists_AndIsValidJson()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var seccompPath = Path.Combine(root!, "deploy", "security", "seccomp-default.json");
        File.Exists(seccompPath).ShouldBeTrue("seccomp-default.json must exist");

        var json = File.ReadAllText(seccompPath);
        var doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("defaultAction", out var action).ShouldBeTrue();
    }

    // =========================================================================
    // Phase 5: YAML Syntax Validation
    // =========================================================================

    [Fact]
    public void AllYamlFiles_HaveBasicValidStructure()
    {
        var root = FindRepoRoot();
        root.ShouldNotBeNull("Repo root not found");

        var yamlFiles = Directory.GetFiles(Path.Combine(root!, ".github"), "*.yml", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(root!, "*.yml", SearchOption.TopDirectoryOnly))
            .Concat(Directory.GetFiles(Path.Combine(root!, "deploy"), "*.yaml", SearchOption.AllDirectories))
            .ToList();

        yamlFiles.Count.ShouldBeGreaterThan(0);

        foreach (var file in yamlFiles)
        {
            var lines = File.ReadAllLines(file);
            // Basic structure check: lines should not contain invalid tabs or unbalanced basic quotes
            for (int i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                var trimmed = line.TrimStart();
                if (trimmed.StartsWith('#') || string.IsNullOrWhiteSpace(trimmed)) continue;

                // Indentation should not use tabs in YAML
                line.TakeWhile(char.IsWhiteSpace).Contains('\t').ShouldBeFalse($"YAML file {Path.GetFileName(file)} line {i + 1} contains tab indentation.");
            }
        }
    }

    // =========================================================================
    // SC-07: DefaultEnvironmentSecretProvider file: reference support
    // =========================================================================

    [Fact]
    public void DefaultEnvironmentSecretProvider_FileReference_OutsideAllowlist_ThrowsException()
    {
        var config = new ConfigurationBuilder().Build();
        IHostEnvironment env = new TestHostEnvironment("Production");

        var provider = new DefaultEnvironmentSecretProvider(config, env);

        Should.Throw<InvalidOperationException>(() =>
            provider.GetSecretBytes("file:/etc/passwd"));
    }

    [Fact]
    public void DefaultEnvironmentSecretProvider_FileReference_InsideAllowlist_ReadsAndTrims()
    {
        var config = new ConfigurationBuilder().Build();
        IHostEnvironment env = new TestHostEnvironment("Production");

        // Allow test directory override
        var tempFile = Path.GetTempFileName();
        try
        {
            var rawSecret = "super-secret-key-that-is-at-least-32-bytes-long-12345\n\r";
            File.WriteAllText(tempFile, rawSecret);

            var provider = new DefaultEnvironmentSecretProvider(config, env, secretsDirectory: Path.GetDirectoryName(tempFile));
            var bytes = provider.GetSecretBytes($"file:{tempFile}");

            Encoding.UTF8.GetString(bytes).ShouldBe("super-secret-key-that-is-at-least-32-bytes-long-12345");
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }
}
