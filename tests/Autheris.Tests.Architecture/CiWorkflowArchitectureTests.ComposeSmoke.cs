using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>Static assertions on the compose-smoke CI job and its script (#1573 point 17).</summary>
public sealed partial class CiWorkflowArchitectureTests
{
    private const string ComposeSmokeScript = "deploy/scripts/compose-smoke-test.sh";

    private static string ComposeSmokeJob() => string.Join('\n', Job("ci.yml", "compose-smoke"));

    [Fact]
    [Trait("Category", "Security")]
    public void ComposeSmokeJob_HasReadOnlyPermissions_NoSecrets_NoPersistedCredentials()
    {
        var ci = Read("ci.yml");
        var job = ComposeSmokeJob();

        ci.ShouldNotContain("pull_request_target");
        Regex.IsMatch(ci, @"^permissions: \{\}", RegexOptions.Multiline).ShouldBeTrue("top-level permissions must stay empty");
        Regex.IsMatch(job, @"^    permissions:[ \t]*\r?\n      contents: read[ \t]*\r?\n(?!      )", RegexOptions.Multiline)
            .ShouldBeTrue("the job must grant contents: read only");
        job.ShouldNotContain("secrets.");
        job.ShouldNotContain("GITHUB_TOKEN");
        job.ShouldContain("needs: changes");
        job.ShouldContain("needs.changes.outputs.dotnet != 'false'");
        job.ShouldContain("persist-credentials: false");
        var timeout = Regex.Match(job, @"^    timeout-minutes:\s*(?<m>\d+)", RegexOptions.Multiline);
        timeout.Success.ShouldBeTrue();
        int.Parse(timeout.Groups["m"].Value).ShouldBeLessThanOrEqualTo(20);
        job.ShouldNotContain("docker push");
        job.ShouldNotContain("push: true");
        job.ShouldContain("docker build -f Dockerfile -t autheris:compose-smoke .");
        job.ShouldContain(ComposeSmokeScript);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ComposeSmokeJob_ActionsArePinnedToFullSha()
    {
        var uses = Regex.Matches(ComposeSmokeJob(), @"^\s+(?:- )?uses:\s*(?<ref>\S+)(?<rest>.*)$", RegexOptions.Multiline);
        uses.Count.ShouldBeGreaterThan(0);
        foreach (Match u in uses)
        {
            Regex.IsMatch(u.Groups["ref"].Value, @"@[0-9a-f]{40}$").ShouldBeTrue($"action must be pinned by full commit SHA: {u.Value.Trim()}");
            Regex.IsMatch(u.Groups["rest"].Value, @"#\s*v\d").ShouldBeTrue($"action pin needs a version comment: {u.Value.Trim()}");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ComposeSmokeJob_AlwaysTearsDownWithVolumes()
    {
        var job = ComposeSmokeJob();
        var teardown = Regex.Match(job, @"(?ms)^      - name: Tear down[^\n]*\n(?<body>.*?)(?=^      - name:|\z)");
        teardown.Success.ShouldBeTrue("the job needs a teardown step");
        teardown.Groups["body"].Value.ShouldContain("if: always()");
        teardown.Groups["body"].Value.ShouldContain("down -v");

        var script = RepositoryScan.ReadText(ComposeSmokeScript);
        script.ShouldContain("set -euo pipefail");
        script.ShouldContain("trap cleanup EXIT");
        script.ShouldContain("down -v");
        script.ShouldNotContain("set -x");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ComposeSmokeJob_OverrideOnlyChangesImage_AndBindsLoopback()
    {
        var script = RepositoryScan.ReadText(ComposeSmokeScript);
        var heredoc = Regex.Match(script, @"(?ms)<<YAML\r?\n(?<body>.*?)\r?\nYAML");
        heredoc.Success.ShouldBeTrue("the script must write the override file as a heredoc");
        var lines = heredoc.Groups["body"].Value.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0).ToArray();
        lines.Length.ShouldBe(3);
        lines[0].ShouldBe("services:");
        Regex.IsMatch(lines[1], @"^  \$\{SERVICE\}:$").ShouldBeTrue();
        Regex.IsMatch(lines[2], @"^    image: \S+$").ShouldBeTrue("the override may only set image");
        foreach (var forbidden in new[] { "privileged", "network_mode", "docker.sock", "volumes", "ports", "cap_add" })
        {
            heredoc.Groups["body"].Value.ShouldNotContain(forbidden);
        }

        script.ShouldContain("SERVICE='gql-gateway'");
        script.ShouldContain("docker-compose.yml -f docker-compose.dev.yml");
        script.ShouldContain("http://127.0.0.1:8080/health/ready");
        script.ShouldContain("openssl rand");
        script.ShouldNotContain("docker push");

        var compose = RepositoryScan.ReadText("docker-compose.yml");
        compose.ShouldContain("\"127.0.0.1:8080:8080\"");
        Regex.IsMatch(compose, @"^  gql-gateway:", RegexOptions.Multiline).ShouldBeTrue("the script service name must exist in docker-compose.yml");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UpdateBaselinesEnvVar_NeverSetInWorkflows()
    {
        var workflows = Directory.GetFiles(Path.Combine(RepositoryScan.RepoRoot, ".github"), "*.y*ml", SearchOption.AllDirectories);
        workflows.Length.ShouldBeGreaterThan(0);
        foreach (var file in workflows)
        {
            var text = File.ReadAllText(file);
            text.ShouldNotContain("AUTHERIS_UPDATE_BASELINES", customMessage: file);
            text.ShouldNotContain("AUTHERIS_UPDATE_SECURITY_INVENTORY", customMessage: file);
        }

        foreach (var script in Directory.GetFiles(Path.Combine(RepositoryScan.RepoRoot, "deploy", "scripts")))
        {
            File.ReadAllText(script).ShouldNotContain("AUTHERIS_UPDATE_BASELINES", customMessage: script);
        }
    }
}
