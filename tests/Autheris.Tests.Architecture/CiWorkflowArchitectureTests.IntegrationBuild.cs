using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>Static assertions on the shared integration-build job and its consumer jobs (#1697).</summary>
public sealed partial class CiWorkflowArchitectureTests
{
    private const string IntegrationOutput = "tests/Autheris.Tests.Integration/bin/Release/net11.0/";
    private static readonly string[] IntegrationConsumers = ["integration-tests", "oracle-smoke", "sqlserver-2019-compiler-tests", "spark-integration-tests"];

    [Fact]
    [Trait("Category", "Security")]
    public void IntegrationBuildJob_IsReadOnly_SameGateAsShards_AndUploadsOneDayArtifact()
    {
        var lines = Job("ci.yml", "integration-build");
        var job = string.Join('\n', lines);

        job.ShouldContain("name: Build integration tests");
        Regex.IsMatch(job, @"^    needs: changes[ \t]*$", RegexOptions.Multiline).ShouldBeTrue("integration-build must need changes only");
        JobIf(lines).ShouldBe(JobIf(Job("ci.yml", "integration-tests")), "integration-build must carry exactly the shard gate");
        Regex.IsMatch(job, @"^    permissions:[ \t]*\r?\n      contents: read[ \t]*\r?\n(?!      )", RegexOptions.Multiline)
            .ShouldBeTrue("the job must grant contents: read only");
        job.ShouldContain("persist-credentials: false");
        job.ShouldNotContain("secrets.");
        job.ShouldContain("dotnet restore Autheris.sln --locked-mode");
        job.ShouldContain("dotnet build tests/Autheris.Tests.Integration -c Release --no-restore -p:AutherisIncludeTestAuth=true");
        job.ShouldContain("uses: actions/upload-artifact@");
        job.ShouldContain("name: integration-build");
        job.ShouldContain($"    {IntegrationOutput}\n");
        job.ShouldContain("    modules/*/bin/Release/\n", customMessage: "the host loads the workspace modules from modules/<name>/bin");
        job.ShouldContain("retention-days: 1");
        job.ShouldContain("if-no-files-found: error");
    }

    [Fact]
    public void IntegrationConsumers_DownloadSharedBuild_AndNeitherRestoreNorBuild()
    {
        foreach (var name in IntegrationConsumers)
        {
            var job = string.Join('\n', Job("ci.yml", name));
            Regex.IsMatch(job, @"^    needs: \[changes, integration-build\][ \t]*$", RegexOptions.Multiline).ShouldBeTrue($"{name}: needs");
            job.ShouldNotContain("dotnet build", customMessage: name);
            job.ShouldNotContain("dotnet restore", customMessage: name);
            job.ShouldContain("uses: actions/download-artifact@", customMessage: name);
            job.ShouldContain("name: integration-build", customMessage: name);
            job.ShouldContain("path: .\n", customMessage: name);
            job.ShouldContain($"dotnet test {IntegrationOutput}Autheris.Tests.Integration.dll", customMessage: name);
            job.ShouldNotContain("dotnet test tests/Autheris.Tests.Integration ", customMessage: name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IntegrationConsumers_AreNotGatedOnBuildResult_AndDownloadOnlyWithinTheRun()
    {
        // A skipped required check counts as passed, so a failed build must fail the consumers at the download step instead of skipping them.
        foreach (var name in IntegrationConsumers)
        {
            var lines = Job("ci.yml", name);
            (JobIf(lines) ?? "").ShouldNotContain("integration-build", customMessage: name);
            string job = string.Join('\n', lines);
            job.ShouldNotContain("run-id:", customMessage: name);
            job.ShouldNotContain("github-token:", customMessage: name);
            Regex.IsMatch(job, @"^    permissions:[ \t]*\r?\n      contents: read[ \t]*\r?\n(?!      )", RegexOptions.Multiline)
                .ShouldBeTrue($"{name}: contents: read only");
        }

        Read("ci.yml").ShouldNotContain("run-id:");
    }
}
