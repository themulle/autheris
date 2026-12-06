namespace Autheris.Tests.Unit.Api;

using System.IO;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

/// <summary>Success bodies of revoke, deprovision, doc-index sync and dbt health reset carry no prose and no user key.</summary>
[Trait("Category", "Security")]
public sealed class SuccessBodyTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    [Theory]
    [InlineData("src/Autheris.Api/Endpoints/GovernanceEndpoints.Access.cs")]
    [InlineData("src/Autheris.Api/Endpoints/SubjectLifecycleEndpoints.cs")]
    [InlineData("src/Autheris.Api/Endpoints/DocIngestionEndpoints.cs")]
    [InlineData("modules/Autheris.Modules.Dbt/Endpoints/DbtEndpoints.Health.cs")]
    public void RevokeSubjectLifecycleDocIngestionDbtHealth_ContainNoFreeTextOrUserKey(string relativePath)
    {
        var source = File.ReadAllText(Path.Combine(RepoRoot(), relativePath));

        Regex.IsMatch(source, @"Results\.Ok\(new \{\s*message\s*=").ShouldBeFalse();
        source.ShouldNotContain("successfully revoked");
        source.ShouldNotContain("locked and deprovisioned");
        source.ShouldNotContain("health reset to healthy");
        source.ShouldNotContain("Synchronized {count}");
    }
}
