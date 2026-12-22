using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// One component turns an approved access profile into grants: <c>ProfileGrantMaterializer</c> with <c>ProfileGrantDefinition</c>.
/// A grant of source <c>AccessProfile</c> is built nowhere else, so row scope, masking mode and write rules of a profile cannot diverge
/// between the approval paths.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProfileGrantMaterializationArchitectureTests
{
    private static readonly Regex AccessProfileGrantSource =
        new(@"GrantSource\s*=\s*ConsentGrantSource\.AccessProfile\b", RegexOptions.Compiled);

    [Fact]
    public void Access_profile_grants_are_built_only_by_the_profile_grant_materializer()
    {
        var builders = RepositoryScan.ProductionFiles
            .Where(f => AccessProfileGrantSource.IsMatch(string.Join('\n', RepositoryScan.CodeLines(f.Text))))
            .Select(f => f.RelativePath.Replace('\\', '/'))
            .ToList();

        builders.ShouldBe(["src/Autheris.Application/ConsentRequests/ProfileAssignments/ProfileGrantMaterializer.cs"]);
    }

    [Fact]
    public void The_profile_assignment_applier_creates_no_grants_itself()
    {
        var applier = RepositoryScan.ProductionFiles.Single(f => f.RelativePath.Replace('\\', '/').EndsWith("Governance/Requests/ProfileAssignmentApplier.cs", StringComparison.Ordinal));
        var code = string.Join('\n', RepositoryScan.CodeLines(applier.Text));

        Regex.IsMatch(code, @"new\s+Consent\s*(\(|\{)").ShouldBeFalse("the applier must not build grants itself");
        code.ShouldNotContain("InsertAndGrantAsync");
        code.ShouldContain("MaterializeProfileAsync");
    }
}
