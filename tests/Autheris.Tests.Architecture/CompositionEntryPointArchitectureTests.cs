using System.Text.RegularExpressions;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// #1858 (ARCH-LAYER-7): <c>Program</c> and every host-shaped test compose the gateway through the one entry point
/// <c>AddAutherisGateway</c>, so the DI snapshot, scope validation and endpoint inventory certify the production graph. A test that
/// copies the startup sequence (more than one of the composition building blocks in one file) fails; focused wiring tests that call a
/// single building block stay allowed.
/// </summary>
public sealed partial class CompositionEntryPointArchitectureTests
{
    private static readonly string[] BuildingBlocks =
    [
        "AddGatewayInfrastructure",
        "AddGatewayAuth",
        "AddGatewayGraphQL",
        "AddGatewayModules",
        "AddAsyncJobsAndDatasourceTesting",
    ];

    [GeneratedRegex(@"\b(?<name>AddGateway\w+|AddAsyncJobsAndDatasourceTesting)\s*\(")]
    private static partial Regex BuildingBlockCall();

    [Fact]
    [Trait("Category", "Security")]
    public void Program_ComposesOnlyThroughTheEntryPoint()
    {
        var program = RepositoryScan.ReadText("src/Autheris.Api/Program.cs");

        program.ShouldContain("builder.AddAutherisGateway(");
        CalledBuildingBlocks(program).ShouldBeEmpty("Program.cs must register services only through AddAutherisGateway.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TestFiles_DoNotCopyTheStartupSequence()
    {
        var offenders = TestFiles()
            .Select(f => (f.RelativePath, Blocks: CalledBuildingBlocks(f.Text)))
            .Where(f => f.Blocks.Count > 1)
            .Select(f => $"{f.RelativePath}: {string.Join(", ", f.Blocks)}")
            .ToList();

        offenders.ShouldBeEmpty("Host-shaped tests must call AddAutherisGateway instead of repeating the Program.cs sequence.");
    }

    [Fact]
    public void Scanner_FindsCopiedSequences()
    {
        CalledBuildingBlocks("services.AddGatewayInfrastructure(o, env);\nservices.AddGatewayAuth (o, env);").ShouldBe(["AddGatewayAuth", "AddGatewayInfrastructure"]);
        CalledBuildingBlocks("builder.AddAutherisGateway(); services.AddGatewayOptions(c, e);").ShouldBeEmpty();
    }

    private static List<string> CalledBuildingBlocks(string text) =>
        BuildingBlockCall().Matches(text)
            .Select(m => m.Groups["name"].Value)
            .Where(BuildingBlocks.Contains)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();

    private static IEnumerable<RepositoryScan.SourceFile> TestFiles() =>
        RepositoryScan.EnumerateFiles("tests", "*.cs")
            .Concat(RepositoryScan.EnumerateFiles("modules", "*.cs").Where(p => p.Contains(".Tests/", StringComparison.Ordinal)))
            .Where(p => !p.EndsWith("/CompositionEntryPointArchitectureTests.cs", StringComparison.Ordinal))
            .Select(p => new RepositoryScan.SourceFile(p, RepositoryScan.ReadText(p)));
}
