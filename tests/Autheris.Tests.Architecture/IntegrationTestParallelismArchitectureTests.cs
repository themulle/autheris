namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;
using Xunit;
using static IntegrationParallelismAnalyzer;

/// <summary>
/// Issue #1695: the integration test assembly runs xUnit collections in parallel only for explicitly allow-listed,
/// host-free and global-free lanes. Every unattributed class stays in the single serial default collection.
/// </summary>
public sealed class IntegrationTestParallelismArchitectureTests
{
    private const string IntegrationDir = "tests/Autheris.Tests.Integration";

    private static readonly Lazy<(Model Model, Baseline Baseline)> Loaded = new(() =>
    {
        var files = RepositoryScan.EnumerateFiles(IntegrationDir, "*.cs")
            .Concat(RepositoryScan.EnumerateFiles("tests/Autheris.Tests.Common", "*.cs"))
            .Select(f => (f, RepositoryScan.ReadText(f)));
        var model = Parse(files, f => f.StartsWith(IntegrationDir + "/", StringComparison.Ordinal));
        var baseline = Baseline.Parse(
            RepositoryScan.ReadBaseline("integration-parallel-allowlist.txt")
                .Concat(RepositoryScan.ReadBaseline("integration-parallel-helpers.txt")));
        return (model, baseline);
    });

    private static Model Synthetic(string source) => Parse([("tests/Autheris.Tests.Integration/Synthetic.cs", source)], _ => true);

    private static Baseline Listed(params string[] lines) => Baseline.Parse(lines);

    [Fact]
    [Trait("Category", "Security")]
    public void RunnerConfig_EnablesBoundedConservativeCollectionParallelism()
    {
        using var doc = JsonDocument.Parse(RepositoryScan.ReadText(IntegrationDir + "/xunit.runner.json"));
        var root = doc.RootElement;
        root.GetProperty("parallelizeAssembly").GetBoolean().ShouldBeFalse();
        root.GetProperty("parallelizeTestCollections").GetBoolean().ShouldBeTrue();
        root.GetProperty("maxParallelThreads").GetInt32().ShouldBeInRange(2, 4);
        root.GetProperty("parallelAlgorithm").GetString().ShouldBe("conservative");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AssemblyAttribute_UsesCollectionPerAssembly()
    {
        var attributes = RepositoryScan.EnumerateFiles(IntegrationDir, "*.cs")
            .SelectMany(f => CSharpSyntaxTree.ParseText(RepositoryScan.ReadText(f)).GetRoot().DescendantNodes().OfType<AttributeListSyntax>())
            .Where(l => l.Target?.Identifier.IsKind(SyntaxKind.AssemblyKeyword) == true)
            .SelectMany(l => l.Attributes)
            .Where(a => a.Name.ToString() == "CollectionBehavior")
            .ToList();
        attributes.Count.ShouldBe(1);
        var args = attributes[0].ArgumentList!.Arguments;
        args[0].Expression.ToString().ShouldBe("CollectionBehavior.CollectionPerAssembly");
        args.Any(a => a.NameEquals?.Name.Identifier.Text == "DisableTestParallelization" && a.Expression.IsKind(SyntaxKind.TrueLiteralExpression))
            .ShouldBeFalse("DisableTestParallelization = true would disable every lane");
        var max = args.Single(a => a.NameEquals?.Name.Identifier.Text == "MaxParallelThreads").Expression;
        int.Parse(max.ToString()).ShouldBeInRange(2, 4);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void EveryCollectionDefinition_IsSerialOrAllowListed()
    {
        var (model, baseline) = Loaded.Value;
        CollectionDefinitionProblems(model, baseline).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void EveryParallelOptIn_MatchesItsClassAndIsAllowListed()
    {
        var (model, baseline) = Loaded.Value;
        OptInProblems(model, baseline).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ParallelLaneClasses_AreHostFreeAndGlobalFree()
    {
        var (model, baseline) = Loaded.Value;
        TokenProblems(model, baseline, GlobalTokens.Concat(AmbientTokens)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void HostBackedClasses_AreNeverInParallelLanes()
    {
        var (model, baseline) = Loaded.Value;
        TokenProblems(model, baseline, HostTokens).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProcessGlobalMutations_RunInTheSerialCollection()
    {
        var (model, baseline) = Loaded.Value;
        MutatorProblems(model).ShouldBeEmpty();
        TokenProblems(model, baseline, AmbientTokens).ShouldBeEmpty("ambient production statics must stay in the default or isolated lane");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ParallelLaneClasses_DoNotReferenceTaintedStaticHelpers()
    {
        var (model, baseline) = Loaded.Value;
        TaintedHelperProblems(model, baseline).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AllowListBaseline_HasNoStaleOrDuplicateEntries()
    {
        var (model, baseline) = Loaded.Value;
        BaselineProblems(model, baseline).ShouldBeEmpty();
        var lines = RepositoryScan.ReadBaseline("integration-parallel-allowlist.txt");
        lines.ShouldAllBe(l => l.StartsWith("collection:", StringComparison.Ordinal) || l.StartsWith("class:", StringComparison.Ordinal));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Host.CreateDefaultBuilder()")]
    [InlineData("Host.CreateApplicationBuilder()")]
    [InlineData("WebApplication.CreateBuilder()")]
    [InlineData("new HostBuilder()")]
    [InlineData("WebHost.CreateDefaultBuilder()")]
    public void Ratchet_Fails_WhenParallelClassBuildsGenericHost(string hostStart)
    {
        var model = Synthetic($$"""
            namespace N;
            [Collection("Parallel.BadTests")]
            public sealed class BadTests { public void Start() { var b = {{hostStart}}; } }
            """);
        var baseline = Listed("class:N.BadTests");
        OptInProblems(model, baseline).ShouldBeEmpty();
        TokenProblems(model, baseline, HostTokens).ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ratchet_Fails_WhenParallelClassUsesWebApplicationFactory()
    {
        var model = Synthetic("""
            namespace N;
            [Collection("Parallel.BadTests")]
            public sealed class BadTests { private readonly WebApplicationFactory<Program> _f = new(); }
            """);
        var baseline = Listed("class:N.BadTests");
        OptInProblems(model, baseline).ShouldBeEmpty();
        TokenProblems(model, baseline, HostTokens).ShouldNotBeEmpty();

        var viaFixture = Synthetic("""
            namespace N;
            public sealed class Fx { private IntegrationHost _h; }
            [CollectionDefinition(Name)]
            public sealed class LaneCollection : ICollectionFixture<Fx> { public const string Name = "Lane"; }
            [Collection(LaneCollection.Name)]
            public sealed class Uses { }
            """);
        TokenProblems(viaFixture, Listed("collection:Lane"), HostTokens).ShouldNotBeEmpty();
        CollectionDefinitionProblems(viaFixture, Listed()).ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ratchet_Fails_WhenParallelClassCallsTaintedHelper()
    {
        var model = Synthetic("""
            namespace N;
            public static class Helper { public static void Go() { NpgsqlConnection.ClearAllPools(); } }
            [Collection("Parallel.BadTests")]
            public sealed class BadTests { public void T() => Helper.Go(); }
            """);
        TaintedHelperProblems(model, Listed("class:N.BadTests")).ShouldContain(p => p.Contains("'Helper'", StringComparison.Ordinal));
        TaintedHelperProblems(model, Listed("class:N.BadTests", "helper-ok:Helper")).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ratchet_Fails_WhenGlobalMutatorLacksSerialCollection()
    {
        var bad = Synthetic("""
            namespace N;
            public sealed class Mutator { public void T() { Environment.SetEnvironmentVariable("X", "1"); } }
            """);
        MutatorProblems(bad).ShouldNotBeEmpty();

        var good = Synthetic("""
            namespace N;
            [CollectionDefinition(Name, DisableParallelization = true)]
            public sealed class SerialIntegrationCollection { public const string Name = "SerialIntegration"; }
            [Collection(SerialIntegrationCollection.Name)]
            public sealed class Mutator { public void T() { Environment.SetEnvironmentVariable("X", "1"); } }
            """);
        MutatorProblems(good).ShouldBeEmpty();

        // Comments and string contents never count as tokens.
        MutatorProblems(Synthetic("""
            namespace N;
            public sealed class Quiet { public string T() => "Environment.SetEnvironmentVariable"; } // AppContext.SetSwitch
            """)).ShouldBeEmpty();
    }
}
