using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The merge of a catalog write with the stored governance state is one function (<c>CatalogGovernanceRatchet.Merge</c>) that the upsert runs
/// inside its write transaction. A writer states an intent on <c>TableMetadata.WriteIntent</c> instead of merging beforehand; the only
/// callers outside the upsert are the planning previews that report what the upsert will do.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogMergeArchitectureTests
{
    private static readonly string[] AllowedCallers =
    [
        "Autheris.Application/Catalog/Services/CatalogGovernanceRatchet.cs",
        "Autheris.Application/Catalog/Services/OpenApiIngestionService.cs",
        "Autheris.Application/Catalog/Sync/HttpApiSyncService.cs",
        "Autheris.Infrastructure/Persistence/Catalog/CatalogBatchUpsertHelper.Merge.cs"
    ];

    private static readonly Regex MergeCall = new(@"CatalogGovernanceRatchet\s*\.\s*Merge\s*\(",
        RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(2));

    [Fact]
    public void OnlyTheUpsertAndThePlanningPreviewsCallTheCatalogMerge()
    {
        var offenders = RepositoryScan.ProductionFiles
            .Where(f => MergeCall.IsMatch(f.Text))
            .Select(f => f.RelativePath.Replace("src/", string.Empty, StringComparison.Ordinal))
            .Where(path => !AllowedCallers.Contains(path, StringComparer.Ordinal))
            .ToList();
        offenders.AddRange(ModuleProductionFiles()
            .Where(path => MergeCall.IsMatch(RepositoryScan.ReadText(path)))
            .Where(path => !AllowedCallers.Contains(path, StringComparer.Ordinal)));

        offenders.ShouldBeEmpty("Do not merge with the stored state before an upsert: set TableMetadata.WriteIntent and let the upsert merge inside its transaction.");
    }

    /// <summary>The C# files of the modules (not their test projects): a module writes tables through the same upsert.</summary>
    private static IEnumerable<string> ModuleProductionFiles() =>
        RepositoryScan.EnumerateFiles("modules", "*.cs")
            .Where(path => !path.Split('/')[1].EndsWith(".Tests", StringComparison.Ordinal));

    [Fact]
    public void TheUpsertRunsTheMergeInsideItsTransaction()
    {
        var helper = RepositoryScan.ProductionFiles.Single(f => f.RelativePath.EndsWith("Persistence/Catalog/CatalogBatchUpsertHelper.Merge.cs", StringComparison.Ordinal));
        var chunk = RepositoryScan.ProductionFiles.Single(f => f.RelativePath.EndsWith("Persistence/Catalog/CatalogBatchUpsertHelper.cs", StringComparison.Ordinal));

        MergeCall.IsMatch(helper.Text).ShouldBeTrue();
        chunk.Text.ShouldContain("MergeWithStoredState(");
    }

    [Theory]
    [InlineData("var merged = CatalogGovernanceRatchet.Merge(incoming, existing);")]
    [InlineData("CatalogGovernanceRatchet\n    .Merge (a, b, out var s)")]
    public void Pattern_RecognisesTheCallForms(string sample)
    {
        // guards the pattern: a renamed type or a broken regex would turn the test above into a test that can never fail
        MergeCall.IsMatch(sample).ShouldBeTrue();
    }
}
