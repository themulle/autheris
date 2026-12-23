using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// <c>TableMetadata.ColumnClassifications</c> carries the global classification rows only. Production code decides from the effective
/// classifications (global plus local) of <c>EffectiveColumnClassifications</c> (read at the start of a decision and attached to it), and reads
/// the metadata member only in the places listed here, each with its reason. A new reader is a new decision about a second source of truth: it
/// has to be justified here, not added silently.
/// </summary>
[Trait("Category", "Security")]
public sealed class EffectiveColumnClassificationReadTests
{
    private static readonly string[] CheckedRoots = ["src", "modules"];

    /// <summary>The files that may read the member, with the reason. Everything else reads the effective classifications.</summary>
    private static readonly Dictionary<string, string> AllowedReaders = new(StringComparer.Ordinal)
    {
        ["src/Autheris.Domain/Model/ClassificationModels.cs"] = "the one sensitivity rule and the global-row helpers over the metadata",
        ["src/Autheris.Domain/Model/EffectiveColumnPolicy.cs"] = "wraps metadata that already carries the effective facts",
        ["src/Autheris.Application/Policy/Classification/EffectiveColumnClassifications.cs"] = "the one merge of the global and the local rows",
        ["src/Autheris.Application/Policy/TableAccessPolicy.Classification.cs"] = "reads the metadata of the query, which the decision point made effective",
        ["src/Autheris.Application/Policy/RowScopes/RowScopeCompiler.PerCell.cs"] = "reads the metadata of the query, which the decision point made effective",
        ["src/Autheris.Application/Services/TableMetadataSensitivityLookup.cs"] = "combines the global rows with its own read of the local rows",
        ["src/Autheris.Application/Catalog/Discovery/DiscoveryService.AccessState.cs"] = "decides which columns need a read of the local rows, then unions them",
        ["src/Autheris.Application/Mcp/Services/McpDatasetCatalog.cs"] = "short-circuit only when the catalog has no classification resolver",
        ["src/Autheris.Application/Governance/Provisioning/UcProvisioningEligibility.cs"] = "is fed the effective facts by the Unity Catalog table context source",
        ["src/Autheris.Application/Analytics/Semantic/SemanticResultCacheCodec.cs"] = "fingerprint of the stored table definition for a cache key",
        ["src/Autheris.Application/Catalog/CatalogTablePersistedProjection.cs"] = "the persisted projection of the stored global rows",
        ["src/Autheris.Application/Catalog/Services/CatalogGovernanceRatchet.cs"] = "write side: merges stored and incoming global rows",
        ["src/Autheris.Application/Catalog/Sync/HttpApiSyncGovernanceDeclarations.cs"] = "write side: declares global rows from a sync",
        ["src/Autheris.Application/Catalog/Sync/HttpApiSyncPluginTables.cs"] = "write side: plans global rows from a sync",
        ["src/Autheris.Application/Catalog/Sync/HttpApiSyncService.Planning.cs"] = "write side: compares stored and planned global rows",
        ["src/Autheris.Api/Endpoints/CatalogDefinitionProtection.cs"] = "unions the stored global rows with the repository rows of removed columns",
        ["modules/Autheris.Modules.Dbt/DbtMetadataIngestionService.cs"] = "write side: ingestion adds global rows",
        ["src/Autheris.Infrastructure/Persistence/Catalog/CatalogBatchUpsertHelper.cs"] = "storage: writes the global rows",
        ["src/Autheris.Infrastructure/Persistence/Catalog/CatalogRowHydrator.ColumnUpsert.cs"] = "storage: writes the global rows",
        ["src/Autheris.Infrastructure/Persistence/Dialects/GovernanceTable.cs"] = "names the storage table (an enum member, not the metadata member)"
    };

    private static readonly Regex MemberRead = new(@"\.ColumnClassifications\b", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    private static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above the test output directory.");
        return dir.FullName;
    }

    private static bool IsProductionSource(string root, string file)
    {
        var relative = Path.GetRelativePath(root, file).Replace('\\', '/');
        return !relative.Contains("/obj/", StringComparison.Ordinal)
            && !relative.Contains("/bin/", StringComparison.Ordinal)
            && !relative.Split('/')[..^1].Any(static segment => segment.EndsWith(".Tests", StringComparison.Ordinal));
    }

    private static IEnumerable<(string File, int Line)> Reads(string root) =>
        CheckedRoots
            .Select(d => Path.Combine(root, d))
            .Where(Directory.Exists)
            .SelectMany(d => Directory.EnumerateFiles(d, "*.cs", SearchOption.AllDirectories))
            .Where(f => IsProductionSource(root, f))
            .SelectMany(f => File.ReadLines(f)
                .Select((line, i) => (File: Path.GetRelativePath(root, f).Replace('\\', '/'), Line: i + 1, Text: line.TrimStart()))
                .Where(x => !x.Text.StartsWith("//", StringComparison.Ordinal) && MemberRead.IsMatch(x.Text))
                .Select(x => (x.File, x.Line)));

    [Fact]
    public void Product_and_federation_code_do_not_read_the_global_only_classification_member()
    {
        var root = RepositoryRoot();
        var offenders = Reads(root)
            .Where(r => !AllowedReaders.ContainsKey(r.File))
            .Select(r => $"{r.File}:{r.Line}")
            .ToList();

        offenders.ShouldBeEmpty("Read the effective classifications (decision.ColumnPolicy or EffectiveColumnClassifications) instead, or justify the reader in AllowedReaders.");
    }

    [Fact]
    public void Every_allowed_reader_still_reads_the_member()
    {
        var root = RepositoryRoot();
        var readers = Reads(root).Select(r => r.File).ToHashSet(StringComparer.Ordinal);

        AllowedReaders.Keys.Where(k => !readers.Contains(k)).ShouldBeEmpty("Remove the entry from AllowedReaders: the file no longer reads the member.");
    }
}
