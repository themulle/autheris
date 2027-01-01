namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1901: a dbt project gives a source, a model or a column a human title (<c>meta.display_name</c>, also
/// <c>meta.autheris.display_name</c>) and search terms (<c>meta.search_terms</c>). Titles set in Autheris stay unless
/// <c>updateDisplayNames</c> is requested (#1707, #1717).
/// </summary>
public sealed class DbtCatalogTitlesAndSearchTermsTests
{
    private static readonly TableIdentifier OrderHeader = new("warehouse", "erp", "t_sls_ord_0184");

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo) CreateHarness(params TableMetadata[] seeded)
    {
        var sources = new SqlDataSourceOptions();
        sources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        var repo = new InMemoryTableMetadataRepository(seeded);
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            null,
            Options.Create(new GatewayOptions { Dbt = new DbtOptions { CreateMissingTables = true, ActivateNewTables = true }, DataSources = sources }),
            null,
            null,
            null,
            null,
            null,
            null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            new InMemoryAuditLogRepository(),
            FakeSourceColumnProbe.Unavailable,
            new InMemoryAuditWriter());
        return (service, repo);
    }

    private static DbtGovernanceImportCaller Caller(bool updateDisplayNames = false) =>
        new(new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false), UpdateDisplayNames: updateDisplayNames);

    private static MemoryStream Manifest(object tableMeta, object? columnMeta = null) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?>(),
            sources = new Dictionary<string, object?>
            {
                ["source.pkg.erp.t_sls_ord_0184"] = new Dictionary<string, object?>
                {
                    ["name"] = "t_sls_ord_0184",
                    ["database"] = "warehouse",
                    ["schema"] = "erp",
                    ["description"] = "Kopfdaten",
                    ["tags"] = Array.Empty<string>(),
                    ["meta"] = tableMeta,
                    ["columns"] = new Dictionary<string, object>
                    {
                        ["t_ofbp"] = new { name = "t_ofbp", data_type = "varchar", description = "Business partner", tags = Array.Empty<string>(), meta = columnMeta ?? new { } }
                    }
                }
            }
        }));

    private static TableMetadata Seed(string displayName, string? columnDisplayName = null, IReadOnlyDictionary<string, string>? columnMeta = null, IReadOnlyDictionary<string, string>? sourceMeta = null)
    {
        var tableId = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = OrderHeader,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSql",
                SourceName = "warehouse",
                SchemaName = "erp",
                TableName = "t_sls_ord_0184",
                DisplayName = displayName,
                Description = "existing",
                DbtUniqueId = "source.pkg.erp.t_sls_ord_0184",
                SourceMeta = sourceMeta,
                IsActive = true
            },
            Columns =
            [
                new TableColumn
                {
                    Id = Guid.NewGuid(),
                    TableId = tableId,
                    ColumnName = "t_ofbp",
                    DataType = "varchar",
                    DisplayName = columnDisplayName,
                    Meta = columnMeta ?? new Dictionary<string, string>()
                }
            ]
        };
    }

    private static async Task<TableMetadata> SyncAsync(DbtMetadataIngestionService service, InMemoryTableMetadataRepository repo, MemoryStream manifest, bool updateDisplayNames = false)
    {
        var result = await service.IngestManifestStreamAsync(manifest, Caller(updateDisplayNames));
        result.Success.ShouldBeTrue(string.Join("; ", result.Warnings));
        return repo.Peek(OrderHeader).ShouldNotBeNull();
    }

    [Fact]
    public async Task Create_TitleAndColumnTitleAndSearchTerms_FromMeta()
    {
        var (service, repo) = CreateHarness();

        var table = await SyncAsync(
            service,
            repo,
            Manifest(
                new { display_name = "Sales order header", search_terms = new[] { "sales order", "customer order" } },
                new { display_name = "Customer", search_terms = new[] { "business partner" } }));

        table.Table.DisplayName.ShouldBe("Sales order header");
        table.Columns.Single().DisplayName.ShouldBe("Customer");
        CatalogSearchTerms.OfTable(table.Table).ShouldBe(["sales order", "customer order"]);
        CatalogSearchTerms.OfColumn(table.Columns.Single()).ShouldBe(["business partner"]);

        // Reserved keys are never shown as source meta.
        (DiscoveryTextSanitizer.SanitizeSourceMeta(table.Table.SourceMeta) ?? new Dictionary<string, string>()).Keys
            .ShouldNotContain(k => k.StartsWith("autheris.", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Create_NestedAutherisTitleWins_AndIsSanitized()
    {
        var (service, repo) = CreateHarness();

        var table = await SyncAsync(
            service,
            repo,
            Manifest(new { display_name = "flat", autheris = new { display_name = "  Nested\u202E title\u0000 " } }));

        table.Table.DisplayName.ShouldBe("Nested title");
    }

    [Fact]
    public async Task Create_WithoutTitle_KeepsTheNodeName()
    {
        var (service, repo) = CreateHarness();

        var table = await SyncAsync(service, repo, Manifest(new { owner = "x" }));

        table.Table.DisplayName.ShouldBe("t_sls_ord_0184");
        table.Columns.Single().DisplayName.ShouldBeNull();
        CatalogSearchTerms.OfTable(table.Table).ShouldBeEmpty();
    }

    [Fact]
    public async Task Sync_DbtDerivedName_FollowsNewTitle_AndLaterTitleChanges()
    {
        var (service, repo) = CreateHarness(Seed("t_sls_ord_0184"));

        var first = await SyncAsync(service, repo, Manifest(new { display_name = "Sales order header" }));
        first.Table.DisplayName.ShouldBe("Sales order header");

        var second = await SyncAsync(service, repo, Manifest(new { display_name = "Sales order headers" }));
        second.Table.DisplayName.ShouldBe("Sales order headers");

        var removed = await SyncAsync(service, repo, Manifest(new { }));
        removed.Table.DisplayName.ShouldBe("t_sls_ord_0184");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtTitle_HandSetTitle_IsKeptWithoutUpdateDisplayNames()
    {
        var (service, repo) = CreateHarness(Seed("Auftragskopf (Vertrieb)", columnDisplayName: "Kunde (manuell)"));

        var kept = await SyncAsync(
            service,
            repo,
            Manifest(new { display_name = "Sales order header" }, new { display_name = "Customer" }));

        kept.Table.DisplayName.ShouldBe("Auftragskopf (Vertrieb)");
        kept.Columns.Single().DisplayName.ShouldBe("Kunde (manuell)");

        var forced = await SyncAsync(
            service,
            repo,
            Manifest(new { display_name = "Sales order header" }, new { display_name = "Customer" }),
            updateDisplayNames: true);

        forced.Table.DisplayName.ShouldBe("Sales order header");
        forced.Columns.Single().DisplayName.ShouldBe("Customer");
    }

    [Fact]
    public async Task Sync_ColumnTitleFromManifest_FollowsAndIsClearedWhenRemoved()
    {
        var (service, repo) = CreateHarness(Seed("t_sls_ord_0184"));

        (await SyncAsync(service, repo, Manifest(new { }, new { display_name = "Customer" }))).Columns.Single().DisplayName.ShouldBe("Customer");
        (await SyncAsync(service, repo, Manifest(new { }, new { display_name = "Business partner" }))).Columns.Single().DisplayName.ShouldBe("Business partner");
        (await SyncAsync(service, repo, Manifest(new { }, new { }))).Columns.Single().DisplayName.ShouldBeNull();
    }

    [Fact]
    public async Task Sync_SearchTerms_FollowTheManifest()
    {
        var (service, repo) = CreateHarness(Seed("t_sls_ord_0184"));

        var added = await SyncAsync(service, repo, Manifest(new { search_terms = "[\"sales order\"]" }));
        CatalogSearchTerms.OfTable(added.Table).ShouldBe(["sales order"]);

        var removed = await SyncAsync(service, repo, Manifest(new { }));
        CatalogSearchTerms.OfTable(removed.Table).ShouldBeEmpty();
        (removed.Table.SourceMeta?.ContainsKey(CatalogSearchTerms.TableMetaKey) ?? false).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SearchTerms_MalformedOrOversized_AreIgnoredWithoutFailingTheSync()
    {
        var (service, repo) = CreateHarness();

        var table = await SyncAsync(
            service,
            repo,
            Manifest(new
            {
                search_terms = new object[] { new { nested = 1 }, 42, new string('x', 500), "ok\u202Eterm" },
                display_name = new string('t', 1000)
            }));

        CatalogSearchTerms.OfTable(table.Table).ShouldAllBe(t => t.Length <= CatalogSearchTerms.MaxTermRunes && !t.Contains('\u202E'));
        table.Table.DisplayName.Length.ShouldBeLessThanOrEqualTo(DiscoveryTextSanitizer.MaxDisplayNameRunes);
    }
}
