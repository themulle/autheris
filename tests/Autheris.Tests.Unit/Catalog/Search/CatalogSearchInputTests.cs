namespace Autheris.Tests.Unit.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.AI;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1901: the search input beyond names and descriptions. Tags, domain and owner display names fill <c>TagsAndOwner</c>,
/// declared search terms fill <c>SearchTerms</c> (weighted like the display name), column search terms rank like column names.
/// </summary>
public sealed class CatalogSearchInputTests
{
    private static readonly TableIdentifier Orders = new("sales", "erp", "t_sls_ord_0184");
    private static readonly TableIdentifier Invoices = new("sales", "erp", "t_fin_inv_0001");
    private static readonly TableIdentifier Shipments = new("logistics", "erp", "t_lgs_shp_0007");

    private static TableMetadata Table(
        TableIdentifier id,
        string? description = null,
        IReadOnlyList<string>? catalogTags = null,
        IReadOnlyDictionary<string, string>? sourceMeta = null,
        params TableColumn[] columns) =>
        new()
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DisplayName = id.TableName,
                Description = description,
                SourceMeta = sourceMeta,
                IsActive = true
            },
            CatalogTags = catalogTags ?? [],
            Columns = columns.Length == 0 ? [new TableColumn { ColumnName = "id", DataType = "bigint" }] : columns
        };

    private static IReadOnlyDictionary<string, string> SearchTermsMeta(params string[] terms) =>
        new Dictionary<string, string> { [CatalogSearchTerms.TableMetaKey] = CatalogSearchTerms.Serialize(terms)! };

    private static TableColumn Column(string name, string? description = null, string? searchTerms = null) =>
        new()
        {
            ColumnName = name,
            DataType = "varchar",
            Description = description,
            Meta = searchTerms is null ? new Dictionary<string, string>() : new Dictionary<string, string> { ["search_terms"] = searchTerms }
        };

    private static async Task<CatalogSearchEngine> EngineAsync(IReadOnlyList<TableMetadata> tables, IContainerOwnership? ownership = null)
    {
        var engine = new CatalogSearchEngine(
            new LocalDeterministicEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
            NullLogger<CatalogSearchEngine>.Instance,
            ownership: ownership);
        await engine.RebuildIndexAsync(tables);
        return engine;
    }

    private static async Task<IReadOnlyList<TableIdentifier>> SearchAsync(
        CatalogSearchEngine engine,
        string query,
        Func<TableIdentifier, bool>? isAllowed = null)
    {
        var hits = await engine.SearchAsync(new CatalogSearchQuery(query, Limit: 10, Mode: CatalogSearchMode.KeywordBm25), isAllowed ?? (_ => true));
        return hits.Select(h => h.TableIdentifier).ToList();
    }

    [Fact]
    public void BuildDocuments_FillsTagsAndOwnerFromDomainTagsAndOwners()
    {
        var table = Table(Orders, catalogTags: ["order-to-cash", "erp-core"]);

        var (doc, _) = CatalogSearchDocumentBuilder.BuildDocuments(table, ownerDisplayNames: ["Maria Huber"]);

        doc.TagsAndOwner.ShouldContain("sales");
        doc.TagsAndOwner.ShouldContain("order-to-cash");
        doc.TagsAndOwner.ShouldContain("erp-core");
        doc.TagsAndOwner.ShouldContain("Maria Huber");
    }

    [Fact]
    public void BuildDocuments_TableTagsAreTheFallbackOfCatalogTags()
    {
        var table = Table(Orders) with { Table = Table(Orders).Table with { Tags = ["legacy-tag"] } };

        CatalogSearchDocumentBuilder.BuildDocuments(table).Document.TagsAndOwner.ShouldContain("legacy-tag");
    }

    [Fact]
    public void BuildDocuments_SearchTermsGoToTheirOwnField_ColumnTermsToColumnNames()
    {
        var table = Table(
            Orders,
            sourceMeta: SearchTermsMeta("sales order", "customer order"),
            columns: Column("t_ofbp", "Kunde", "[\"customer\", \"business partner\"]"));

        var (doc, _) = CatalogSearchDocumentBuilder.BuildDocuments(table);

        doc.SearchTerms.ShouldContain("sales order");
        doc.SearchTerms.ShouldContain("customer order");
        doc.ColumnNames.ShouldContain("business partner");
        doc.SearchTerms.ShouldNotContain("business partner");
        CatalogSearchDocumentBuilder.BuildEmbeddingText(table).ShouldContain("customer order");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ColumnSearchTerms_HiddenTextColumn_NotIndexed()
    {
        var table = Table(Orders, columns: [Column("salary_band", "Tarif", "[\"compensation grade\"]"), Column("id")]);
        var hidden = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "salary_band" };

        var (doc, combined) = CatalogSearchDocumentBuilder.BuildDocuments(table, hidden);

        doc.ColumnNames.ShouldNotContain("compensation");
        combined.ShouldNotContain("compensation");
        CatalogSearchDocumentBuilder.BuildEmbeddingText(table, hidden).ShouldNotContain("compensation");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ColumnSearchTerms_RestrictedTable_DoNotScore()
    {
        var table = Table(Orders, columns: Column("t_ofbp", "Kunde", "[\"debitorenkonto\"]"));
        var index = new Bm25SearchIndex([CatalogSearchDocumentBuilder.BuildDocuments(table).Document]);

        index.Search("debitorenkonto").ShouldHaveSingleItem().TableId.ShouldBe(Orders);
        index.Search("debitorenkonto", isColumnRestricted: _ => true).ShouldBeEmpty();
    }

    [Fact]
    public async Task TagsAndOwner_TableIsFoundByTagOwnerAndDomain()
    {
        var ownership = new InMemoryContainerOwnership()
            .AssignOwner(Orders, new ContainerOwnerEntry { AdSid = new Sid("S-1-5-21-OWNER"), DisplayName = "Maria Huber", Email = "mhuber@example.test" });
        var engine = await EngineAsync(
            [Table(Orders, "Kopfdaten", catalogTags: ["order-to-cash"]), Table(Shipments, "Sendungen")],
            ownership);

        (await SearchAsync(engine, "Huber")).ShouldBe([Orders]);
        (await SearchAsync(engine, "order-to-cash")).ShouldBe([Orders]);
        (await SearchAsync(engine, "logistics")).ShouldBe([Shipments]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TagsAndOwner_IndexesOwnerDisplayNameOnly_NeverEmail()
    {
        var ownership = new InMemoryContainerOwnership()
            .AssignOwner(Orders, new ContainerOwnerEntry { AdSid = new Sid("S-1-5-21-4711"), DisplayName = "Maria Huber", Email = "mhuber.secret@corp.test" });
        var engine = await EngineAsync([Table(Orders, "Kopfdaten")], ownership);

        (await SearchAsync(engine, "Maria")).ShouldBe([Orders]);
        (await SearchAsync(engine, "mhuber.secret")).ShouldBeEmpty();
        (await SearchAsync(engine, "corp.test")).ShouldBeEmpty();
        (await SearchAsync(engine, "S-1-5-21-4711")).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TagsAndOwner_InvisibleTable_IsNotFoundByOwnerOrTag()
    {
        var ownership = new InMemoryContainerOwnership()
            .AssignOwner(Orders, new ContainerOwnerEntry { AdSid = new Sid("S-1-5-21-OWNER"), DisplayName = "Maria Huber" });
        var engine = await EngineAsync(
            [Table(Orders, "Kopfdaten", catalogTags: ["order-to-cash"], sourceMeta: SearchTermsMeta("sales order")), Table(Shipments, "Sendungen")],
            ownership);

        bool OnlyShipments(TableIdentifier id) => id == Shipments;
        (await SearchAsync(engine, "Huber", OnlyShipments)).ShouldBeEmpty();
        (await SearchAsync(engine, "order-to-cash", OnlyShipments)).ShouldBeEmpty();
        (await SearchAsync(engine, "sales order", OnlyShipments)).ShouldBeEmpty();
        (await SearchAsync(engine, "sales", OnlyShipments)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OwnershipLookupFailure_RebuildSucceedsWithoutOwners()
    {
        var engine = await EngineAsync([Table(Orders, "Kopfdaten")], new ThrowingOwnership());

        engine.IsIndexReady.ShouldBeTrue();
        (await SearchAsync(engine, "Kopfdaten")).ShouldBe([Orders]);
    }

    [Fact]
    public async Task SearchTerms_RankAheadOfDescriptionOnlyMatches()
    {
        var engine = await EngineAsync(
        [
            Table(Invoices, "Rechnungen zu jeder customer order mit Betrag und Steuer."),
            Table(Shipments, "Sendungen je customer order und Lieferadresse."),
            Table(Orders, "Kopfdaten", sourceMeta: SearchTermsMeta("sales order", "customer order", "SO"))
        ]);

        (await SearchAsync(engine, "customer order"))[0].ShouldBe(Orders);
    }

    [Fact]
    public async Task ColumnDisplayName_RanksLikeAColumnName_NotLikeADescription()
    {
        var withTitle = Table(Orders, "Kopf", columns: new TableColumn { ColumnName = "t_ofbp", DataType = "varchar", DisplayName = "Kundennummer" });
        var withDescription = Table(Invoices, "Kopf", columns: new TableColumn { ColumnName = "t_ofbp", DataType = "varchar", Description = "Kundennummer" });
        var engine = await EngineAsync([withDescription, withTitle]);

        (await SearchAsync(engine, "Kundennummer")).ShouldBe([Orders, Invoices]);
    }

    [Theory]
    [InlineData("[\"sales order\", \"customer order\"]", new[] { "sales order", "customer order" })]
    [InlineData("sales order", new[] { "sales order" })]
    [InlineData("[\"a\", 42, \"a\", \"b\"]", new[] { "a", "b" })]
    [InlineData("[not json", new string[0])]
    [InlineData("{\"x\": 1}", new string[0])]
    public void Parse_AcceptsListsAndPlainText(string raw, string[] expected)
    {
        CatalogSearchTerms.Parse(raw).ShouldBe(expected);
    }

    [Fact]
    public void FromMeta_NestedAutherisWins_AndLimitsApply()
    {
        var meta = new Dictionary<string, string>
        {
            ["search_terms"] = "[\"flat\"]",
            ["autheris"] = "{\"search_terms\": [\"nested\"]}"
        };
        CatalogSearchTerms.FromMeta(meta).ShouldBe(["nested"]);

        var many = "[" + string.Join(",", Enumerable.Range(0, 50).Select(i => $"\"term{i}\"")) + "]";
        CatalogSearchTerms.Parse(many).Count.ShouldBe(CatalogSearchTerms.MaxTerms);
        CatalogSearchTerms.Parse("[\"" + new string('x', 300) + "\"]").ShouldHaveSingleItem().Length.ShouldBe(CatalogSearchTerms.MaxTermRunes);
        CatalogSearchTerms.Parse(new string(' ', 2) + "[\"" + new string('y', CatalogSearchTerms.MaxRawLength) + "\"]").ShouldBeEmpty();
        CatalogSearchTerms.Parse("[\"a\\u0000b\\u202Ec\"]").ShouldHaveSingleItem().ShouldBe("abc");
    }

    [Fact]
    public async Task GermanWordFormsOption_ReachesTheIndex()
    {
        var tables = new[] { Table(Orders, "Reparatur-Auftrag"), Table(Shipments, "Sendungen") };
        var off = await EngineAsync(tables);
        var on = new CatalogSearchEngine(
            new LocalDeterministicEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None, GermanWordForms = true }),
            NullLogger<CatalogSearchEngine>.Instance);
        await on.RebuildIndexAsync(tables);

        (await SearchAsync(off, "Aufträge")).ShouldBeEmpty();
        (await SearchAsync(on, "Aufträge")).ShouldBe([Orders]);
    }

    private sealed class ThrowingOwnership : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            throw new InvalidOperationException("ownership store unavailable");

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(false);
    }
}
