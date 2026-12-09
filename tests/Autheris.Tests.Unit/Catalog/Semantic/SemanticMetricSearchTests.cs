namespace Autheris.Tests.Unit.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.AI;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Issue #1753: catalog search finds a semantic model by the name, label, short label or synonym of one of its metrics.</summary>
public sealed class SemanticMetricSearchTests
{
    internal static readonly TenantId TenantA = new("tenant-a");
    internal static readonly TenantId TenantB = new("tenant-b");

    internal static DbtSemanticModel OrdersModel(string name = "orders") => new(
        Name: name,
        Description: "Orders semantic model",
        NodeRelation: "analytics.public.orders",
        Entities: [new DbtEntity("order_id", "primary")],
        Measures: [new DbtMeasure("order_amount", "sum", "amount", "Order amount"), new DbtMeasure("profit_amount", "sum", "profit", "Profit")],
        Dimensions: [new DbtDimension("region", "categorical", "Sales region")]);

    internal static IReadOnlyList<DbtMetric> OrdersMetrics(string prefix = "") =>
    [
        Simple(prefix + "gross_revenue", "Gross Revenue", "order_amount"),
        Simple(prefix + "profit", "Profit", "profit_amount"),
        new DbtMetric(
            Name: prefix + "return_on_sales",
            Type: "ratio",
            Description: "Profit relative to revenue; password=hunter2xyz",
            Label: prefix.Length == 0 ? "Return on Sales" : "Tenant B Covert Ratio",
            Filter: null,
            TypeParams: null,
            Dimensions: [],
            Measures: [],
            Meta: new Dictionary<string, string>(),
            Numerator: new DbtMetricInput(prefix + "profit"),
            Denominator: new DbtMetricInput(prefix + "gross_revenue"),
            ShortLabel: "RoS",
            Group: ["Finance", "Profitability"],
            Synonyms: ["umsatzrendite"])
    ];

    private static DbtMetric Simple(string name, string label, string measure) => new(
        Name: name,
        Type: "simple",
        Description: null,
        Label: label,
        Filter: null,
        TypeParams: null,
        Dimensions: [],
        Measures: [measure],
        Meta: new Dictionary<string, string>());

    internal static TableMetadata VirtualTable(TenantId tenant, string model = "orders", bool hidden = false) => new()
    {
        Identifier = SemanticVirtualTables.IdentifierFor(tenant, model),
        OwnerTenantId = tenant.Value,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SchemaName = SemanticVirtualTables.SchemaFor(tenant),
            TableName = model,
            DisplayName = "Orders KPIs",
            Description = "Orders semantic model",
            DocumentationSource = SemanticVirtualTables.SourceMarker,
            ObjectKind = DiscoveryObjectKind.SemanticModel,
            IsActive = true,
            DiscoveryHidden = hidden
        },
        Columns = [new TableColumn { ColumnName = "order_id", DataType = "varchar" }, new TableColumn { ColumnName = "region", DataType = "varchar" }]
    };

    internal static async Task<InMemorySemanticCatalog> CatalogAsync()
    {
        var catalog = new InMemorySemanticCatalog(Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }));
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([OrdersModel()], OrdersMetrics()), TenantA);
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([OrdersModel()], OrdersMetrics("b_")), TenantB);
        return catalog;
    }

    [Fact]
    public async Task Enrich_attaches_the_model_metrics_including_ratio_metrics()
    {
        var catalog = await CatalogAsync();
        var table = VirtualTable(TenantA);

        var enriched = await SemanticMetricSearch.EnrichAsync([table], catalog, onlyTenant: null, CancellationToken.None);

        var metrics = enriched.Single().SemanticMetrics;
        metrics.Select(static m => m.Name).ShouldBe(["gross_revenue", "profit", "return_on_sales"]);
        var ratio = metrics.Single(static m => m.Name == "return_on_sales");
        ratio.Label.ShouldBe("Return on Sales");
        ratio.ShortLabel.ShouldBe("RoS");
        ratio.Synonyms.ShouldBe(["umsatzrendite"]);
        ratio.Group.ShouldBe(["Finance", "Profitability"]);
    }

    [Fact]
    public async Task Enrich_returns_the_same_list_when_there_is_no_semantic_model()
    {
        var catalog = await CatalogAsync();
        IReadOnlyList<TableMetadata> tables = [new TableMetadata { Identifier = new TableIdentifier("demo", "public", "orders"), Table = new Table { IsActive = true } }];

        var result = await SemanticMetricSearch.EnrichAsync(tables, catalog, onlyTenant: null, CancellationToken.None);

        result.ShouldBeSameAs(tables);
    }

    [Fact]
    public async Task Search_document_weighs_metric_names_like_column_names()
    {
        var catalog = await CatalogAsync();
        var enriched = (await SemanticMetricSearch.EnrichAsync([VirtualTable(TenantA)], catalog, onlyTenant: null, CancellationToken.None)).Single();

        var (document, _) = CatalogSearchDocumentBuilder.BuildDocuments(enriched);
        var embedding = CatalogSearchDocumentBuilder.BuildEmbeddingText(enriched);

        document.ColumnNames.ShouldContain("return_on_sales");
        document.ColumnNames.ShouldContain("Return on Sales");
        document.ColumnNames.ShouldContain("RoS");
        document.ColumnNames.ShouldContain("umsatzrendite");
        document.ColumnNames.ShouldContain("Profitability");
        document.ColumnDescriptions.ShouldContain("Profit relative to revenue");
        embedding.ShouldContain("Return on Sales");
    }

    [Fact]
    public async Task Search_engine_finds_the_model_by_metric_label_and_names_the_metric()
    {
        var catalog = await CatalogAsync();
        var plain = new TableMetadata
        {
            Identifier = new TableIdentifier("demo", "public", "invoices"),
            Table = new Table { Id = Guid.NewGuid(), TableName = "invoices", Description = "Invoices", IsActive = true },
            Columns = [new TableColumn { ColumnName = "invoice_id", DataType = "varchar" }]
        };
        var engine = new CatalogSearchEngine(
            new LocalDeterministicEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions()),
            NullLogger<CatalogSearchEngine>.Instance,
            semanticCatalog: catalog);
        var model = VirtualTable(TenantA);
        await engine.RebuildIndexAsync([plain, model]);

        var hits = await engine.SearchAsync(new CatalogSearchQuery("return on sales", Mode: CatalogSearchMode.KeywordBm25), _ => true);

        var hit = hits.ShouldHaveSingleItem();
        hit.TableIdentifier.ShouldBe(model.Identifier);
        hit.MatchedMetrics.ShouldBe(["return_on_sales"]);
    }

    [Fact]
    public async Task Visible_text_matcher_treats_metric_text_as_model_level_text()
    {
        var catalog = await CatalogAsync();
        var enriched = (await SemanticMetricSearch.EnrichAsync([VirtualTable(TenantA)], catalog, TenantA, CancellationToken.None)).Single();

        Autheris.Application.Catalog.Discovery.DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(enriched, "RoS", includeSourceText: false).ShouldBeTrue();
        Autheris.Application.Catalog.Discovery.DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(enriched, "umsatzrendite").ShouldBeTrue();
        Autheris.Application.Catalog.Discovery.DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(VirtualTable(TenantA), "umsatzrendite").ShouldBeFalse();
    }

    [Fact]
    public void Matched_metric_names_prefer_the_metric_matching_most_terms()
    {
        IReadOnlyList<DiscoverySemanticMetric> metrics =
        [
            new("gross_revenue", "simple", null, null, Label: "Gross Revenue"),
            new("return_on_sales", "ratio", "Profit per revenue", null, Label: "Return on Sales", ShortLabel: "RoS", Synonyms: ["umsatzrendite"])
        ];

        SemanticMetricSearch.MatchedMetricNames(metrics, "return on sales").ShouldBe(["return_on_sales"]);
        SemanticMetricSearch.MatchedMetricNames(metrics, "revenue").ShouldBe(["gross_revenue", "return_on_sales"]);
        SemanticMetricSearch.MatchedMetricNames(metrics, "Umsatzrendite").ShouldBe(["return_on_sales"]);
        SemanticMetricSearch.MatchedMetricNames(metrics, "inventory").ShouldBeNull();
        SemanticMetricSearch.MatchedMetricNames(null, "revenue").ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metric_name_search_does_not_reveal_a_hidden_or_foreign_model()
    {
        var catalog = await CatalogAsync();
        var own = VirtualTable(TenantA);
        var foreign = VirtualTable(TenantB);

        // A caller-scoped enrichment never attaches another tenant's metrics, even when the foreign table reached the list.
        var scoped = await SemanticMetricSearch.EnrichAsync([own, foreign], catalog, TenantA, CancellationToken.None);
        scoped[0].SemanticMetrics.ShouldNotBeEmpty();
        scoped[1].SemanticMetrics.ShouldBeEmpty();
        Autheris.Application.Catalog.Discovery.DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(scoped[1], "Tenant B Covert Ratio").ShouldBeFalse();

        // The index holds every tenant's metrics, but a hit only exists for a model the caller may see.
        var engine = new CatalogSearchEngine(
            new LocalDeterministicEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions()),
            NullLogger<CatalogSearchEngine>.Instance,
            semanticCatalog: catalog);
        var hidden = VirtualTable(TenantA, "hidden_orders", hidden: true);
        await engine.RebuildIndexAsync([own, foreign, hidden]);

        var visibleToA = new HashSet<TableIdentifier> { own.Identifier };
        var foreignHits = await engine.SearchAsync(new CatalogSearchQuery("covert ratio", Mode: CatalogSearchMode.KeywordBm25), visibleToA.Contains);
        foreignHits.ShouldBeEmpty();
        var hiddenHits = await engine.SearchAsync(new CatalogSearchQuery("return on sales", Mode: CatalogSearchMode.KeywordBm25), visibleToA.Contains);
        hiddenHits.Select(static h => h.TableIdentifier).ShouldBe([own.Identifier]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metric_description_secrets_are_scrubbed_from_the_search_document()
    {
        var catalog = await CatalogAsync();
        var enriched = (await SemanticMetricSearch.EnrichAsync([VirtualTable(TenantA)], catalog, onlyTenant: null, CancellationToken.None)).Single();

        var (document, combined) = CatalogSearchDocumentBuilder.BuildDocuments(enriched);

        document.ColumnDescriptions.ShouldNotContain("hunter2xyz");
        combined.ShouldNotContain("hunter2xyz");
        CatalogSearchDocumentBuilder.BuildEmbeddingText(enriched).ShouldNotContain("hunter2xyz");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Enrichment_fails_closed_when_the_catalog_fails()
    {
        var table = VirtualTable(TenantA);
        IReadOnlyList<TableMetadata> tables = [table];

        var result = await SemanticMetricSearch.EnrichAsync(tables, new ThrowingSemanticCatalog(), TenantA, CancellationToken.None);

        result.ShouldBeSameAs(tables);
        result[0].SemanticMetrics.ShouldBeEmpty();
    }

    private sealed class ThrowingSemanticCatalog : ISemanticCatalogService
    {
        public Task RegisterManifestAsync(DbtSemanticManifest manifest, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<IReadOnlyList<DbtMetric>> ListMetricsAsync(string? modelOrDataset, TenantId tenantId, CancellationToken cancellationToken = default) => throw new InvalidOperationException("down");
        public Task<DbtMetric?> GetMetricAsync(string metricName, TenantId tenantId, CancellationToken cancellationToken = default) => throw new InvalidOperationException("down");
        public Task<IReadOnlyList<DbtSemanticModel>> ListSemanticModelsAsync(TenantId tenantId, CancellationToken cancellationToken = default) => throw new InvalidOperationException("down");
        public Task<DbtSemanticModel?> GetSemanticModelAsync(string modelName, TenantId tenantId, CancellationToken cancellationToken = default) => throw new InvalidOperationException("down");
        public Task<string> GetManifestVersionAsync(TenantId tenantId, CancellationToken cancellationToken = default) => Task.FromResult("1.0");
    }
}
