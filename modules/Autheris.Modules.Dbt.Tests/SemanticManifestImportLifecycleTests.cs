namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

/// <summary>
/// Semantic manifest import lifecycle (#1755, #1756, #1757): dry run, base-table resolution without a leaf-name fallback and with the dbt
/// database mapping, and removal of models that left the manifest.
/// </summary>
public sealed class SemanticManifestImportLifecycleTests
{
    private const string ProductOwnerSid = "S-1-5-21-9001-100";
    private static readonly ProductCaller Admin = new(new Sid("S-1-5-21-9001-1"), IsDataProductAdmin: true);

    private static string Model(string name, string relation, bool withOwner = true) => $$"""
        {
          "name": "{{name}}",
          "node_relation": { "relation_name": {{System.Text.Json.JsonSerializer.Serialize(relation)}} },
          {{(withOwner ? $$"""
          "config": { "meta": { "product_owner": "{{ProductOwnerSid}}", "visibility": "public" } },
          """ : string.Empty)}}
          "entities": [ { "name": "order_id", "type": "primary" } ],
          "measures": [ { "name": "{{name}}_total", "agg": "sum", "expr": "amount" } ],
          "dimensions": [ { "name": "country", "type": "categorical" } ]
        }
        """;

    private static string Manifest(params string[] models) =>
        $$"""{ "version": "1.12", "semantic_models": [ {{string.Join(",", models)}} ], "metrics": [] }""";

    private static readonly string TwoModels = Manifest(
        Model("orders_kpis", "analytics.public.orders"),
        Model("values_by_day", "analytics.public.orders"));

    private static readonly string OneModel = Manifest(Model("orders_kpis", "analytics.public.orders"));

    private static async Task<List<TableMetadata>> AllTablesAsync(DbtSemanticModelProductAndMetadataTests.IngestionHarness harness) =>
        [.. (await harness.Tables.QueryTablesAsync(new CatalogTableQuery(IncludeInactive: true, Limit: CatalogTableQuery.MaxLimit))).Items];

    private static async Task<TableMetadata?> VirtualTableAsync(DbtSemanticModelProductAndMetadataTests.IngestionHarness harness, string model) =>
        await harness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor(model));

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_WritesNothing_AndReportsDiagnosticsAndRemovedModels()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        var tablesBefore = await AllTablesAsync(harness);
        var productBefore = await harness.Products.GetProductAsync("semantic", "values_by_day");
        var eventsBefore = harness.Outbox.Events.Count;

        var dryRun = Manifest(Model("orders_kpis", "analytics.public.orders"), Model("no_owner", "analytics.public.orders", withOwner: false));
        var outcome = await harness.Service.ImportAsync(dryRun, Admin, dryRun: true);

        outcome.DryRun.ShouldBeTrue();
        outcome.Manifest.SemanticModels.Count.ShouldBe(2);
        outcome.RemovedModels.ShouldBe(["values_by_day"]);
        outcome.RemovedModelsCount.ShouldBe(1);
        (outcome.Manifest.ImportDiagnostics ?? []).ShouldContain(d => d.Code == "OWNER_MISSING" && d.ModelName == "no_owner");
        outcome.BaseTables.ShouldContain(b => b.Model == "orders_kpis" && b.Table == "analytics.public.orders");

        // Nothing changed: catalog entries, products, outbox and the stored manifest are those of the first import.
        var tablesAfter = await AllTablesAsync(harness);
        tablesAfter.Count.ShouldBe(tablesBefore.Count);
        foreach (var before in tablesBefore)
        {
            tablesAfter.Single(t => t.Identifier == before.Identifier).ShouldBe(before);
        }

        (await VirtualTableAsync(harness, "no_owner")).ShouldBeNull();
        (await harness.Products.GetProductAsync("semantic", "values_by_day")).ShouldBe(productBefore);
        (await harness.Products.GetProductAsync("semantic", "no_owner")).ShouldBeNull();
        harness.Outbox.Events.Count.ShouldBe(eventsBefore);
        (await harness.Catalog.ListSemanticModelsAsync()).Select(m => m.Name).ShouldBe(["orders_kpis", "values_by_day"], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RemovedModel_IsDeactivated_ProductInvalid_NotDiscoverable()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        (await VirtualTableAsync(harness, "values_by_day"))!.Table.IsActive.ShouldBeTrue();

        var outcome = await harness.Service.ImportAsync(OneModel, Admin, dryRun: false);

        outcome.DryRun.ShouldBeFalse();
        outcome.RemovedModels.ShouldBe(["values_by_day"]);
        (await VirtualTableAsync(harness, "values_by_day"))!.Table.IsActive.ShouldBeFalse();
        (await VirtualTableAsync(harness, "orders_kpis"))!.Table.IsActive.ShouldBeTrue();
        (await harness.Products.GetProductAsync("semantic", "values_by_day"))!.Status.ShouldBe(DataProductStatus.Invalid);
        (await harness.Products.GetProductAsync("semantic", "orders_kpis"))!.Status.ShouldBe(DataProductStatus.Active);
        (await harness.Catalog.GetSemanticModelAsync("values_by_day")).ShouldBeNull();
    }

    [Fact]
    public async Task ReAddedModel_IsReactivated()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        await harness.Service.ImportAsync(OneModel, Admin, dryRun: false);

        var outcome = await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);

        outcome.RemovedModels.ShouldBeEmpty();
        var table = await VirtualTableAsync(harness, "values_by_day");
        table!.Table.IsActive.ShouldBeTrue();
        table.Table.DiscoveryHidden.ShouldBeFalse();
        (await harness.Products.GetProductAsync("semantic", "values_by_day"))!.Status.ShouldBe(DataProductStatus.Active);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RemovedModel_CarriesTheImportOriginMarker_AndTheMarkerIsGoneAfterReactivation()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        await harness.Service.ImportAsync(OneModel, Admin, dryRun: false);

        (await VirtualTableAsync(harness, "values_by_day"))!.Table.SourceMeta![Autheris.Application.Catalog.Services.CatalogActivationOrigins.MetaKey]
            .ShouldBe(Autheris.Application.Catalog.Services.CatalogActivationOrigins.SemanticImport);

        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);

        var table = await VirtualTableAsync(harness, "values_by_day");
        table!.Table.IsActive.ShouldBeTrue();
        (table.Table.SourceMeta?.ContainsKey(Autheris.Application.Catalog.Services.CatalogActivationOrigins.MetaKey) ?? false).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReAddedModel_DeactivatedByAnEarlierImportWithoutMarker_IsReactivated()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        await harness.Service.ImportAsync(OneModel, Admin, dryRun: false);
        var table = await VirtualTableAsync(harness, "values_by_day");
        var withoutMarker = table!.Table.SourceMeta!.Where(static m => m.Key != Autheris.Application.Catalog.Services.CatalogActivationOrigins.MetaKey)
            .ToDictionary(static m => m.Key, static m => m.Value);
        harness.ForceStore(table with { Table = table.Table with { SourceMeta = withoutMarker.Count == 0 ? null : withoutMarker } });

        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);

        (await VirtualTableAsync(harness, "values_by_day"))!.Table.IsActive.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReImport_DoesNotReactivateAnEntryDeactivatedOutsideTheImport()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);
        var table = await VirtualTableAsync(harness, "values_by_day");
        await harness.Tables.UpsertTableMetadataAsync(table! with { Table = table.Table with { IsActive = false } });

        var outcome = await harness.Service.ImportAsync(TwoModels, Admin, dryRun: false);

        outcome.RemovedModels.ShouldBeEmpty();
        (await VirtualTableAsync(harness, "values_by_day"))!.Table.IsActive.ShouldBeFalse();
        (await harness.Products.GetProductAsync("semantic", "values_by_day"))!.Status.ShouldBe(DataProductStatus.Active);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AmbiguousLeafName_NeverBinds_ModelHiddenWithDiagnostic()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness();
        harness.AddBaseTable("crm", "public", "orders");
        harness.AddBaseTable("hr", "public", "orders");
        // A table named like the model in the legacy default domain is no fallback for a relation that names another table.
        harness.AddBaseTable("default", "public", "orders_cube");

        var outcome = await harness.Service.ImportAsync(
            Manifest(Model("orders_cube", "analytics.marts.orders")), Admin, dryRun: false);

        (outcome.Manifest.ImportDiagnostics ?? []).ShouldContain(d => d.Code == "BASE_TABLE_UNRESOLVED" && d.ModelName == "orders_cube");
        var diagnostic = outcome.Manifest.ImportDiagnostics!.Single(d => d.Code == "BASE_TABLE_UNRESOLVED");
        diagnostic.Message.ShouldNotContain("crm");
        diagnostic.Message.ShouldNotContain("hr.");
        outcome.BaseTables.ShouldBe([new SemanticModelBaseTable("orders_cube", null)]);
        (await harness.Products.GetProductAsync("semantic", "orders_cube")).ShouldBeNull();
        (await VirtualTableAsync(harness, "orders_cube"))!.Table.DiscoveryHidden.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnmappedDatabase_DoesNotBindSameNamedTableInOtherSource()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness(
            new Dictionary<string, string> { ["warehouse"] = "pg_main" });
        harness.AddBaseTable("pg_other", "public", "orders");

        var outcome = await harness.Service.ImportAsync(
            Manifest(Model("orders_cube", "analytics.public.orders")), Admin, dryRun: false);

        outcome.BaseTables.Single().Table.ShouldBeNull();
        (outcome.Manifest.ImportDiagnostics ?? []).ShouldContain(d => d.Code == "BASE_TABLE_UNRESOLVED");
        (await harness.Products.GetProductAsync("semantic", "orders_cube")).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MappedDatabase_ResolvesTheMappedTable_AndPinsTheRelation()
    {
        var harness = new DbtSemanticModelProductAndMetadataTests.IngestionHarness(
            new Dictionary<string, string> { ["analytics"] = "pg_main" });
        harness.AddBaseTable("pg_main", "public", "orders");
        harness.AddBaseTable("pg_other", "public", "orders");

        var outcome = await harness.Service.ImportAsync(
            Manifest(Model("orders_cube", "\"ANALYTICS\".\"public\".\"orders\"")), Admin, dryRun: false);

        outcome.BaseTables.ShouldBe([new SemanticModelBaseTable("orders_cube", "pg_main.public.orders")]);
        (outcome.Manifest.ImportDiagnostics ?? []).ShouldNotContain(d => d.Code == "BASE_TABLE_UNRESOLVED");
        var product = await harness.Products.GetProductAsync("semantic", "orders_cube");
        product!.BaseObjects.ShouldBe([new TableIdentifier("pg_main", "public", "orders")]);

        // The stored model names the resolved table, so the query paths (resolver without mappings) bind the same table.
        var stored = await harness.Catalog.GetSemanticModelAsync("orders_cube");
        stored!.NodeRelation.ShouldBe("pg_main.public.orders");
        var resolved = await new SemanticBaseTableResolver(harness.Tables).TryResolveAsync(stored);
        resolved!.Identifier.ShouldBe(new TableIdentifier("pg_main", "public", "orders"));
    }

    [Fact]
    public void Resolver_MappedCandidate_FollowsTheExactRelation()
    {
        var model = new DbtSemanticModel("m", "d", "analytics.public.orders", [], [], []);

        var candidates = SemanticBaseTableResolver.Candidates(model, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["analytics"] = "pg_main" });

        candidates.Take(2).ShouldBe([new TableIdentifier("analytics", "public", "orders"), new TableIdentifier("pg_main", "public", "orders")]);
        candidates.ShouldNotContain(new TableIdentifier("default", "public", "m"));
    }
}
