namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.View;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Verification tests for Issue #1385 (zero silent wrong results):
/// 1. Per-metric filters (isolated filter sets merged by group key; single filtered metric counter-test).
/// 2. No fan-out (primary/unique -> foreign refused; many-to-one counter-test unchanged).
/// 3. Literal-safe QualifyWhereColumns (string literals never rewritten).
/// 4. view.groupBy / view.aggregates over semantic.* refused with explicit 400 code; view.filter/orderBy/totalCount unchanged.
/// </summary>
public sealed class SemanticCorrectnessAndGuardrailTests
{
    private static readonly TenantId DefaultTenant = new("default");

    private static ClaimsPrincipal MakeCaller() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1385"),
            new Claim("tenant_id", "default"),
            new Claim(ClaimTypes.Role, "Analyst")
        ], "TestAuth"));

    private sealed record SaleRow(string Region, string Segment, decimal Amount);

    private static readonly IReadOnlyList<SaleRow> SalesSource =
    [
        new("EU", "mobile", 100m),
        new("EU", "mobile", 50m),
        new("EU", "tower", 250m),
        new("US", "mobile", 80m),
        new("US", "other", 120m)
    ];

    // ------------------------------------------------------------------ 1. Per-metric filters

    [Fact]
    public async Task PerMetricFilters_TwoMutuallyExclusiveFilteredMetrics_ReturnBothValuesInsteadOfZeroRows()
    {
        var (service, agg) = await CreateSalesHarnessAsync();

        var result = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["revenue_mobile", "revenue_tower"], GroupBy: ["region"]));

        agg.Calls.Count.ShouldBe(2);
        result.Groups.Count.ShouldBe(2);

        var eu = result.Groups.Single(g => Equals(g.GroupKey["region"], "EU"));
        var us = result.Groups.Single(g => Equals(g.GroupKey["region"], "US"));

        eu.Aggregates["revenue_mobile"].ShouldBe(150m);
        eu.Aggregates["revenue_tower"].ShouldBe(250m);
        us.Aggregates["revenue_mobile"].ShouldBe(80m);
        us.Aggregates["revenue_tower"].ShouldBeNull();
    }

    [Fact]
    public async Task PerMetricFilters_FilteredMetricAlongsideUnfilteredMetric_AndRatioWithFilteredDenominator()
    {
        var (service, agg) = await CreateSalesHarnessAsync();

        var result = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["revenue_mobile", "total_revenue", "mobile_vs_tower_ratio"], GroupBy: ["region"]));

        // 3 distinct filter sets: segment='mobile', unfiltered, segment='tower'.
        agg.Calls.Count.ShouldBe(3);

        var eu = result.Groups.Single(g => Equals(g.GroupKey["region"], "EU"));
        eu.Aggregates["revenue_mobile"].ShouldBe(150m);
        eu.Aggregates["total_revenue"].ShouldBe(400m); // 150 + 250 (NOT restricted to mobile!)
        eu.Aggregates["mobile_vs_tower_ratio"].ShouldBe(0.6m); // 150 / 250

        var us = result.Groups.Single(g => Equals(g.GroupKey["region"], "US"));
        us.Aggregates["revenue_mobile"].ShouldBe(80m);
        us.Aggregates["total_revenue"].ShouldBe(200m); // 80 + 120
        us.Aggregates["mobile_vs_tower_ratio"].ShouldBeNull(); // no tower rows in US
    }

    [Fact]
    public async Task PerMetricFilters_CounterTest_SingleFilteredMetricUsesSingleBackendCall()
    {
        var (service, agg) = await CreateSalesHarnessAsync();

        var result = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["revenue_mobile"], GroupBy: ["region"]));

        agg.Calls.Count.ShouldBe(1);
        agg.Calls[0].Where!.SqlPredicate.ShouldContain("segment = 'mobile'");
        result.Groups.Single(g => Equals(g.GroupKey["region"], "EU")).Aggregates["revenue_mobile"].ShouldBe(150m);
        result.Groups.Single(g => Equals(g.GroupKey["region"], "US")).Aggregates["revenue_mobile"].ShouldBe(80m);
    }

    // ------------------------------------------------------------------ 2. Fan-out prevention

    [Fact]
    public void FanOutPrevention_PrimaryToForeignJoinForMeasureOwner_IsRefused()
    {
        var orders = new DbtSemanticModel(
            "orders", "Order headers", "erp.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary")],
            Measures: [new DbtMeasure("order_amount", "sum", "amount", null)],
            Dimensions: [new DbtDimension("order_status", "categorical", null)]);

        var orderLines = new DbtSemanticModel(
            "order_lines", "Order line items", "erp.dbo.order_lines",
            Entities: [new DbtEntity("line_id", "primary"), new DbtEntity("order_id", "foreign")],
            Measures: [new DbtMeasure("line_total", "sum", "line_amount", null)],
            Dimensions: [new DbtDimension("line_category", "categorical", null)]);

        var orderRevenue = new DbtMetric("order_revenue", "simple", null, null, null, null, [], ["order_amount"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [orderRevenue.Name] = orderRevenue };

        // Grouping an orders measure by an order_lines dimension would fan out 1 order across N lines.
        var ex = Should.Throw<ArgumentException>(() =>
            SemanticEntityJoinPlanner.BuildPlan([orderRevenue], [orders, orderLines], catalog, groupByDimensions: ["line_category"]));
        ex.Message.ShouldContain("fan-out");
    }

    [Fact]
    public void FanOutPrevention_CounterTest_ManyToOneJoin_RemainsAllowedWithLeftJoin()
    {
        var orders = new DbtSemanticModel(
            "orders", "Order headers", "erp.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
            Measures: [new DbtMeasure("order_amount", "sum", "amount", null)],
            Dimensions: [new DbtDimension("order_status", "categorical", null)]);

        var orderLines = new DbtSemanticModel(
            "order_lines", "Order line items", "erp.dbo.order_lines",
            Entities: [new DbtEntity("line_id", "primary"), new DbtEntity("order_id", "foreign")],
            Measures: [new DbtMeasure("line_total", "sum", "line_amount", null)],
            Dimensions: [new DbtDimension("line_category", "categorical", null)]);

        var customers = new DbtSemanticModel(
            "customers", "Customers", "erp.dbo.customers",
            Entities: [new DbtEntity("customer_id", "primary")],
            Measures: [],
            Dimensions: [new DbtDimension("region", "categorical", null)]);

        // Foreign -> Primary: orders -> customers (many-to-one) is safe.
        var orderRevenue = new DbtMetric("order_revenue", "simple", null, null, null, null, [], ["order_amount"], new Dictionary<string, string>());
        var lineRevenue = new DbtMetric("line_revenue", "simple", null, null, null, null, [], ["line_total"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase)
        {
            [orderRevenue.Name] = orderRevenue,
            [lineRevenue.Name] = lineRevenue
        };

        var plan1 = SemanticEntityJoinPlanner.BuildPlan([orderRevenue], [orders, customers], catalog, groupByDimensions: ["region"]);
        plan1.Joins.ShouldHaveSingleItem();
        plan1.Joins[0].JoinType.ShouldBe("LEFT");

        // Foreign -> Primary: order_lines -> orders (many-to-one) is also safe.
        var plan2 = SemanticEntityJoinPlanner.BuildPlan([lineRevenue], [orders, orderLines], catalog, groupByDimensions: ["order_status"]);
        plan2.Joins.ShouldHaveSingleItem();
        plan2.Joins[0].LeftModel.ShouldBe("order_lines");
        plan2.Joins[0].RightModel.ShouldBe("orders");
        plan2.Joins[0].JoinType.ShouldBe("LEFT");
    }

    // ------------------------------------------------------------------ 3. Literal-safe QualifyWhereColumns

    [Fact]
    public void QualifyWhereColumns_NeverRewritesStringLiterals_EscapedQuotes_Parameters_OrQualifiedColumns()
    {
        var ordersModel = new DbtSemanticModel(
            "orders", "", "erp.dbo.orders",
            [new DbtEntity("order_id", "primary"), new DbtEntity("plant_id", "foreign")],
            [new DbtMeasure("revenue", "sum", "amount", null)],
            []);
        var plantsModel = new DbtSemanticModel(
            "plants", "", "erp.dbo.plants",
            [new DbtEntity("plant_id", "primary")],
            [],
            [new DbtDimension("plant", "categorical", null, Expr: "plant_code")]);

        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());
        var plan = new SemanticQueryPlan(
            AnchorModel: ordersModel,
            InvolvedModels: [ordersModel, plantsModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = CreateSimpleTable("erp", "dbo", "orders", ["order_id", "plant_id", "amount"]),
                ["plants"] = CreateSimpleTable("erp", "dbo", "plants", ["plant_id", "plant_code"])
            },
            Joins: [new SemanticModelJoin("orders", "plants", "plant_id", "plant_id", "plant_id", "LEFT")],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["revenue"] = new(ordersModel, ordersModel.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["plant"] = "plants" },
            GroupByDimensions: ["plant"],
            TimeGranularity: null,
            Where: new TableFilterClause("plant = 'Plant North' AND plant <> 'it''s a plant' AND LOWER(plant) = 'plant' AND plant = @plant", new Dictionary<string, object?>(), ["plant"]),
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: null,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(),
            HasMetricScopedConsent: false,
            ManifestVersion: "1.12");

        var sql = SqlEngineSemanticBackend.BuildJoinedAggregationSql(plan);

        sql.ShouldContain("WHERE m1.\"plant_code\" = 'Plant North' AND m1.\"plant_code\" <> 'it''s a plant' AND LOWER(m1.\"plant_code\") = 'plant' AND m1.\"plant_code\" = @plant");
        sql.ShouldNotContain("'m1.");
    }

    // ------------------------------------------------------------------ 4. view.groupBy / view.aggregates over semantic.*

    [Fact]
    public async Task ViewGroupByAndAggregatesOverSemanticSurface_RefusedWithExplicit400Code_WhileUngroupedViewStillWorks()
    {
        var opts = Options.Create(new GatewayOptions());
        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(
            new DbtSemanticManifest(
                [new DbtSemanticModel("orders", "", "erp.dbo.orders", [new DbtEntity("id", "primary")], [new DbtMeasure("rev", "sum", "amount", null)], [new DbtDimension("region", "categorical", null), new DbtDimension("category", "categorical", null)])],
                [new DbtMetric("total_revenue", "simple", null, null, null, null, ["region", "category"], ["rev"], new Dictionary<string, string>())],
                "1.12"),
            DefaultTenant);

        var webSql = new SemanticWebSqlExecutionService(catalog, new StaticMetricQueryService(), opts);
        const string baseSql = "SELECT region, category, total_revenue FROM semantic.metrics GROUP BY region, category";

        // 1. view.groupBy + view.aggregates + view.totalCount -> both data SQL and grouped count SQL fail with SEMANTIC_VIEW_GROUPING_NOT_SUPPORTED (mapped to HTTP 400).
        using var groupedView = JsonDocument.Parse("""
        {
            "groupBy": ["region"],
            "aggregates": [{ "fn": "sum", "column": "total_revenue", "as": "rev_sum" }],
            "totalCount": true
        }
        """);
        var groupedPlan = WebSqlViewComposer.Plan(baseSql, groupedView.RootElement);
        var dataReq = groupedPlan.Apply(new GovernedSqlQueryRequest(groupedPlan.Sql));
        var countReq = groupedPlan.ApplyCount(new GovernedSqlQueryRequest(groupedPlan.Sql))!;

        var dataEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            webSql.ExecuteQueryBufferedAsync(dataReq, MakeCaller(), DefaultTenant));
        dataEx.Code.ShouldBe(SemanticWebSqlParser.ViewGroupingNotSupportedCode);
        SqlCompilerErrorMapper.TryMap(dataEx, out var dataMapping).ShouldBeTrue();
        dataMapping.Status.ShouldBe(400);
        dataMapping.Code.ShouldBe(SemanticWebSqlParser.ViewGroupingNotSupportedCode);

        var countEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            webSql.ExecuteQueryBufferedAsync(countReq, MakeCaller(), DefaultTenant));
        countEx.Code.ShouldBe(SemanticWebSqlParser.ViewGroupingNotSupportedCode);

        // 2. view.aggregates without groupBy -> also refused with SEMANTIC_VIEW_GROUPING_NOT_SUPPORTED.
        using var aggOnlyView = JsonDocument.Parse("""
        {
            "aggregates": [{ "fn": "sum", "column": "total_revenue", "as": "grand_total" }]
        }
        """);
        var aggOnlyPlan = WebSqlViewComposer.Plan(baseSql, aggOnlyView.RootElement);
        var aggOnlyEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            webSql.ExecuteQueryBufferedAsync(aggOnlyPlan.Apply(new GovernedSqlQueryRequest(aggOnlyPlan.Sql)), MakeCaller(), DefaultTenant));
        aggOnlyEx.Code.ShouldBe(SemanticWebSqlParser.ViewGroupingNotSupportedCode);

        // 3. Counter-test: ungrouped view.filter + view.orderBy + view.totalCount works identically.
        using var filterView = JsonDocument.Parse("""
        {
            "filter": { "column": "region", "op": "eq", "value": "EU" },
            "orderBy": [{ "column": "total_revenue", "direction": "desc" }],
            "totalCount": true
        }
        """);
        var filterPlan = WebSqlViewComposer.Plan(baseSql, filterView.RootElement);
        var filteredCount = await webSql.ExecuteQueryBufferedAsync(filterPlan.ApplyCount(new GovernedSqlQueryRequest(filterPlan.Sql))!, MakeCaller(), DefaultTenant);
        filteredCount.Rows[0]["total_count"].ShouldBe(2L);

        var filteredData = await webSql.ExecuteQueryBufferedAsync(filterPlan.Apply(new GovernedSqlQueryRequest(filterPlan.Sql)), MakeCaller(), DefaultTenant);
        filteredData.RowCount.ShouldBe(2);
        filteredData.Rows[0]["category"].ShouldBe("Hardware");
        filteredData.Rows[1]["category"].ShouldBe("Software");
    }

    // ------------------------------------------------------------------ Helpers & Hand-Rolled Fakes

    private static async Task<(SemanticMetricQueryService Service, InMemorySalesAggregationService Agg)> CreateSalesHarnessAsync()
    {
        var opts = Options.Create(new GatewayOptions());
        var catalog = new InMemorySemanticCatalog(opts);

        var salesModel = new DbtSemanticModel(
            "sales", "Sales", "erp.dbo.sales",
            Entities: [new DbtEntity("sale_id", "primary")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions:
            [
                new DbtDimension("region", "categorical", null),
                new DbtDimension("segment", "categorical", null)
            ]);

        var revMobile = new DbtMetric("revenue_mobile", "simple", null, null, "segment = 'mobile'", null, ["region"], ["revenue"], new Dictionary<string, string>());
        var revTower = new DbtMetric("revenue_tower", "simple", null, null, "segment = 'tower'", null, ["region"], ["revenue"], new Dictionary<string, string>());
        var totalRev = new DbtMetric("total_revenue", "simple", null, null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        var ratio = new DbtMetric(
            "mobile_vs_tower_ratio", "ratio", null, null, null, null, ["region"], [], new Dictionary<string, string>(),
            Numerator: new DbtMetricInput("revenue_mobile"),
            Denominator: new DbtMetricInput("revenue_tower"));

        await catalog.RegisterManifestAsync(new DbtSemanticManifest([salesModel], [revMobile, revTower, totalRev, ratio], "1.12"), DefaultTenant);

        var table = CreateSimpleTable("erp", "dbo", "sales", ["sale_id", "region", "segment", "amount"]);
        var repo = new InMemoryTableMetadataRepository();
        await repo.UpsertTableMetadataAsync(table);
        var pdp = new AllowTablePdp(table);
        var agg = new InMemorySalesAggregationService();

        var service = new SemanticMetricQueryService(
            catalogService: catalog,
            aggregationService: agg,
            metadataRepository: repo,
            pdp: pdp,
            auditWriter: new NoOpAuditWriter(),
            gatewayOptions: opts);

        return (service, agg);
    }

    private static TableMetadata CreateSimpleTable(string domain, string schema, string tableName, IReadOnlyList<string> cols)
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, schema, tableName),
            Table = new Table { Id = id, SourceType = "PostgreSQL", SourceName = domain, SchemaName = schema, TableName = tableName, DataSourceType = DataSourceType.Sql, IsActive = true },
            Columns = cols.Select(c => new TableColumn { TableId = id, ColumnName = c, DataType = c is "amount" ? "decimal" : "varchar" }).ToList()
        };
    }

    private sealed class InMemorySalesAggregationService : IGovernedAggregationService
    {
        public List<AggregationQuery> Calls { get; } = [];

        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default)
        {
            Calls.Add(query);
            IEnumerable<SaleRow> rows = SalesSource;
            var pred = query.Where?.SqlPredicate ?? string.Empty;

            if (pred.Contains("segment = 'mobile'", StringComparison.OrdinalIgnoreCase))
            {
                rows = rows.Where(r => r.Segment == "mobile");
            }

            if (pred.Contains("segment = 'tower'", StringComparison.OrdinalIgnoreCase))
            {
                rows = rows.Where(r => r.Segment == "tower");
            }

            var groups = rows
                .GroupBy(r => r.Region)
                .Select(g =>
                {
                    var aggs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                    foreach (var sel in query.Aggregates ?? [])
                    {
                        aggs[sel.EffectiveAlias] = g.Sum(x => x.Amount);
                    }

                    return new AggregationGroupRow(
                        new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["region"] = g.Key },
                        g.Count(),
                        aggs);
                })
                .ToList();

            return Task.FromResult(new AggregationResult(
                query.Table,
                groups,
                Totals: null,
                new AggregationMetadata(1, SmallGroupStrategy.Suppress, false, 0, 0, false, false)));
        }
    }

    private sealed class StaticMetricQueryService : ISemanticMetricQueryService
    {
        public Task<MetricQueryResult> QueryMetricsAsync(ClaimsPrincipal principal, MetricQueryRequest request, CancellationToken ct = default)
        {
            var rows = new List<AggregationGroupRow>
            {
                new(new Dictionary<string, object?> { ["region"] = "EU", ["category"] = "Software" }, 5, new Dictionary<string, object?> { ["total_revenue"] = 100m }),
                new(new Dictionary<string, object?> { ["region"] = "EU", ["category"] = "Hardware" }, 5, new Dictionary<string, object?> { ["total_revenue"] = 250m }),
                new(new Dictionary<string, object?> { ["region"] = "US", ["category"] = "Software" }, 5, new Dictionary<string, object?> { ["total_revenue"] = 80m })
            };

            return Task.FromResult(new MetricQueryResult(
                request.Metrics, "1.12", rows, null,
                new AggregationMetadata(1, SmallGroupStrategy.Suppress, false, 0, 0, false, false),
                new Dictionary<string, MetricDefinitionSummary>()));
        }
    }

    private sealed class AllowTablePdp(TableMetadata table) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var cols = table.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase);
            return ValueTask.FromResult(TableAccessDecision.Allowed(table.Identifier, cols) with { EvaluatedByPdp = true });
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
        {
            IReadOnlyList<TableAccessDecision> list = objects
                .Select(o => TableAccessDecision.Allowed(o.Identifier, o.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase)) with { EvaluatedByPdp = true })
                .ToList();
            return ValueTask.FromResult(list);
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class NoOpAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }
}
