namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

public sealed class SemanticEntityJoinAndEvaluatorTests
{
    private static readonly ClaimsPrincipal AuthenticatedUser = new(new ClaimsIdentity(
    [
        new Claim("sub", "user-1"),
        new Claim("tenant_id", "default")
    ], "TestAuth"));

    private static DbtSemanticModel OrdersModel => new(
        Name: "orders",
        Description: "Sales orders",
        NodeRelation: "sqlsrv.dbo.orders",
        Entities:
        [
            new DbtEntity("order_id", "primary"),
            new DbtEntity("customer_id", "foreign")
        ],
        Measures:
        [
            new DbtMeasure("revenue", "sum", "amount", "Gross revenue", "EUR"),
            new DbtMeasure("order_cnt", "count", "1", "Order count", "count")
        ],
        Dimensions:
        [
            new DbtDimension("order_date", "time", "Order date", TimeGranularity: "day", AllowedTimeGranularities: ["day", "month"]),
            new DbtDimension("status", "categorical", "Order status")
        ]);

    private static DbtSemanticModel CustomersModel => new(
        Name: "customers",
        Description: "Customer dimension",
        NodeRelation: "sqlsrv.dbo.customers",
        Entities:
        [
            new DbtEntity("customer_id", "primary")
        ],
        Measures: [],
        Dimensions:
        [
            new DbtDimension("region", "categorical", "Customer region"),
            new DbtDimension("tier", "categorical", "Customer tier")
        ]);

    private static DbtSemanticModel ReturnsMetricViewModel => new(
        Name: "returns_mv",
        Description: "Databricks returns metric view",
        NodeRelation: "dbx.analytics.returns_mv",
        Entities:
        [
            new DbtEntity("customer_id", "foreign")
        ],
        Measures:
        [
            new DbtMeasure("refund_amount", "sum", "refund_amount", "Refunded amount", "EUR")
        ],
        Dimensions:
        [
            new DbtDimension("region", "categorical", "Region")
        ]);

    [Fact]
    public void EntityJoinPlanner_ResolvesStarSchemaJoin_ForDimensionOnRelatedModel()
    {
        var totalRevenue = new DbtMetric("total_revenue", "simple", "Total revenue", null, null, null, ["region", "status"], ["revenue"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [totalRevenue.Name] = totalRevenue };

        var plan = SemanticEntityJoinPlanner.BuildPlan(
            [totalRevenue],
            [OrdersModel, CustomersModel],
            catalog,
            groupByDimensions: ["region"]);

        plan.AnchorModel.Name.ShouldBe("orders");
        plan.Joins.Count.ShouldBe(1);
        plan.Joins[0].LeftModel.ShouldBe("orders");
        plan.Joins[0].RightModel.ShouldBe("customers");
        plan.Joins[0].LeftColumn.ShouldBe("customer_id");
        plan.Joins[0].RightColumn.ShouldBe("customer_id");
        plan.Joins[0].JoinType.ShouldBe("LEFT");
        plan.DimensionToModel["region"].ShouldBe("customers");
    }

    [Fact]
    public void EntityJoinPlanner_RejectsForeignToForeignJoin_WhenNoPrimaryOrUniqueBridgeExists()
    {
        var factA = new DbtSemanticModel("fact_a", "", "sqlsrv.dbo.a", [new DbtEntity("k", "foreign")], [new DbtMeasure("m1", "sum", "x", null)], []);
        var factB = new DbtSemanticModel("fact_b", "", "sqlsrv.dbo.b", [new DbtEntity("k", "foreign")], [new DbtMeasure("m2", "sum", "y", null)], []);
        var crossMetric = new DbtMetric("cross", "ratio", null, null, null, null, [], ["m1", "m2"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { ["cross"] = crossMetric };

        Should.Throw<ArgumentException>(() =>
            SemanticEntityJoinPlanner.BuildPlan([crossMetric], [factA, factB], catalog));
    }

    [Fact]
    public void MetricEvaluator_ComputesSimpleRatioDerivedAndCumulative_AccuratelyAtGrain()
    {
        var revMetric = new DbtMetric("total_revenue", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());
        var cntMetric = new DbtMetric("order_count", "simple", null, null, null, null, [], ["order_cnt"], new Dictionary<string, string>());
        var aovMetric = new DbtMetric("avg_order_value", "ratio", null, null, null, null, [], ["revenue", "order_cnt"], new Dictionary<string, string>());
        var netMetric = new DbtMetric("net_revenue", "derived", null, null, null, "total_revenue * 0.8 - 10", [], ["revenue"], new Dictionary<string, string>());
        var cumMetric = new DbtMetric("cum_revenue", "cumulative", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());

        var allMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase)
        {
            [revMetric.Name] = revMetric,
            [cntMetric.Name] = cntMetric,
            [aovMetric.Name] = aovMetric,
            [netMetric.Name] = netMetric,
            [cumMetric.Name] = cumMetric
        };

        var rawGroups = new List<AggregationGroupRow>
        {
            new(new Dictionary<string, object?> { ["region"] = "EU", ["order_date"] = "2026-01-01" },
                4,
                new Dictionary<string, object?> { ["revenue"] = 100m, ["order_cnt"] = 4L }),
            new(new Dictionary<string, object?> { ["region"] = "EU", ["order_date"] = "2026-01-02" },
                5,
                new Dictionary<string, object?> { ["revenue"] = 250m, ["order_cnt"] = 5L }),
            new(new Dictionary<string, object?> { ["region"] = "US", ["order_date"] = "2026-01-01" },
                2,
                new Dictionary<string, object?> { ["revenue"] = 50m, ["order_cnt"] = 0L })
        };

        var (enriched, _) = SemanticMetricEvaluator.EnrichRows(
            rawGroups, null, allMetrics, [OrdersModel, CustomersModel], ["region", "order_date"]);

        enriched[0].Aggregates["total_revenue"].ShouldBe(100m);
        enriched[0].Aggregates["avg_order_value"].ShouldBe(25m);
        enriched[0].Aggregates["net_revenue"].ShouldBe(70m);
        enriched[0].Aggregates["cum_revenue"].ShouldBe(100m);

        enriched[1].Aggregates["avg_order_value"].ShouldBe(50m);
        enriched[1].Aggregates["net_revenue"].ShouldBe(190m);
        enriched[1].Aggregates["cum_revenue"].ShouldBe(350m);

        // Division by zero in ratio returns null, and cumulative is partitioned by region.
        enriched[2].Aggregates["avg_order_value"].ShouldBeNull();
        enriched[2].Aggregates["cum_revenue"].ShouldBe(50m);
    }

    [Fact]
    public void CalculatedMetrics_AreRoundedOnlyWhenFinished()
    {
        DbtMetric Metric(string name, string type, string? expression, params string[] measures) =>
            new(name, type, null, null, null, expression, [], measures, new Dictionary<string, string>());
        var metrics = new[] { Metric("share", "ratio", null, "errors", "total"), Metric("per_million", "derived", "share * 1000000"), Metric("third", "ratio", null, "one", "three") };

        var (groups, totals) = SemanticMetricEvaluator.EnrichRows(
            [new(new Dictionary<string, object?>(), 1, new Dictionary<string, object?> { ["errors"] = 3m, ["total"] = 10_000_000m, ["one"] = 1m, ["three"] = 3m })],
            new(new Dictionary<string, object?>(), 1, new Dictionary<string, object?> { ["errors"] = 1m, ["total"] = 3_000_000m, ["one"] = 2m, ["three"] = 3m }),
            metrics.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase), [OrdersModel], []);

        groups[0].Aggregates["per_million"].ShouldBe(0.3m);
        groups[0].Aggregates["third"].ShouldBe(0.333333m);
        totals!.Aggregates["per_million"].ShouldBe(0.333333m);
        totals.Aggregates["third"].ShouldBe(0.666667m);
    }

    [Fact]
    public async Task DatabricksMetricViewBackend_PushesDownMeasureSql_WhenBackingObjectIsMetricView()
    {
        var mvTable = new TableMetadata
        {
            Identifier = new TableIdentifier("dbx", "analytics", "returns_mv"),
            Table = new Table { SchemaName = "analytics", TableName = "returns_mv", IsActive = true, ObjectKind = DiscoveryObjectKind.MetricView },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "refund_amount", DataType = "decimal(18,2)", Role = MetricViewColumnRole.Measure }
            ]
        };

        var fakeSql = new RecordingSqlExecutionService(_ => new GovernedSqlResult(
            OriginalSql: "",
            Columns: ["region", "refund_amount"],
            Rows:
            [
                new Dictionary<string, object?> { ["region"] = "EU", ["refund_amount"] = 42.5m }
            ],
            RowCount: 1,
            ElapsedMilliseconds: 1));

        var backend = new DatabricksMetricViewSemanticBackend(fakeSql);
        var metric = new DbtMetric("total_refunds", "simple", null, null, null, null, ["region"], ["refund_amount"], new Dictionary<string, string>());

        var plan = new SemanticQueryPlan(
            AnchorModel: ReturnsMetricViewModel,
            InvolvedModels: [ReturnsMetricViewModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["returns_mv"] = mvTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["refund_amount"] = new(ReturnsMetricViewModel, ReturnsMetricViewModel.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["region"] = "returns_mv" },
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: null,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "1.0");

        backend.CanHandle(plan).ShouldBeTrue();
        var result = await backend.ExecuteAsync(AuthenticatedUser, plan);

        result.BackendName.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        result.EnforcementMode.ShouldBe(SemanticEnforcementMode.Hybrid);
        result.Groups.Count.ShouldBe(1);
        result.Groups[0].GroupKey["region"].ShouldBe("EU");
        result.Groups[0].Aggregates["refund_amount"].ShouldBe(42.5m);
        fakeSql.CapturedSqls.ShouldHaveSingleItem();
        fakeSql.CapturedSqls[0].ShouldContain("MEASURE(\"refund_amount\")");
        fakeSql.CapturedSqls[0].ShouldContain("\"dbx\".\"analytics\".\"returns_mv\"");
    }

    [Fact]
    public async Task SqlEngineBackend_ExecutesHeterogeneousMultiFactMerge_AcrossSqlServerAndDatabricksMetricView()
    {
        var ordersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sqlsrv", "dbo", "orders"),
            Table = new Table { SchemaName = "dbo", TableName = "orders", IsActive = true, ObjectKind = DiscoveryObjectKind.Table },
            Columns =
            [
                new TableColumn { ColumnName = "order_id", DataType = "int" },
                new TableColumn { ColumnName = "customer_id", DataType = "int" },
                new TableColumn { ColumnName = "amount", DataType = "decimal(18,2)" }
            ]
        };
        var customersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sqlsrv", "dbo", "customers"),
            Table = new Table { SchemaName = "dbo", TableName = "customers", IsActive = true, ObjectKind = DiscoveryObjectKind.Table },
            Columns =
            [
                new TableColumn { ColumnName = "customer_id", DataType = "int" },
                new TableColumn { ColumnName = "region", DataType = "varchar" }
            ]
        };
        var returnsTable = new TableMetadata
        {
            Identifier = new TableIdentifier("dbx", "analytics", "returns_mv"),
            Table = new Table { SchemaName = "analytics", TableName = "returns_mv", IsActive = true, ObjectKind = DiscoveryObjectKind.MetricView },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "refund_amount", DataType = "decimal(18,2)", Role = MetricViewColumnRole.Measure }
            ]
        };

        var fakeSql = new RecordingSqlExecutionService(sql =>
        {
            if (sql.Contains("returns_mv", StringComparison.OrdinalIgnoreCase))
            {
                return new GovernedSqlResult(sql, ["region", "refund_amount"],
                    [new Dictionary<string, object?> { ["region"] = "EU", ["refund_amount"] = 20m }], 1, 1);
            }

            return new GovernedSqlResult(sql, ["region", "revenue", "__autheris_group_count"],
                [new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 200m, ["__autheris_group_count"] = 10L }], 1, 1);
        });

        var dbxBackend = new DatabricksMetricViewSemanticBackend(fakeSql);
        var sqlBackend = new SqlEngineSemanticBackend(new NoOpAggregationService(), fakeSql, dbxBackend);

        var refundRate = new DbtMetric("refund_rate", "ratio", "Refund rate", null, null, null, ["region"], ["refund_amount", "revenue"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [refundRate.Name] = refundRate };

        var joinPlan = SemanticEntityJoinPlanner.BuildPlan(
            [refundRate],
            [OrdersModel, CustomersModel, ReturnsMetricViewModel],
            catalog,
            groupByDimensions: ["region"]);

        var plan = new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = ordersTable,
                ["customers"] = customersTable,
                ["returns_mv"] = returnsTable
            },
            Joins: joinPlan.Joins,
            RequestedMetrics: [refundRate],
            AllMetrics: joinPlan.AllDependencyMetrics,
            RequiredMeasures: joinPlan.RequiredMeasures,
            DimensionToModel: joinPlan.DimensionToModel,
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var backendResult = await sqlBackend.ExecuteAsync(AuthenticatedUser, plan);
        var (enriched, _) = SemanticMetricEvaluator.EnrichRows(
            backendResult.Groups, null, joinPlan.AllDependencyMetrics, joinPlan.InvolvedModels, ["region"]);

        enriched.ShouldHaveSingleItem();
        enriched[0].GroupKey["region"].ShouldBe("EU");
        enriched[0].Aggregates["revenue"].ShouldBe(200m);
        enriched[0].Aggregates["refund_amount"].ShouldBe(20m);
        enriched[0].Aggregates["refund_rate"].ShouldBe(0.1m);
        backendResult.EnforcementMode.ShouldBe(SemanticEnforcementMode.Hybrid);
        fakeSql.CapturedSqls.Count.ShouldBe(2);
        fakeSql.CapturedSqls.Any(s => s.Contains("MEASURE(\"refund_amount\")")).ShouldBeTrue();
        fakeSql.CapturedSqls.Any(s => s.Contains("JOIN \"sqlsrv\".\"dbo\".\"customers\"")).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SqlEngineBackend_JoinedGroups_BelowMinimumAreSuppressedWithAComplementaryGroup()
    {
        var ordersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sqlsrv", "dbo", "orders"),
            Table = new Table { SchemaName = "dbo", TableName = "orders", IsActive = true, ObjectKind = DiscoveryObjectKind.Table },
            Columns = [new TableColumn { ColumnName = "order_id", DataType = "int" }, new TableColumn { ColumnName = "customer_id", DataType = "int" }, new TableColumn { ColumnName = "amount", DataType = "decimal(18,2)" }]
        };
        var customersTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sqlsrv", "dbo", "customers"),
            Table = new Table { SchemaName = "dbo", TableName = "customers", IsActive = true, ObjectKind = DiscoveryObjectKind.Table },
            Columns = [new TableColumn { ColumnName = "customer_id", DataType = "int" }, new TableColumn { ColumnName = "region", DataType = "varchar" }]
        };
        var fakeSql = new RecordingSqlExecutionService(sql => new GovernedSqlResult(sql, ["region", "revenue", "__autheris_group_count"],
        [
            new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 1000m, ["__autheris_group_count"] = 10L },
            new Dictionary<string, object?> { ["region"] = "US", ["revenue"] = 700m, ["__autheris_group_count"] = 7L },
            new Dictionary<string, object?> { ["region"] = "APAC", ["revenue"] = 5m, ["__autheris_group_count"] = 1L }
        ], 3, 1));
        var backend = new SqlEngineSemanticBackend(new NoOpAggregationService(), fakeSql, null);
        var totalRevenue = new DbtMetric("total_revenue", "simple", "Total revenue", null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [totalRevenue.Name] = totalRevenue };
        var joinPlan = SemanticEntityJoinPlanner.BuildPlan([totalRevenue], [OrdersModel, CustomersModel], catalog, groupByDimensions: ["region"]);
        var plan = new SemanticQueryPlan(
            joinPlan.AnchorModel, joinPlan.InvolvedModels,
            new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["orders"] = ordersTable, ["customers"] = customersTable },
            joinPlan.Joins, [totalRevenue], joinPlan.AllDependencyMetrics, joinPlan.RequiredMeasures, joinPlan.DimensionToModel,
            ["region"], null, null, null, null, 5, null,
            new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase), false, "2.0");

        var result = await backend.ExecuteAsync(AuthenticatedUser, plan);

        result.Groups.Select(g => g.GroupKey["region"]).ShouldBe(["EU"]);
        result.Metadata.Suppressed.ShouldBeTrue();
    }

    private sealed class RecordingSqlExecutionService(Func<string, GovernedSqlResult> responder) : IGovernedSqlExecutionService
    {
        public List<string> CapturedSqls { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            CapturedSqls.Add(request.Sql);
            return Task.FromResult(responder(request.Sql));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class NoOpAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new NotSupportedException("Unexpected single-model aggregation call.");
    }
}
