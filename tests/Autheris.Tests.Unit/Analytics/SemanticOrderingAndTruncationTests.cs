namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class SemanticOrderingAndTruncationTests
{
    private const string AggOnlySid = "S-1-5-21-AGG-ONLY";

    private static ClaimsPrincipal MakePrincipal(string sid = AggOnlySid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst")        ], "TestAuth")));

    private static TableMetadata MakeTable(
        TableIdentifier id,
        IReadOnlyList<(string Name, string Type, MetricViewColumnRole? Role)> columns,
        DiscoveryObjectKind kind = DiscoveryObjectKind.Table,
        string? mvCountMeasure = null)
    {
        var tableGuid = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                Id = tableGuid,
                SourceType = kind == DiscoveryObjectKind.MetricView ? "Databricks" : "PostgreSQL",
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = kind,
                MetricViewCountMeasure = mvCountMeasure,
                IsActive = true
            },
            Columns = columns.Select(c => new TableColumn { TableId = tableGuid, ColumnName = c.Name, DataType = c.Type, Role = c.Role }).ToList()
        };
    }

    private sealed class RecordingSqlService(Func<string, GovernedSqlResult> responder) : IGovernedSqlExecutionService
    {
        public List<string> CapturedSqls { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            CancellationToken ct = default)
        {
            CapturedSqls.Add(request.Sql);
            return Task.FromResult(responder(request.Sql));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class NoOpAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new NotSupportedException("Unexpected single-model aggregation call.");
    }

    private static DbtSemanticModel OrdersModel => new(
        "orders",
        "Orders",
        "sqlsrv.dbo.orders",
        Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
        Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
        Dimensions: [new DbtDimension("status", "categorical", null)]);

    private static DbtSemanticModel CustomersModel => new(
        "customers",
        "Customers",
        "sqlsrv.dbo.customers",
        Entities: [new DbtEntity("customer_id", "primary")],
        Measures: [],
        Dimensions: [new DbtDimension("region", "categorical", null)]);

    private static DbtSemanticModel MetricViewModel => new(
        "sales_mv",
        "Sales MV",
        "dbx.analytics.sales_mv",
        Entities: [],
        Measures:
        [
            new DbtMeasure("mv_revenue", "sum", "mv_revenue", null),
            new DbtMeasure("row_count", "count", "row_count", null)
        ],
        Dimensions: [new DbtDimension("region", "categorical", null)]);

    // ----------------------------------------------------------------- Finding 3: ORDER BY + LIMIT after suppression

    [Fact]
    public async Task JoinPath_OrderByAscWithLimit_DoesNotEmitPreSuppressionLimitAndReturnsTopVisibleGroups()
    {
        var ordersTable = MakeTable(
            new("sqlsrv", "dbo", "orders"),
            [("order_id", "int", null), ("customer_id", "int", null), ("status", "varchar", null), ("amount", "decimal", null)]);
        var customersTable = MakeTable(
            new("sqlsrv", "dbo", "customers"),
            [("customer_id", "int", null), ("region", "varchar", null)]);

        var fakeSql = new RecordingSqlService(sql =>
        {
            // Simulated SQL execution honors ORDER BY / LIMIT if emitted.
            var rows = new List<Dictionary<string, object?>>
            {
                new() { ["region"] = "Tiny1", ["revenue"] = 10m, ["__autheris_group_count"] = 1L },
                new() { ["region"] = "Tiny2", ["revenue"] = 20m, ["__autheris_group_count"] = 2L },
                new() { ["region"] = "EU", ["revenue"] = 100m, ["__autheris_group_count"] = 10L },
                new() { ["region"] = "US", ["revenue"] = 200m, ["__autheris_group_count"] = 12L },
                new() { ["region"] = "APAC", ["revenue"] = 300m, ["__autheris_group_count"] = 15L },
                // the smallest surviving group is withheld with the small ones (complementary suppression)
                new() { ["region"] = "LATAM", ["revenue"] = 5m, ["__autheris_group_count"] = 5L }
            };

            // Verify SQL does not prematurely apply LIMIT 2 before suppression!
            sql.ShouldContain("ORDER BY \"revenue\" ASC");
            sql.ShouldNotContain("LIMIT 2\n");
            sql.ShouldNotEndWith("LIMIT 2");

            return new GovernedSqlResult(
                sql,
                ["region", "revenue", "__autheris_group_count"],
                rows,
                rows.Count,
                1);
        });

        var backend = new SqlEngineSemanticBackend(new NoOpAggregationService(), fakeSql);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        var joinPlan = SemanticEntityJoinPlanner.BuildPlan(
            [metric],
            [OrdersModel, CustomersModel],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            groupByDimensions: ["region"]);

        var plan = new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = ordersTable,
                ["customers"] = customersTable
            },
            Joins: joinPlan.Joins,
            RequestedMetrics: [metric],
            AllMetrics: joinPlan.AllDependencyMetrics,
            RequiredMeasures: joinPlan.RequiredMeasures,
            DimensionToModel: joinPlan.DimensionToModel,
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: [new TableOrderBy("total_revenue", Descending: false)],
            Limit: 2,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var result = await backend.ExecuteAsync(MakePrincipal(), plan);

        result.Metadata.Suppressed.ShouldBeTrue();
        result.Groups.Count.ShouldBe(2);
        result.Groups[0].GroupKey["region"].ShouldBe("EU");
        result.Groups[1].GroupKey["region"].ShouldBe("US");
        result.Metadata.Truncated.ShouldBeTrue();
    }

    [Fact]
    public async Task MetricViewPath_OrderByAndLimit_EmitsOrderByAndAppliesLimitAfterSuppression()
    {
        var mvTable = MakeTable(
            new("dbx", "analytics", "sales_mv"),
            [
                ("region", "string", MetricViewColumnRole.Dimension),
                ("mv_revenue", "decimal(18,2)", MetricViewColumnRole.Measure),
                ("row_count", "bigint", MetricViewColumnRole.Measure)
            ],
            DiscoveryObjectKind.MetricView,
            "row_count");

        var fakeSql = new RecordingSqlService(sql =>
        {
            sql.ShouldContain("ORDER BY \"mv_revenue\" DESC");
            sql.ShouldNotEndWith("LIMIT 2");

            // Return intentionally unordered rows with two small groups that must be suppressed.
            var rows = new List<IReadOnlyDictionary<string, object?>>
            {
                new Dictionary<string, object?> { ["region"] = "EU", ["mv_revenue"] = 100m, ["__autheris_group_count"] = 8L },
                new Dictionary<string, object?> { ["region"] = "TinyTop", ["mv_revenue"] = 9999m, ["__autheris_group_count"] = 1L },
                new Dictionary<string, object?> { ["region"] = "APAC", ["mv_revenue"] = 500m, ["__autheris_group_count"] = 12L },
                new Dictionary<string, object?> { ["region"] = "TinySecond", ["mv_revenue"] = 8888m, ["__autheris_group_count"] = 2L },
                new Dictionary<string, object?> { ["region"] = "US", ["mv_revenue"] = 300m, ["__autheris_group_count"] = 10L },
                // the smallest surviving group is withheld with the small ones (complementary suppression)
                new Dictionary<string, object?> { ["region"] = "LATAM", ["mv_revenue"] = 7777m, ["__autheris_group_count"] = 5L }
            };

            return new GovernedSqlResult(sql, ["region", "mv_revenue", "__autheris_group_count"], rows, rows.Count, 1);
        });

        var backend = new DatabricksMetricViewSemanticBackend(fakeSql);
        var metric = new DbtMetric("mv_total_revenue", "simple", null, null, null, null, ["region"], ["mv_revenue"], new Dictionary<string, string>());

        var plan = new SemanticQueryPlan(
            AnchorModel: MetricViewModel,
            InvolvedModels: [MetricViewModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["sales_mv"] = mvTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["mv_revenue"] = new(MetricViewModel, MetricViewModel.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["region"] = "sales_mv" },
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: [new TableOrderBy("mv_total_revenue", Descending: true)],
            Limit: 2,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var result = await backend.ExecuteAsync(MakePrincipal(), plan);

        result.Metadata.Suppressed.ShouldBeTrue();
        result.Groups.Count.ShouldBe(2);
        result.Groups[0].GroupKey["region"].ShouldBe("APAC");
        result.Groups[1].GroupKey["region"].ShouldBe("US");
        result.Metadata.Truncated.ShouldBeTrue();
    }

    [Fact]
    public void BuildJoinedAggregationSql_WithoutOrderBy_EmitsDeterministicGroupByOrder_AndNeverEmitsRequestLimit()
    {
        var ordersTable = MakeTable(
            new("sqlsrv", "dbo", "orders"),
            [("order_id", "int", null), ("customer_id", "int", null), ("status", "varchar", null), ("amount", "decimal", null)]);
        var customersTable = MakeTable(
            new("sqlsrv", "dbo", "customers"),
            [("customer_id", "int", null), ("region", "varchar", null)]);

        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        var joinPlan = SemanticEntityJoinPlanner.BuildPlan(
            [metric],
            [OrdersModel, CustomersModel],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            groupByDimensions: ["region"]);

        var plan = new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = ordersTable,
                ["customers"] = customersTable
            },
            Joins: joinPlan.Joins,
            RequestedMetrics: [metric],
            AllMetrics: joinPlan.AllDependencyMetrics,
            RequiredMeasures: joinPlan.RequiredMeasures,
            DimensionToModel: joinPlan.DimensionToModel,
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: null,
            Limit: 5,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var sql = SqlEngineSemanticBackend.BuildJoinedAggregationSql(plan);
        sql.ShouldContain("ORDER BY \"region\"");
        sql.ShouldNotContain("LIMIT 5");
    }

    // ----------------------------------------------------------------- Finding 4: Truncated propagation

    [Fact]
    public async Task JoinPath_PropagatesSqlResultTruncated_ToMetadata()
    {
        var ordersTable = MakeTable(
            new("sqlsrv", "dbo", "orders"),
            [("order_id", "int", null), ("customer_id", "int", null), ("amount", "decimal", null)]);
        var customersTable = MakeTable(
            new("sqlsrv", "dbo", "customers"),
            [("customer_id", "int", null), ("region", "varchar", null)]);

        var fakeSql = new RecordingSqlService(sql => new GovernedSqlResult(
            sql,
            ["region", "revenue", "__autheris_group_count"],
            [new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 100m, ["__autheris_group_count"] = 6L }],
            1,
            1,
            Truncated: true));

        var backend = new SqlEngineSemanticBackend(new NoOpAggregationService(), fakeSql);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        var joinPlan = SemanticEntityJoinPlanner.BuildPlan(
            [metric],
            [OrdersModel, CustomersModel],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            groupByDimensions: ["region"]);

        var plan = new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = ordersTable,
                ["customers"] = customersTable
            },
            Joins: joinPlan.Joins,
            RequestedMetrics: [metric],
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

        var result = await backend.ExecuteAsync(MakePrincipal(), plan);

        result.Metadata.Truncated.ShouldBeTrue();
    }

    [Fact]
    public async Task MetricViewPath_PropagatesSqlResultTruncated_ToMetadata()
    {
        var mvTable = MakeTable(
            new("dbx", "analytics", "sales_mv"),
            [
                ("region", "string", MetricViewColumnRole.Dimension),
                ("mv_revenue", "decimal(18,2)", MetricViewColumnRole.Measure),
                ("row_count", "bigint", MetricViewColumnRole.Measure)
            ],
            DiscoveryObjectKind.MetricView,
            "row_count");

        var fakeSql = new RecordingSqlService(sql => new GovernedSqlResult(
            sql,
            ["region", "mv_revenue", "__autheris_group_count"],
            [new Dictionary<string, object?> { ["region"] = "EU", ["mv_revenue"] = 100m, ["__autheris_group_count"] = 6L }],
            1,
            1,
            Truncated: true));

        var backend = new DatabricksMetricViewSemanticBackend(fakeSql);
        var metric = new DbtMetric("mv_total_revenue", "simple", null, null, null, null, ["region"], ["mv_revenue"], new Dictionary<string, string>());

        var plan = new SemanticQueryPlan(
            AnchorModel: MetricViewModel,
            InvolvedModels: [MetricViewModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["sales_mv"] = mvTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["mv_revenue"] = new(MetricViewModel, MetricViewModel.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["region"] = "sales_mv" },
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

        var result = await backend.ExecuteAsync(MakePrincipal(), plan);

        result.Metadata.Truncated.ShouldBeTrue();
    }

    [Fact]
    public async Task MultiFactAndMergedFilterGroups_PropagateTruncatedFromAnySubResult()
    {
        var ordersId = new TableIdentifier("sqlsrv", "dbo", "orders");
        var customersId = new TableIdentifier("sqlsrv", "dbo", "customers");
        var returnsId = new TableIdentifier("sqlsrv", "dbo", "returns");

        var ordersTable = MakeTable(ordersId, [("order_id", "int", null), ("customer_id", "int", null), ("status", "varchar", null), ("amount", "decimal", null)]);
        var customersTable = MakeTable(customersId, [("customer_id", "int", null), ("region", "varchar", null)]);
        var returnsTable = MakeTable(returnsId, [("customer_id", "int", null), ("refund_amount", "decimal", null)]);

        var returnsModel = new DbtSemanticModel(
            "returns",
            "Returns",
            "sqlsrv.dbo.returns",
            Entities: [new DbtEntity("customer_id", "foreign")],
            Measures: [new DbtMeasure("refund_amount", "sum", "refund_amount", null)],
            Dimensions: []);

        var metrics = new List<DbtMetric>
        {
            new("net_revenue", "ratio", null, null, null, null, ["region"], ["revenue", "refund_amount"], new Dictionary<string, string>()),
            new("completed_revenue", "simple", null, null, "status = 'COMPLETED'", null, ["region"], ["revenue"], new Dictionary<string, string> { ["model"] = "orders" }),
            new("pending_revenue", "simple", null, null, "status = 'PENDING'", null, ["region"], ["revenue"], new Dictionary<string, string> { ["model"] = "orders" })
        };

        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sqlsrv" }
        });
        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([OrdersModel, CustomersModel, returnsModel], metrics, "2.0"));

        var consents = new[]
        {
            new Consent
            {
                Id = Guid.NewGuid(),
                TableIdentifier = new TableIdentifier("metric", "default", "metric:net_revenue"),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(AggOnlySid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = new[] { "order_id", "customer_id", "status", "amount", "region", "refund_amount" }
                    .Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear })
                    .ToList(),
                RowFilters = []
            },
            new Consent
            {
                Id = Guid.NewGuid(),
                TableIdentifier = new TableIdentifier("metric", "default", "metric:completed_revenue"),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(AggOnlySid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = new[] { "order_id", "customer_id", "status", "amount", "region" }
                    .Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear })
                    .ToList(),
                RowFilters = []
            },
            new Consent
            {
                Id = Guid.NewGuid(),
                TableIdentifier = new TableIdentifier("metric", "default", "metric:pending_revenue"),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(AggOnlySid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = new[] { "order_id", "customer_id", "status", "amount", "region" }
                    .Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear })
                    .ToList(),
                RowFilters = []
            }
        };

        var metaRepo = new InMemoryTableMetadataRepository(ordersTable, customersTable, returnsTable);
        var consentRepo = new InMemoryConsentRepository(consents);
        var auditRepo = new InMemoryAuditLogRepository();
        var pdp = new AccessDecisionPoint(opts, new ConsentResolutionService(new RowFilterSqlBuilder()), consentRepo, new NullConsentCacheService(), typedPolicies: GovernedTestSupport.TypedPolicies());
        var aggService = new GovernedAggregationService(metaRepo, auditRepo, pdp);

        // Mark only ONE sub-leg (returns or PENDING) as Truncated: true; merged metadata must report Truncated: true.
        var fakeSql = new RecordingSqlService(sql =>
        {
            if (sql.Contains("returns", StringComparison.OrdinalIgnoreCase))
            {
                return new GovernedSqlResult(
                    sql,
                    ["region", "refund_amount", "__autheris_group_count"],
                    [new Dictionary<string, object?> { ["region"] = "EU", ["refund_amount"] = 20m, ["__autheris_group_count"] = 6L }],
                    1, 1, Truncated: true);
            }

            if (sql.Contains("PENDING", StringComparison.OrdinalIgnoreCase))
            {
                return new GovernedSqlResult(
                    sql,
                    ["region", "revenue", "__autheris_group_count"],
                    [new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 50m, ["__autheris_group_count"] = 6L }],
                    1, 1, Truncated: true);
            }

            return new GovernedSqlResult(
                sql,
                ["region", "revenue", "__autheris_group_count"],
                [new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 200m, ["__autheris_group_count"] = 6L }],
                1, 1, Truncated: false);
        });

        var metricService = new SemanticMetricQueryService(
            catalog, aggService, metaRepo, auditRepo, pdp,
            consentRepository: consentRepo, gatewayOptions: opts, sqlExecutionService: fakeSql);

        // 1. Multi-fact merge path
        var multiFactResult = await metricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["net_revenue"], GroupBy: ["region"]));
        multiFactResult.Metadata.Truncated.ShouldBeTrue();

        // 2. Multi-filter-group merge path
        var filterGroupResult = await metricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["completed_revenue", "pending_revenue"], GroupBy: ["region"]));
        filterGroupResult.Metadata.Truncated.ShouldBeTrue();
    }
}
