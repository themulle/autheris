namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Dbt;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Generators;
using Xunit;

public sealed class SemanticTimeGrainOffsetsAndCumulativeTests
{

    private static ClaimsPrincipal MakeCaller() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1388"),
            new Claim(ClaimTypes.Role, "Analyst")
        ], "TestAuth"));

    private const string TimeManifestJson = """
    {
      "project_configuration": {
        "version": "1.12.6",
        "time_spines": [
          {
            "node_relation": { "relation_name": "erp.analytics.time_spine" },
            "primary_column": { "name": "date_day", "time_granularity": "day" }
          }
        ]
      },
      "semantic_models": [
        {
          "name": "manufacturing_costs",
          "description": "Plant manufacturing costs",
          "node_relation": { "relation_name": "erp.analytics.manufacturing_costs" },
          "defaults": { "agg_time_dimension": "cost_date" },
          "entities": [
            { "name": "cost_id", "type": "primary" }
          ],
          "measures": [
            { "name": "cost_measure", "agg": "sum", "expr": "cost_amount" }
          ],
          "dimensions": [
            {
              "name": "cost_date",
              "type": "time",
              "expr": "cost_dt",
              "type_params": {
                "time_granularity": "day",
                "defined_time_granularities": ["day", "month", "quarter", "year"]
              }
            },
            { "name": "plant_line", "type": "categorical", "expr": "line_code" }
          ]
        },
        {
          "name": "production_volume",
          "description": "Factory unit output",
          "node_relation": { "relation_name": "erp.analytics.production_volume" },
          "defaults": { "agg_time_dimension": "prod_date" },
          "entities": [
            { "name": "run_id", "type": "primary" }
          ],
          "measures": [
            { "name": "produced_units_measure", "agg": "sum", "expr": "units_qty" }
          ],
          "dimensions": [
            {
              "name": "prod_date",
              "type": "time",
              "expr": "prod_dt",
              "type_params": {
                "time_granularity": "day",
                "defined_time_granularities": ["day", "month", "quarter", "year"]
              }
            }
          ]
        },
        {
          "name": "monthly_budgets",
          "description": "Monthly budget snapshots",
          "node_relation": { "relation_name": "erp.analytics.monthly_budgets" },
          "defaults": { "agg_time_dimension": "budget_month" },
          "entities": [
            { "name": "budget_id", "type": "primary" }
          ],
          "measures": [
            { "name": "budget_measure", "agg": "sum", "expr": "budget_amt" }
          ],
          "dimensions": [
            {
              "name": "budget_month",
              "type": "time",
              "expr": "budget_dt",
              "type_params": { "time_granularity": "month" }
            }
          ]
        }
      ],
      "metrics": [
        {
          "name": "total_cost",
          "type": "simple",
          "allowed_time_granularities": ["day", "month", "quarter", "year"],
          "type_params": { "measure": "cost_measure" }
        },
        {
          "name": "total_units",
          "type": "simple",
          "allowed_time_granularities": ["day", "month", "quarter", "year"],
          "type_params": { "measure": "produced_units_measure" }
        },
        {
          "name": "monthly_budget",
          "type": "simple",
          "type_params": { "measure": "budget_measure" }
        },
        {
          "name": "cost_per_unit",
          "type": "ratio",
          "type_params": {
            "numerator": { "name": "total_cost" },
            "denominator": { "name": "total_units" }
          }
        },
        {
          "name": "cost_yoy_diff",
          "type": "derived",
          "type_params": {
            "expr": "curr - prior",
            "metrics": [
              { "name": "total_cost", "alias": "curr" },
              { "name": "total_cost", "alias": "prior", "offset_window": "1 year" }
            ]
          }
        },
        {
          "name": "cost_vs_jan_diff",
          "type": "derived",
          "type_params": {
            "expr": "curr - jan",
            "metrics": [
              { "name": "total_cost", "alias": "curr" },
              { "name": "total_cost", "alias": "jan", "offset_to_grain": "year" }
            ]
          }
        },
        {
          "name": "ytd_cost",
          "type": "cumulative",
          "type_params": {
            "measure": "cost_measure",
            "cumulative_type_params": { "grain_to_date": "year" }
          }
        },
        {
          "name": "rolling_3m_cost",
          "type": "cumulative",
          "type_params": {
            "measure": "cost_measure",
            "cumulative_type_params": { "window": "3 months" }
          }
        }
      ]
    }
    """;

    private sealed record CostRow(int CostId, string CostDt, string LineCode, decimal CostAmount);
    private sealed record ProdRow(int RunId, string ProdDt, decimal UnitsQty);
    private sealed record BudgetRow(int BudgetId, string BudgetDt, decimal BudgetAmt);

    private static readonly IReadOnlyList<CostRow> CostData =
    [
        new(1, "2025-06-15", "L1", 100m),
        new(2, "2025-07-10", "L1", 200m),
        new(3, "2025-08-05", "L1", 300m),
        new(4, "2025-12-20", "L1", 400m),
        new(5, "2026-01-12", "L1", 10m),
        new(6, "2026-02-14", "L1", 20m),
        new(7, "2026-04-03", "L1", 40m),
        new(8, "2026-05-19", "L1", 50m),
        new(9, "2026-06-08", "L1", 120m),
        new(10, "2026-06-22", "L2", 30m),
        new(11, "2026-07-11", "L1", 250m)
    ];

    private static readonly IReadOnlyList<ProdRow> ProdData =
    [
        new(1, "2025-03-01", 20m),
        new(2, "2025-09-15", 30m),
        new(3, "2026-02-01", 10m),
        new(4, "2026-06-25", 15m)
    ];

    private static readonly IReadOnlyList<BudgetRow> BudgetData =
    [
        new(1, "2026-01-01", 500m)
    ];

    private static readonly IReadOnlyList<string> SpineDates =
    [
        "2025-06-01", "2025-07-01", "2025-08-01", "2026-06-01", "2026-07-01", "2026-08-01"
    ];

    [Fact]
    public async Task WebSql_TimeGrainMonthlyAndYearly_ComputesAccurateBucketsAndForwardsRequestOptions()
    {
        var (_, metricService, webSql, _) = await BuildHarnessAsync();

        var monthly = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__month, total_cost FROM semantic.metrics WHERE metric_time__month >= '2026-04-01' GROUP BY metric_time__month ORDER BY metric_time__month ASC LIMIT 3"),
            MakeCaller());

        monthly.RowCount.ShouldBe(3);
        monthly.Rows[0]["metric_time__month"].ShouldBe("2026-04-01");
        monthly.Rows[0]["total_cost"].ShouldBe(40m);
        monthly.Rows[1]["metric_time__month"].ShouldBe("2026-05-01");
        monthly.Rows[1]["total_cost"].ShouldBe(50m);
        monthly.Rows[2]["metric_time__month"].ShouldBe("2026-06-01");
        monthly.Rows[2]["total_cost"].ShouldBe(150m); // 120 + 30

        var yearly = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__year, total_cost FROM semantic.metrics GROUP BY metric_time__year ORDER BY metric_time__year ASC"),
            MakeCaller());

        yearly.RowCount.ShouldBe(2);
        yearly.Rows[0]["metric_time__year"].ShouldBe("2025-01-01");
        yearly.Rows[0]["total_cost"].ShouldBe(1000m); // 100 + 200 + 300 + 400
        yearly.Rows[1]["metric_time__year"].ShouldBe("2026-01-01");
        yearly.Rows[1]["total_cost"].ShouldBe(520m); // 10 + 20 + 40 + 50 + 120 + 30 + 250

        // Explicit time dimension __grain syntax also works.
        var byCostDate = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT cost_date__year, total_cost FROM semantic.metrics GROUP BY cost_date__year ORDER BY cost_date__year ASC"),
            MakeCaller());
        byCostDate.RowCount.ShouldBe(2);
        byCostDate.Rows[1]["total_cost"].ShouldBe(520m);

        // Verify direct MetricQueryService also accepts and validates grain + orderBy + limit.
        var direct = await metricService.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(
                Metrics: ["total_cost"],
                GroupBy: ["metric_time__year"],
                TimeGranularity: "year",
                OrderBy: [new TableOrderBy("metric_time__year", Descending: true)],
                Limit: 1));
        direct.Groups.ShouldHaveSingleItem();
        direct.Groups[0].GroupKey["metric_time__year"].ShouldBe("2026-01-01");
        direct.Groups[0].Aggregates["total_cost"].ShouldBe(520m);
    }

    [Theory]
    [InlineData("SELECT metric_time__week, total_cost FROM semantic.metrics GROUP BY metric_time__week")]
    [InlineData("SELECT metric_time__fortnight, total_cost FROM semantic.metrics GROUP BY metric_time__fortnight")]
    [InlineData("SELECT metric_time__day, monthly_budget FROM semantic.metrics GROUP BY metric_time__day")]
    [InlineData("SELECT total_cost FROM semantic.metrics WHERE metric_time__week >= '2026-01-01'")]
    public async Task WebSql_DisallowedOrInvalidTimeGrain_FailsClosedWith400Code(string sql)
    {
        var (_, _, webSql, _) = await BuildHarnessAsync();

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            webSql.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql), MakeCaller()));

        ex.Code.ShouldBe(SemanticWebSqlParser.TimeGrainNotAllowedCode);
        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(400);
        mapping.Code.ShouldBe(SemanticWebSqlParser.TimeGrainNotAllowedCode);
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "DATE_TRUNC('month'")]
    [InlineData(TargetSqlDialect.DuckDb, "DATE_TRUNC('month'")]
    [InlineData(TargetSqlDialect.Databricks, "DATE_TRUNC('MONTH'")]
    [InlineData(TargetSqlDialect.Oracle, "TRUNC(")]
    [InlineData(TargetSqlDialect.SqlServer, "DATEFROMPARTS(")]
    public void BuildJoinedAggregationSql_TimeGrainEmitsValidDialectSqlAcrossAllFiveDialects(TargetSqlDialect dialect, string expectedFragment)
    {
        var model = new DbtSemanticModel(
            "orders", "", "erp.analytics.orders",
            [new DbtEntity("order_id", "primary")],
            [new DbtMeasure("revenue", "sum", "amount", null)],
            [new DbtDimension("order_date", "time", null, Expr: "order_dt")]);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());

        var plan = new SemanticQueryPlan(
            AnchorModel: model,
            InvolvedModels: [model],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = new()
                {
                    Identifier = new TableIdentifier("erp", "analytics", "orders"),
                    Table = new Table { SchemaName = "analytics", TableName = "orders", IsActive = true },
                    Columns =
                    [
                        new TableColumn { ColumnName = "order_id", DataType = "int" },
                        new TableColumn { ColumnName = "order_dt", DataType = "timestamp" },
                        new TableColumn { ColumnName = "amount", DataType = "decimal" }
                    ]
                }
            },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["revenue"] = new(model, model.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["metric_time__month"] = "orders" },
            GroupByDimensions: ["metric_time__month"],
            TimeGranularity: "month",
            Where: null,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: null,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(),
            HasMetricScopedConsent: false,
            ManifestVersion: "1.12");

        var trinoSql = SqlEngineSemanticBackend.BuildJoinedAggregationSql(plan);
        trinoSql.ShouldContain("DATE_TRUNC('month', m0.\"order_dt\") AS \"metric_time__month\"");

        var (tree, _) = FastSqlEngine.Default.Parse(trinoSql.AsMemory(), null, default);
        var stmt = new SqlAstBuilder(new AstBuilderOptions
        {
            EnforceFunctionPolicy = false,
            EnforceReadOnlyQueries = true,
            TranslateTrinoDateFunctions = true
        }).BuildStatement(tree);
        var emitted = SqlDialectGeneratorFactory.GetGenerator(dialect).Generate(stmt, ParameterSource.Empty, CancellationToken.None).Sql;

        emitted.ShouldContain(expectedFragment);
    }

    [Fact]
    public async Task WebSql_PriorYearOffsetAndOffsetToGrain_WithCurrentPeriodFilter_EvaluatesFromSourceAndTimeSpine()
    {
        var (_, _, webSql, _) = await BuildHarnessAsync();

        // Filter strictly to >= 2026-06-01; 2025-06 (100), 2025-07 (200), 2025-08 (300) and 2026-01 (10) must still be evaluated.
        // Note: 2026-08 has 0 rows in CostData, yet appears via the time spine with curr = null, prior = 300 -> diff = null.
        var result = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__month, total_cost, cost_yoy_diff, cost_vs_jan_diff " +
                "FROM semantic.metrics WHERE metric_time__month >= '2026-06-01' GROUP BY metric_time__month ORDER BY metric_time__month ASC"),
            MakeCaller());

        result.RowCount.ShouldBe(3);

        // 2026-06: curr = 150, prior (2025-06) = 100 -> yoy_diff = 50; jan (2026-01) = 10 -> vs_jan_diff = 140
        result.Rows[0]["metric_time__month"].ShouldBe("2026-06-01");
        result.Rows[0]["total_cost"].ShouldBe(150m);
        result.Rows[0]["cost_yoy_diff"].ShouldBe(50m);
        result.Rows[0]["cost_vs_jan_diff"].ShouldBe(140m);

        // 2026-07: curr = 250, prior (2025-07) = 200 -> yoy_diff = 50; jan (2026-01) = 10 -> vs_jan_diff = 240
        result.Rows[1]["metric_time__month"].ShouldBe("2026-07-01");
        result.Rows[1]["total_cost"].ShouldBe(250m);
        result.Rows[1]["cost_yoy_diff"].ShouldBe(50m);
        result.Rows[1]["cost_vs_jan_diff"].ShouldBe(240m);

        // 2026-08 (from time spine): curr = null, prior (2025-08) = 300 -> cost_yoy_diff = null (null - 300)
        result.Rows[2]["metric_time__month"].ShouldBe("2026-08-01");
        result.Rows[2]["total_cost"].ShouldBeNull();
        result.Rows[2]["cost_yoy_diff"].ShouldBeNull();
    }

    [Fact]
    public async Task WebSql_CrossFactRatioAlignedOnMetricTime_EvaluatesWithoutEntityJoin_AndRejectsUnreachableCategoricalDimension()
    {
        var (_, metricService, webSql, _) = await BuildHarnessAsync();

        var result = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__year, total_cost, total_units, cost_per_unit " +
                "FROM semantic.metrics GROUP BY metric_time__year ORDER BY metric_time__year ASC"),
            MakeCaller());

        result.RowCount.ShouldBe(2);

        // 2025: total_cost = 1000, total_units = 20 + 30 = 50 -> cost_per_unit = 20
        result.Rows[0]["metric_time__year"].ShouldBe("2025-01-01");
        result.Rows[0]["total_cost"].ShouldBe(1000m);
        result.Rows[0]["total_units"].ShouldBe(50m);
        result.Rows[0]["cost_per_unit"].ShouldBe(20m);

        // 2026: total_cost = 520, total_units = 10 + 15 = 25 -> cost_per_unit = 20.8
        result.Rows[1]["metric_time__year"].ShouldBe("2026-01-01");
        result.Rows[1]["total_cost"].ShouldBe(520m);
        result.Rows[1]["total_units"].ShouldBe(25m);
        result.Rows[1]["cost_per_unit"].ShouldBe(20.8m);

        // Fail closed: cross-fact query grouping by plant_line (only on manufacturing_costs) still fails with no declared entity join path.
        var noJoinEx = await Should.ThrowAsync<ArgumentException>(() =>
            metricService.QueryMetricsAsync(
                MakeCaller(),
                new MetricQueryRequest(["cost_per_unit"], GroupBy: ["metric_time__year", "plant_line"])));
        noJoinEx.Message.ShouldContain("no declared entity join path");

        // Fail closed: cross-fact query with no metric_time alignment also fails.
        await Should.ThrowAsync<ArgumentException>(() =>
            metricService.QueryMetricsAsync(MakeCaller(), new MetricQueryRequest(["cost_per_unit"])));
    }

    [Fact]
    public async Task WebSql_CumulativeYtdAndRollingWindow_WithLaterPeriodFilter_AccumulatesFromTrueBoundary()
    {
        var (_, metricService, webSql, pdp) = await BuildHarnessAsync();

        // Filter output to >= 2026-06-01; YTD must still sum from 2026-01-01 (10+20+40+50+150 = 270, then +250 = 520),
        // and rolling 3 months for 2026-06 must sum 2026-04 + 2026-05 + 2026-06 (40+50+150 = 240).
        var result = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__month, total_cost, ytd_cost, rolling_3m_cost " +
                "FROM semantic.metrics WHERE metric_time__month >= '2026-06-01' GROUP BY metric_time__month ORDER BY metric_time__month ASC"),
            MakeCaller());

        result.RowCount.ShouldBe(2);
        result.Rows[0]["metric_time__month"].ShouldBe("2026-06-01");
        result.Rows[0]["total_cost"].ShouldBe(150m);
        result.Rows[0]["ytd_cost"].ShouldBe(270m);
        result.Rows[0]["rolling_3m_cost"].ShouldBe(240m);

        result.Rows[1]["metric_time__month"].ShouldBe("2026-07-01");
        result.Rows[1]["total_cost"].ShouldBe(250m);
        result.Rows[1]["ytd_cost"].ShouldBe(520m);
        result.Rows[1]["rolling_3m_cost"].ShouldBe(450m); // 2026-05 (50) + 2026-06 (150) + 2026-07 (250)

        // Security check: filtering on a masked time column still fails closed with MaskedAggregationException.
        pdp.MaskColumn("cost_dt");
        var maskedEx = await Should.ThrowAsync<Autheris.Application.Analytics.MaskedAggregationException>(() =>
            metricService.QueryMetricsAsync(
                MakeCaller(),
                new MetricQueryRequest(
                    Metrics: ["ytd_cost"],
                    GroupBy: ["metric_time__month"],
                    Where: new TableFilterClause("metric_time__month >= '2026-06-01'", new Dictionary<string, object?>(), ["metric_time__month"]))));
        maskedEx.ErrorCode.ShouldBe(Autheris.Application.Analytics.MaskedAggregationException.ErrorCodeConst);
    }

    [Fact]
    public async Task ManifestValidator_RejectsInvalidCumulativeAndConflictingOffsetSpecs()
    {
        const string badJson = """
        {
          "version": "1.12.6",
          "semantic_models": [
            {
              "name": "orders",
              "description": "Orders",
              "node_relation": { "relation_name": "erp.analytics.orders" },
              "entities": [{ "name": "order_id", "type": "primary" }],
              "measures": [{ "name": "rev", "agg": "sum", "expr": "amount" }],
              "dimensions": [{ "name": "order_dt", "type": "time", "type_params": { "time_granularity": "day" } }]
            }
          ],
          "metrics": [
            {
              "name": "base_rev",
              "type": "simple",
              "type_params": { "measure": "rev" }
            },
            {
              "name": "both_offsets",
              "type": "derived",
              "type_params": {
                "expr": "a - b",
                "metrics": [
                  { "name": "base_rev", "alias": "a" },
                  { "name": "base_rev", "alias": "b", "offset_window": "1 year", "offset_to_grain": "month" }
                ]
              }
            },
            {
              "name": "bad_cum",
              "type": "cumulative",
              "type_params": {
                "measure": "rev",
                "cumulative_type_params": { "window": "3 months", "grain_to_date": "year" }
              }
            }
          ]
        }
        """;

        var opts = SemanticCatalogTestKit.Mode();
        var catalog = new InMemorySemanticCatalog(opts);
        var ingestion = new DbtSemanticManifestIngestionService(catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, gatewayOptions: opts);

        var ex = await Should.ThrowAsync<SemanticManifestInvalidException>(() => ingestion.ParseAndIngestAsync(badJson));
        ex.ErrorCodes.ShouldContain("OFFSET_INVALID");
        ex.ErrorCodes.ShouldContain("CUMULATIVE_INVALID");
    }

    private static async Task<(InMemorySemanticCatalog Catalog, SemanticMetricQueryService MetricService, SemanticWebSqlExecutionService WebSql, ConfigurablePdp Pdp)> BuildHarnessAsync()
    {
        var opts = SemanticCatalogTestKit.Mode();
        var catalog = new InMemorySemanticCatalog(opts);

        var tables = CreateTables();
        var repo = new InMemoryTableMetadataRepository();
        foreach (var t in tables)
        {
            await repo.UpsertTableMetadataAsync(t);
        }

        var ingestion = new DbtSemanticManifestIngestionService(catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, repo, gatewayOptions: opts);
        await ingestion.ParseAndIngestAsync(TimeManifestJson);

        var pdp = new ConfigurablePdp(tables);
        var sqlExec = new InMemoryAnalyticalSqlService();
        var aggService = new GovernedAggregationService(
            metadataRepository: repo,
            pdp: pdp,
            dataSourceExecutors: [new InMemoryFactExecutor()],
            auditWriter: new NoOpAuditWriter(),
            analyticsOptions: Options.Create(new AnalyticsOptions { MinimumGroupSize = 1 }));

        var metricService = new SemanticMetricQueryService(
            catalogService: catalog,
            aggregationService: aggService,
            metadataRepository: repo,
            pdp: pdp,
            auditWriter: new NoOpAuditWriter(),
            gatewayOptions: opts,
            sqlExecutionService: sqlExec,
            analyticsOptions: Options.Create(new AnalyticsOptions { MinimumGroupSize = 1 }));

        var webSql = new SemanticWebSqlExecutionService(catalog, metricService, opts);
        return (catalog, metricService, webSql, pdp);
    }

    private static List<TableMetadata> CreateTables()
    {
        var costId = Guid.NewGuid();
        var prodId = Guid.NewGuid();
        var budgetId = Guid.NewGuid();
        var spineId = Guid.NewGuid();
        return
        [
            new TableMetadata
            {
                Identifier = new TableIdentifier("erp", "analytics", "manufacturing_costs"),
                Table = new Table { Id = costId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "analytics", TableName = "manufacturing_costs", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = costId, ColumnName = "cost_id", DataType = "int" },
                    new TableColumn { TableId = costId, ColumnName = "cost_dt", DataType = "date" },
                    new TableColumn { TableId = costId, ColumnName = "line_code", DataType = "varchar" },
                    new TableColumn { TableId = costId, ColumnName = "cost_amount", DataType = "decimal" }
                ]
            },
            new TableMetadata
            {
                Identifier = new TableIdentifier("erp", "analytics", "production_volume"),
                Table = new Table { Id = prodId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "analytics", TableName = "production_volume", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = prodId, ColumnName = "run_id", DataType = "int" },
                    new TableColumn { TableId = prodId, ColumnName = "prod_dt", DataType = "date" },
                    new TableColumn { TableId = prodId, ColumnName = "units_qty", DataType = "decimal" }
                ]
            },
            new TableMetadata
            {
                Identifier = new TableIdentifier("erp", "analytics", "monthly_budgets"),
                Table = new Table { Id = budgetId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "analytics", TableName = "monthly_budgets", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = budgetId, ColumnName = "budget_id", DataType = "int" },
                    new TableColumn { TableId = budgetId, ColumnName = "budget_dt", DataType = "date" },
                    new TableColumn { TableId = budgetId, ColumnName = "budget_amt", DataType = "decimal" }
                ]
            },
            new TableMetadata
            {
                Identifier = new TableIdentifier("erp", "analytics", "time_spine"),
                Table = new Table { Id = spineId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "analytics", TableName = "time_spine", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = spineId, ColumnName = "date_day", DataType = "date" }
                ]
            }
        ];
    }

    private sealed class InMemoryFactExecutor : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default)
        {
            IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = context.Metadata.Identifier.TableName switch
            {
                "manufacturing_costs" => CostData.Select(r => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["cost_id"] = r.CostId,
                    ["cost_dt"] = DateOnly.Parse(r.CostDt),
                    ["line_code"] = r.LineCode,
                    ["cost_amount"] = r.CostAmount
                }).ToList(),
                "production_volume" => ProdData.Select(r => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["run_id"] = r.RunId,
                    ["prod_dt"] = DateOnly.Parse(r.ProdDt),
                    ["units_qty"] = r.UnitsQty
                }).ToList(),
                "monthly_budgets" => BudgetData.Select(r => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["budget_id"] = r.BudgetId,
                    ["budget_dt"] = DateOnly.Parse(r.BudgetDt),
                    ["budget_amt"] = r.BudgetAmt
                }).ToList(),
                _ => []
            };
            return Task.FromResult(rows);
        }
    }

    private sealed class InMemoryAnalyticalSqlService : IGovernedSqlExecutionService
    {
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            var sql = request.Sql;
            if (sql.Contains("time_spine", StringComparison.OrdinalIgnoreCase))
            {
                var grainMatch = Regex.Match(sql, @"DATE_TRUNC\('([^']+)'", RegexOptions.IgnoreCase);
                var grain = grainMatch.Success ? grainMatch.Groups[1].Value : "day";
                var outRows = SpineDates
                    .Select(d => SemanticTimeGrainHelper.TruncateToGrain(DateTimeOffset.Parse(d), grain))
                    .Distinct()
                    .Select(dt => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["spine_time"] = dt.UtcDateTime.ToString("yyyy-MM-dd")
                    })
                    .ToList();
                return Task.FromResult(new GovernedSqlResult(sql, ["spine_time"], outRows, outRows.Count, 1));
            }

            if (sql.Contains("manufacturing_costs", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(AggregateCosts(sql));
            }

            if (sql.Contains("production_volume", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(AggregateProd(sql));
            }

            return Task.FromResult(new GovernedSqlResult(sql, [], [], 0, 1));
        }

        private static GovernedSqlResult AggregateCosts(string sql)
        {
            var grainMatch = Regex.Match(sql, @"DATE_TRUNC\('([^']+)'", RegexOptions.IgnoreCase);
            var grain = grainMatch.Success ? grainMatch.Groups[1].Value : "day";
            var dimAliasMatch = Regex.Match(sql, @"DATE_TRUNC\([^)]+\)\s+AS\s+""([^""]+)""", RegexOptions.IgnoreCase);
            var dimAlias = dimAliasMatch.Success ? dimAliasMatch.Groups[1].Value : "metric_time";
            var measAliasMatch = Regex.Match(sql, @"SUM\([^)]+\)\s+AS\s+""([^""]+)""", RegexOptions.IgnoreCase);
            var measAlias = measAliasMatch.Success ? measAliasMatch.Groups[1].Value : "cost_measure";

            // The backend filters the rows before it groups them: honour a time-grain lower bound of the WHERE clause.
            var whereMatch = Regex.Match(sql, @"WHERE.*?DATE_TRUNC\('(?<g>[^']+)',[^)]*\)\)?\s*>=\s*'(?<v>[0-9-]+)'", RegexOptions.IgnoreCase | RegexOptions.Singleline);
            var source = CostData.AsEnumerable();
            if (whereMatch.Success)
            {
                var whereGrain = whereMatch.Groups["g"].Value;
                var lowerBound = whereMatch.Groups["v"].Value;
                source = source.Where(r => string.CompareOrdinal(SemanticTimeGrainHelper.FormatCanonicalTemporalKey(DateOnly.Parse(r.CostDt), whereGrain)!, lowerBound) >= 0);
            }

            var outRows = source
                .GroupBy(r => SemanticTimeGrainHelper.FormatCanonicalTemporalKey(DateOnly.Parse(r.CostDt), grain)!)
                .Select(g => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    [dimAlias] = g.Key,
                    [measAlias] = g.Sum(x => x.CostAmount),
                    ["__autheris_group_count"] = (long)g.Count()
                });

            var orderMatch = Regex.Match(sql, @"ORDER BY\s+""([^""]+)""\s+(ASC|DESC)", RegexOptions.IgnoreCase);
            if (orderMatch.Success)
            {
                var col = orderMatch.Groups[1].Value;
                bool desc = string.Equals(orderMatch.Groups[2].Value, "DESC", StringComparison.OrdinalIgnoreCase);
                outRows = desc
                    ? outRows.OrderByDescending(r => r.GetValueOrDefault(col)?.ToString(), StringComparer.Ordinal)
                    : outRows.OrderBy(r => r.GetValueOrDefault(col)?.ToString(), StringComparer.Ordinal);
            }

            var limitMatch = Regex.Match(sql, @"LIMIT\s+(\d+)", RegexOptions.IgnoreCase);
            if (limitMatch.Success && int.TryParse(limitMatch.Groups[1].Value, out int limitVal))
            {
                outRows = outRows.Take(limitVal);
            }

            var list = outRows.ToList();
            return new GovernedSqlResult(sql, [dimAlias, measAlias, "__autheris_group_count"], list, list.Count, 1);
        }

        private static GovernedSqlResult AggregateProd(string sql)
        {
            var grainMatch = Regex.Match(sql, @"DATE_TRUNC\('([^']+)'", RegexOptions.IgnoreCase);
            var grain = grainMatch.Success ? grainMatch.Groups[1].Value : "day";
            var dimAliasMatch = Regex.Match(sql, @"DATE_TRUNC\([^)]+\)\s+AS\s+""([^""]+)""", RegexOptions.IgnoreCase);
            var dimAlias = dimAliasMatch.Success ? dimAliasMatch.Groups[1].Value : "metric_time";
            var measAliasMatch = Regex.Match(sql, @"SUM\([^)]+\)\s+AS\s+""([^""]+)""", RegexOptions.IgnoreCase);
            var measAlias = measAliasMatch.Success ? measAliasMatch.Groups[1].Value : "produced_units_measure";

            var outRows = ProdData
                .GroupBy(r => SemanticTimeGrainHelper.FormatCanonicalTemporalKey(DateOnly.Parse(r.ProdDt), grain)!)
                .Select(g => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    [dimAlias] = g.Key,
                    [measAlias] = g.Sum(x => x.UnitsQty),
                    ["__autheris_group_count"] = (long)g.Count()
                })
                .ToList();

            return new GovernedSqlResult(sql, [dimAlias, measAlias, "__autheris_group_count"], outRows, outRows.Count, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class ConfigurablePdp(IReadOnlyList<TableMetadata> tables) : IAccessDecisionPoint
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _byId = tables.ToDictionary(t => t.Identifier);
        private readonly HashSet<string> _maskedCols = new(StringComparer.OrdinalIgnoreCase);

        public void MaskColumn(string colName) => _maskedCols.Add(colName);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var meta = _byId[request.Object.Identifier];
            var cols = meta.Columns.ToDictionary(
                c => c.ColumnName,
                c => _maskedCols.Contains(c.ColumnName) ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear,
                StringComparer.OrdinalIgnoreCase);
            return ValueTask.FromResult(TableAccessDecision.Allowed(meta.Identifier, cols) with { EvaluatedByPdp = true });
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
        {
            IReadOnlyList<TableAccessDecision> list = objects.Select(o =>
            {
                var cols = o.Columns.ToDictionary(
                    c => c.ColumnName,
                    c => _maskedCols.Contains(c.ColumnName) ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear,
                    StringComparer.OrdinalIgnoreCase);
                return TableAccessDecision.Allowed(o.Identifier, cols) with { EvaluatedByPdp = true };
            }).ToList();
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
