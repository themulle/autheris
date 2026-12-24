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
using Autheris.Application.Policy.Pdp;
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
using Xunit;

/// <summary>
/// End-to-end fixture tests for dbt 1.12 semantic_manifest.json import and evaluation across two grains,
/// covering where_filters object form, measure-less simple metrics, metric-to-metric ratios with input filters,
/// derived metrics with aliases and SQL functions, entity/dimension expr, cross-model dimension filters,
/// and fail-closed import diagnostics.
/// </summary>
public sealed class SemanticDbt112ManifestEndToEndTests
{

    private static ClaimsPrincipal MakeCaller() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-DBT112"),
            new Claim(ClaimTypes.Role, "Analyst")
        ], "TestAuth"));

    private const string SyntheticDbt112ManifestJson = """
    {
      "project_configuration": { "version": "1.12.6" },
      "semantic_models": [
        {
          "name": "gl_entries",
          "description": "General ledger postings (measure-less dbt 1.12 model)",
          "node_relation": { "relation_name": "erp.finance.gl_entries" },
          "entities": [
            { "name": "entry", "type": "primary", "expr": "entry_pk" },
            { "name": "account", "type": "foreign", "expr": "acct_fk" },
            { "name": "plant", "type": "foreign", "expr": "plant_fk" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "scenario", "type": "categorical", "expr": "scen_code", "description": "actual or budget" },
            { "name": "posting_date", "type": "time", "expr": "post_dt", "type_params": { "time_granularity": "day" } }
          ]
        },
        {
          "name": "accounts",
          "description": "Chart of accounts dimension model",
          "node_relation": { "relation_name": "erp.finance.accounts" },
          "entities": [
            { "name": "account", "type": "primary", "expr": "acct_pk" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "category_group", "type": "categorical", "expr": "cat_grp_code" }
          ]
        },
        {
          "name": "plants",
          "description": "Manufacturing plants dimension model",
          "node_relation": { "relation_name": "erp.finance.plants" },
          "entities": [
            { "name": "plant", "type": "primary", "expr": "plant_pk" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "region", "type": "categorical", "expr": "reg_code" },
            { "name": "plant_name", "type": "categorical", "expr": "plant_display_name" }
          ]
        }
      ],
      "metrics": [
        {
          "name": "gl_amount",
          "type": "simple",
          "label": "GL Amount",
          "description": "Total GL posting amount",
          "type_params": {
            "expr": "net_amount",
            "metric_aggregation_params": {
              "semantic_model": "gl_entries",
              "agg": "sum",
              "agg_time_dimension": "posting_date",
              "agg_params": null,
              "non_additive_dimension": null
            },
            "join_to_timespine": false
          }
        },
        {
          "name": "revenue_gl",
          "type": "simple",
          "label": "Revenue GL",
          "description": "Revenue account postings from 2026 onward",
          "filter": {
            "where_filters": [
              { "where_sql_template": "{{ Dimension('account__category_group') }} = 'Revenue'" },
              { "where_sql_template": "{{ TimeDimension('entry__posting_date', 'day') }} >= '2026-01-01'" }
            ]
          },
          "type_params": {
            "expr": "net_amount",
            "metric_aggregation_params": {
              "semantic_model": "gl_entries",
              "agg": "sum",
              "agg_time_dimension": "posting_date"
            }
          }
        },
        {
          "name": "actual_revenue_share",
          "type": "ratio",
          "label": "Actual Revenue Share",
          "type_params": {
            "numerator": {
              "name": "revenue_gl",
              "alias": null,
              "filter": {
                "where_filters": [
                  { "where_sql_template": "{{ Dimension('entry__scenario') }} = 'actual'" }
                ]
              },
              "offset_window": null,
              "offset_to_grain": null
            },
            "denominator": {
              "name": "revenue_gl",
              "alias": null,
              "filter": null,
              "offset_window": null,
              "offset_to_grain": null
            }
          }
        },
        {
          "name": "budget_variance_pct",
          "type": "derived",
          "label": "Budget Variance %",
          "type_params": {
            "expr": "(coalesce(wa, 0) - wb) / nullif(abs(wb), 0)",
            "metrics": [
              {
                "name": "revenue_gl",
                "alias": "wa",
                "filter": {
                  "where_filters": [
                    { "where_sql_template": "{{ Dimension('entry__scenario') }} = 'actual'" }
                  ]
                },
                "offset_window": null,
                "offset_to_grain": null
              },
              {
                "name": "revenue_gl",
                "alias": "wb",
                "filter": {
                  "where_filters": [
                    { "where_sql_template": "{{ Dimension('entry__scenario') }} = 'budget'" }
                  ]
                },
                "offset_window": null,
                "offset_to_grain": null
              }
            ]
          }
        },
        {
          "name": "variance_status_score",
          "type": "derived",
          "label": "Variance Status Score",
          "type_params": {
            "expr": "CASE WHEN wa IS NULL AND wb IS NOT NULL THEN -1 WHEN wa >= wb THEN round(abs(wa - wb), 2) ELSE -round(abs(wa - wb), 2) END",
            "metrics": [
              {
                "name": "revenue_gl",
                "alias": "wa",
                "filter": {
                  "where_filters": [
                    { "where_sql_template": "{{ Dimension('entry__scenario') }} = 'actual'" }
                  ]
                }
              },
              {
                "name": "revenue_gl",
                "alias": "wb",
                "filter": {
                  "where_filters": [
                    { "where_sql_template": "{{ Dimension('entry__scenario') }} = 'budget'" }
                  ]
                }
              }
            ]
          }
        }
      ]
    }
    """;

    private sealed record GlRow(int EntryPk, int AcctFk, int PlantFk, string ScenCode, string PostDt, decimal NetAmount);
    private sealed record AccountRow(int AcctPk, string CatGrpCode);
    private sealed record PlantRow(int PlantPk, string RegCode, string PlantDisplayName);

    private static readonly IReadOnlyList<AccountRow> AccountsData =
    [
        new(10, "Revenue"),
        new(20, "COGS")
    ];

    private static readonly IReadOnlyList<PlantRow> PlantsData =
    [
        new(1, "EU", "Plant North"),
        new(2, "EU", "Plant South"),
        new(3, "US", "Plant West")
    ];

    private static readonly IReadOnlyList<GlRow> GlData =
    [
        // EU / Plant North: actual Revenue = 120, budget Revenue = 100, actual COGS = 40, pre-2026 Revenue = 999 (excluded by date filter)
        new(1, 10, 1, "actual", "2026-02-01", 120m),
        new(2, 10, 1, "budget", "2026-02-01", 100m),
        new(3, 20, 1, "actual", "2026-02-01", 40m),
        new(4, 10, 1, "actual", "2025-12-31", 999m),

        // EU / Plant South: actual Revenue = 60, budget Revenue = 100
        new(5, 10, 2, "actual", "2026-03-01", 60m),
        new(6, 10, 2, "budget", "2026-03-01", 100m),

        // US / Plant West: NO actual Revenue (wa is NULL!), budget Revenue = 50 -> coalesce(wa,0) = 0 -> variance = (0 - 50) / 50 = -1
        new(7, 10, 3, "budget", "2026-04-01", 50m)
    ];

    [Fact]
    public async Task MetricFilterAtMonthGrain_OnDayData_ChangesTheResult()
    {
        var manifest = SyntheticDbt112ManifestJson.Replace(
            "{{ TimeDimension('entry__posting_date', 'day') }} >= '2026-01-01'",
            "{{ TimeDimension('entry__posting_date', 'month') }} = '2026-02-01'",
            StringComparison.Ordinal);
        manifest.ShouldNotBe(SyntheticDbt112ManifestJson);
        var (service, _, _) = await ImportAndBuildServiceAsync(manifest);

        var result = await service.QueryMetricsAsync(MakeCaller(), new MetricQueryRequest(Metrics: ["gl_amount", "revenue_gl"], GroupBy: ["region"]));

        // Reference: revenue_gl keeps only Revenue rows posted in February 2026 (EU: 120 actual + 100 budget). The unfiltered gl_amount is unchanged.
        var eu = result.Groups.Single(g => Equals(g.GroupKey["region"], "EU"));
        eu.Aggregates["gl_amount"].ShouldBe(1419m);
        eu.Aggregates["revenue_gl"].ShouldBe(220m);
    }

    [Fact]
    public async Task Dbt112Manifest_ImportsUnchanged_AndEvaluatesAllShapesAtTwoGrainsAgainstReferenceSql()
    {
        var (service, sqlExec, manifest) = await ImportAndBuildServiceAsync(SyntheticDbt112ManifestJson);

        manifest.Version.ShouldBe("1.12.6");
        manifest.SemanticModels.Count.ShouldBe(3);
        manifest.Metrics.Count.ShouldBe(5);

        // Verify parsed dbt 1.12 metadata (entity/dimension expr, aggregation params, ratio/derived inputs).
        var glModel = manifest.SemanticModels.Single(m => m.Name == "gl_entries");
        glModel.Entities.Single(e => e.Name == "account").Expr.ShouldBe("acct_fk");
        glModel.Dimensions.Single(d => d.Name == "scenario").Expr.ShouldBe("scen_code");
        manifest.Metrics.Single(m => m.Name == "revenue_gl").AggregationParams!.SemanticModel.ShouldBe("gl_entries");
        manifest.Metrics.Single(m => m.Name == "actual_revenue_share").Numerator!.Name.ShouldBe("revenue_gl");
        manifest.Metrics.Single(m => m.Name == "budget_variance_pct").InputMetrics!.Select(i => i.Alias).ShouldBe(["wa", "wb"]);

        // Grain 1: region (EU, US)
        var grain1 = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(
                Metrics: ["gl_amount", "revenue_gl", "actual_revenue_share", "budget_variance_pct", "variance_status_score"],
                GroupBy: ["region"]));

        grain1.Groups.Count.ShouldBe(2);
        var eu = grain1.Groups.Single(g => Equals(g.GroupKey["region"], "EU"));
        var us = grain1.Groups.Single(g => Equals(g.GroupKey["region"], "US"));

        // Reference values for EU:
        // gl_amount = 120 + 100 + 40 + 999 + 60 + 100 = 1419
        // revenue_gl (2026+ Revenue) = 120 + 100 + 60 + 100 = 380
        // actual_revenue_share = (120 + 60) / 380 = 180 / 380 = 0.473684
        // budget_variance_pct = (180 - 200) / 200 = -0.1
        // variance_status_score = -20
        eu.Aggregates["gl_amount"].ShouldBe(1419m);
        eu.Aggregates["revenue_gl"].ShouldBe(380m);
        eu.Aggregates["actual_revenue_share"].ShouldBe(Math.Round(180m / 380m, 6));
        eu.Aggregates["budget_variance_pct"].ShouldBe(-0.1m);
        eu.Aggregates["variance_status_score"].ShouldBe(-20m);

        // Reference values for US:
        // gl_amount = 50, revenue_gl = 50, actual_revenue_share = null (no actual rows),
        // budget_variance_pct = (coalesce(null, 0) - 50) / 50 = -1, variance_status_score = -1 (CASE WHEN wa IS NULL AND wb IS NOT NULL)
        us.Aggregates["gl_amount"].ShouldBe(50m);
        us.Aggregates["revenue_gl"].ShouldBe(50m);
        us.Aggregates["actual_revenue_share"].ShouldBeNull();
        us.Aggregates["budget_variance_pct"].ShouldBe(-1m);
        us.Aggregates["variance_status_score"].ShouldBe(-1m);

        // Verify generated SQL used physical entity/dimension expr (acct_fk = acct_pk, plant_fk = plant_pk, reg_code, cat_grp_code, scen_code, post_dt).
        sqlExec.CapturedSqls.ShouldNotBeEmpty();
        sqlExec.CapturedSqls.ShouldContain(s => s.Contains("\"acct_fk\"", StringComparison.Ordinal) && s.Contains("\"acct_pk\"", StringComparison.Ordinal));
        sqlExec.CapturedSqls.ShouldContain(s => s.Contains("\"plant_fk\"", StringComparison.Ordinal) && s.Contains("\"plant_pk\"", StringComparison.Ordinal));
        sqlExec.CapturedSqls.ShouldContain(s => s.Contains("\"reg_code\"", StringComparison.Ordinal));
        sqlExec.CapturedSqls.ShouldContain(s => s.Contains("\"cat_grp_code\"", StringComparison.Ordinal));

        // Grain 2: region + plant_name (Plant North, Plant South, Plant West)
        var grain2 = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(
                Metrics: ["revenue_gl", "actual_revenue_share", "budget_variance_pct", "variance_status_score"],
                GroupBy: ["region", "plant_name"]));

        grain2.Groups.Count.ShouldBe(3);
        var north = grain2.Groups.Single(g => Equals(g.GroupKey["plant_name"], "Plant North"));
        var south = grain2.Groups.Single(g => Equals(g.GroupKey["plant_name"], "Plant South"));
        var west = grain2.Groups.Single(g => Equals(g.GroupKey["plant_name"], "Plant West"));

        // Plant North: actual=120, budget=100 -> revenue_gl=220, share=120/220, variance=+0.2, score=+20
        north.Aggregates["revenue_gl"].ShouldBe(220m);
        north.Aggregates["actual_revenue_share"].ShouldBe(Math.Round(120m / 220m, 6));
        north.Aggregates["budget_variance_pct"].ShouldBe(0.2m);
        north.Aggregates["variance_status_score"].ShouldBe(20m);

        // Plant South: actual=60, budget=100 -> revenue_gl=160, share=60/160=0.375, variance=-0.4, score=-40
        south.Aggregates["revenue_gl"].ShouldBe(160m);
        south.Aggregates["actual_revenue_share"].ShouldBe(0.375m);
        south.Aggregates["budget_variance_pct"].ShouldBe(-0.4m);
        south.Aggregates["variance_status_score"].ShouldBe(-40m);

        // Plant West: actual=null, budget=50 -> revenue_gl=50, share=null, variance=-1, score=-1
        west.Aggregates["revenue_gl"].ShouldBe(50m);
        west.Aggregates["actual_revenue_share"].ShouldBeNull();
        west.Aggregates["budget_variance_pct"].ShouldBe(-1m);
        west.Aggregates["variance_status_score"].ShouldBe(-1m);
    }

    [Fact]
    public async Task UnsupportedShapes_FailAtImportWithExplicitCodes_AndPerMetricDiagnostics()
    {
        const string badManifestJson = """
        {
          "version": "1.12.6",
          "semantic_models": [
            {
              "name": "gl_entries",
              "description": "GL",
              "node_relation": { "relation_name": "erp.finance.gl_entries" },
              "entities": [ { "name": "entry", "type": "primary", "expr": "entry_pk" } ],
              "measures": [],
              "dimensions": [ { "name": "scenario", "type": "categorical", "expr": "scen_code" } ]
            },
            {
              "name": "unrelated",
              "description": "Disconnected model",
              "node_relation": { "relation_name": "erp.finance.unrelated" },
              "entities": [ { "name": "other", "type": "primary", "expr": "other_pk" } ],
              "measures": [],
              "dimensions": [ { "name": "secret_dim", "type": "categorical", "expr": "secret_col" } ]
            }
          ],
          "metrics": [
            {
              "name": "valid_metric",
              "type": "simple",
              "type_params": {
                "expr": "net_amount",
                "metric_aggregation_params": { "semantic_model": "gl_entries", "agg": "sum" }
              }
            },
            {
              "name": "bad_agg_metric",
              "type": "simple",
              "type_params": {
                "expr": "net_amount",
                "metric_aggregation_params": { "semantic_model": "gl_entries", "agg": "percentile" }
              }
            },
            {
              "name": "bad_expr_func",
              "type": "derived",
              "type_params": {
                "expr": "custom_udf(a)",
                "metrics": [ { "name": "valid_metric", "alias": "a" } ]
              }
            },
            {
              "name": "bad_offset_metric",
              "type": "derived",
              "type_params": {
                "expr": "a - b",
                "metrics": [
                  { "name": "valid_metric", "alias": "a" },
                  { "name": "valid_metric", "alias": "b", "offset_window": "0 fortnights" }
                ]
              }
            },
            {
              "name": "bad_cross_model_filter",
              "type": "simple",
              "filter": { "where_filters": [{ "where_sql_template": "{{ Dimension('other__secret_dim') }} = 'x'" }] },
              "type_params": {
                "expr": "net_amount",
                "metric_aggregation_params": { "semantic_model": "gl_entries", "agg": "sum" }
              }
            }
          ]
        }
        """;

        var opts = SemanticCatalogTestKit.Mode();
        var catalog = new InMemorySemanticCatalog(opts);
        var (repo, _) = await CreateMetadataRepoAsync();
        var ingestion = new DbtSemanticManifestIngestionService(catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, repo, gatewayOptions: opts);

        var ex = await Should.ThrowAsync<SemanticManifestInvalidException>(() => ingestion.ParseAndIngestAsync(badManifestJson));

        // All-or-nothing rejection: catalog remains empty.
        (await catalog.ListMetricsAsync(null)).ShouldBeEmpty();

        // Every failing shape is reported at once in ErrorCodes and MetricDiagnostics.
        ex.ErrorCodes.ShouldContain("AGGREGATION_UNSUPPORTED");
        ex.ErrorCodes.ShouldContain("EXPR_UNSUPPORTED");
        ex.ErrorCodes.ShouldContain("OFFSET_INVALID");
        ex.ErrorCodes.ShouldContain("DIMENSION_REFERENCE");

        ex.MetricDiagnostics.Count.ShouldBe(4);
        ex.MetricDiagnostics.Single(d => d.SafeMetricName == "bad_agg_metric").ErrorCodes.ShouldContain("AGGREGATION_UNSUPPORTED");
        ex.MetricDiagnostics.Single(d => d.SafeMetricName == "bad_expr_func").ErrorCodes.ShouldContain("EXPR_UNSUPPORTED");
        ex.MetricDiagnostics.Single(d => d.SafeMetricName == "bad_offset_metric").ErrorCodes.ShouldContain("OFFSET_INVALID");
        ex.MetricDiagnostics.Single(d => d.SafeMetricName == "bad_cross_model_filter").ErrorCodes.ShouldContain("DIMENSION_REFERENCE");
    }

    [Fact]
    public void DerivedExpressionEvaluator_UnsupportedFunctionOrSyntax_ThrowsInsteadOfSilentNull()
    {
        var values = new Dictionary<string, object?> { ["a"] = 10m, ["b"] = 5m };

        var fnEx = Should.Throw<SemanticMetricExpressionException>(() =>
            SemanticMetricEvaluator.EvaluateArithmeticExpression("mystery_fn(a, b)", values));
        fnEx.ErrorCode.ShouldBe(SemanticMetricExpressionException.FunctionUnsupportedCode);

        var synEx = Should.Throw<SemanticMetricExpressionException>(() =>
            SemanticMetricEvaluator.EvaluateArithmeticExpression("a + * b", values));
        synEx.ErrorCode.ShouldBe(SemanticMetricExpressionException.SyntaxInvalidCode);

        // Supported SQL functions and operators evaluate accurately.
        SemanticMetricEvaluator.EvaluateArithmeticExpression(
            "CASE WHEN a <> b AND NOT (b <= 0) THEN round(coalesce(null, abs(-a + b)) / nullif(b, 0), 2) ELSE 0 END",
            values).ShouldBe(1m);
    }

    private static async Task<(SemanticMetricQueryService Service, InMemoryGlSqlService SqlService, DbtSemanticManifest Manifest)> ImportAndBuildServiceAsync(string manifestJson)
    {
        var opts = SemanticCatalogTestKit.Mode();
        var catalog = new InMemorySemanticCatalog(opts);
        var (repo, tables) = await CreateMetadataRepoAsync();
        var ingestion = new DbtSemanticManifestIngestionService(catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, repo, gatewayOptions: opts);
        var manifest = await ingestion.ParseAndIngestAsync(manifestJson);

        var sqlService = new InMemoryGlSqlService();
        var pdp = new AllowAllPdp(tables);
        var analyticsOpts = Options.Create(new AnalyticsOptions { MinimumGroupSize = 1 });

        var service = new SemanticMetricQueryService(
            catalogService: catalog,
            aggregationService: new ThrowingAggregationService(),
            metadataRepository: repo,
            pdp: pdp,
            auditWriter: new NoOpAuditWriter(),
            gatewayOptions: opts,
            sqlExecutionService: sqlService,
            analyticsOptions: analyticsOpts);

        return (service, sqlService, manifest);
    }

    private static async Task<(InMemoryTableMetadataRepository Repo, IReadOnlyList<TableMetadata> Tables)> CreateMetadataRepoAsync()
    {
        var glId = Guid.NewGuid();
        var acctId = Guid.NewGuid();
        var plantId = Guid.NewGuid();
        var unrelatedId = Guid.NewGuid();

        var tables = new List<TableMetadata>
        {
            new()
            {
                Identifier = new TableIdentifier("erp", "finance", "gl_entries"),
                Table = new Table { Id = glId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "finance", TableName = "gl_entries", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = glId, ColumnName = "entry_pk", DataType = "int" },
                    new TableColumn { TableId = glId, ColumnName = "acct_fk", DataType = "int" },
                    new TableColumn { TableId = glId, ColumnName = "plant_fk", DataType = "int" },
                    new TableColumn { TableId = glId, ColumnName = "scen_code", DataType = "varchar" },
                    new TableColumn { TableId = glId, ColumnName = "post_dt", DataType = "varchar" },
                    new TableColumn { TableId = glId, ColumnName = "net_amount", DataType = "decimal" }
                ]
            },
            new()
            {
                Identifier = new TableIdentifier("erp", "finance", "accounts"),
                Table = new Table { Id = acctId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "finance", TableName = "accounts", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = acctId, ColumnName = "acct_pk", DataType = "int" },
                    new TableColumn { TableId = acctId, ColumnName = "cat_grp_code", DataType = "varchar" }
                ]
            },
            new()
            {
                Identifier = new TableIdentifier("erp", "finance", "plants"),
                Table = new Table { Id = plantId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "finance", TableName = "plants", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = plantId, ColumnName = "plant_pk", DataType = "int" },
                    new TableColumn { TableId = plantId, ColumnName = "reg_code", DataType = "varchar" },
                    new TableColumn { TableId = plantId, ColumnName = "plant_display_name", DataType = "varchar" }
                ]
            },
            new()
            {
                Identifier = new TableIdentifier("erp", "finance", "unrelated"),
                Table = new Table { Id = unrelatedId, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "finance", TableName = "unrelated", DataSourceType = DataSourceType.Sql, IsActive = true },
                Columns =
                [
                    new TableColumn { TableId = unrelatedId, ColumnName = "other_pk", DataType = "int" },
                    new TableColumn { TableId = unrelatedId, ColumnName = "secret_col", DataType = "varchar" }
                ]
            }
        };

        var repo = new InMemoryTableMetadataRepository();
        foreach (var t in tables)
        {
            await repo.UpsertTableMetadataAsync(t);
        }

        return (repo, tables);
    }

    /// <summary>
    /// Lightweight SQL evaluator over the in-memory GL star schema that verifies joined physical columns and WHERE predicates.
    /// </summary>
    private sealed class InMemoryGlSqlService : IGovernedSqlExecutionService
    {
        public List<string> CapturedSqls { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            CapturedSqls.Add(request.Sql);
            var sql = request.Sql;

            var joined = from g in GlData
                         join a in AccountsData on g.AcctFk equals a.AcctPk
                         join p in PlantsData on g.PlantFk equals p.PlantPk
                         select (Gl: g, Acct: a, Plant: p);

            if (sql.Contains("\"cat_grp_code\" = 'Revenue'", StringComparison.OrdinalIgnoreCase))
            {
                joined = joined.Where(x => x.Acct.CatGrpCode == "Revenue");
            }

            if (sql.Contains("\"post_dt\" >= '2026-01-01'", StringComparison.OrdinalIgnoreCase))
            {
                joined = joined.Where(x => string.CompareOrdinal(x.Gl.PostDt, "2026-01-01") >= 0);
            }

            // A filter on a time dimension at a grain compares the truncated value; a date_trunc the double cannot read fails the test.
            if (sql.Contains("date_trunc", StringComparison.OrdinalIgnoreCase))
            {
                var truncated = Regex.Match(sql, @"date_trunc\(\s*'(?<g>\w+)'\s*,\s*\(?\s*(?:\w+\.)?""post_dt""\s*\)?\s*\)\s*(?<op>>=|<=|=|<|>)\s*'(?<v>[^']+)'", RegexOptions.IgnoreCase);
                truncated.Success.ShouldBeTrue($"unreadable date_trunc filter: {sql}");
                var grain = truncated.Groups["g"].Value.ToLowerInvariant();
                var op = truncated.Groups["op"].Value;
                var bound = truncated.Groups["v"].Value;
                joined = joined.Where(x =>
                {
                    var day = x.Gl.PostDt;
                    var value = grain switch { "month" => day[..7] + "-01", "year" => day[..4] + "-01-01", _ => day };
                    var cmp = string.CompareOrdinal(value, bound);
                    return op switch { ">=" => cmp >= 0, "<=" => cmp <= 0, "=" => cmp == 0, "<" => cmp < 0, _ => cmp > 0 };
                });
            }

            if (sql.Contains("\"scen_code\" = 'actual'", StringComparison.OrdinalIgnoreCase))
            {
                joined = joined.Where(x => x.Gl.ScenCode == "actual");
            }

            if (sql.Contains("\"scen_code\" = 'budget'", StringComparison.OrdinalIgnoreCase))
            {
                joined = joined.Where(x => x.Gl.ScenCode == "budget");
            }

            bool groupByPlant = sql.Contains("AS \"plant_name\"", StringComparison.OrdinalIgnoreCase);
            var measureAliasMatch = Regex.Match(sql, @"SUM\([^)]+\)\s+AS\s+""([^""]+)""", RegexOptions.IgnoreCase);
            var measureAlias = measureAliasMatch.Success ? measureAliasMatch.Groups[1].Value : "gl_amount";

            var outRows = new List<IReadOnlyDictionary<string, object?>>();
            if (groupByPlant)
            {
                foreach (var grp in joined.GroupBy(x => (x.Plant.RegCode, x.Plant.PlantDisplayName)))
                {
                    outRows.Add(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["region"] = grp.Key.RegCode,
                        ["plant_name"] = grp.Key.PlantDisplayName,
                        [measureAlias] = grp.Sum(x => x.Gl.NetAmount),
                        ["__autheris_group_count"] = (long)grp.Count()
                    });
                }
            }
            else
            {
                foreach (var grp in joined.GroupBy(x => x.Plant.RegCode))
                {
                    outRows.Add(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["region"] = grp.Key,
                        [measureAlias] = grp.Sum(x => x.Gl.NetAmount),
                        ["__autheris_group_count"] = (long)grp.Count()
                    });
                }
            }

            var cols = outRows.Count > 0 ? outRows[0].Keys.ToList() : [];
            return Task.FromResult(new GovernedSqlResult(sql, cols, outRows, outRows.Count, 1));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class ThrowingAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new NotSupportedException("Expected joined SQL path for cross-model dimensions.");
    }

    private sealed class AllowAllPdp(IReadOnlyList<TableMetadata> tables) : IAccessDecisionPoint
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _byId = tables.ToDictionary(t => t.Identifier);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var meta = _byId[request.Object.Identifier];
            var cols = meta.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase);
            return ValueTask.FromResult(TableAccessDecision.Allowed(meta.Identifier, cols) with { EvaluatedByPdp = true });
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
