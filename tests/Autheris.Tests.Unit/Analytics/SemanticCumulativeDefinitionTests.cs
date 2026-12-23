namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Dbt;
using Shouldly;
using Xunit;

/// <summary>Cumulative definitions the evaluator cannot compute correctly are refused.</summary>
public sealed class SemanticCumulativeDefinitionTests
{
    private static readonly DbtSemanticModel Orders = SemanticTimeTestModels.Orders;

    private static DbtMetric Cumulative(string name, string measure, string? window = null, string? grainToDate = null) => SemanticTimeTestModels.Cumulative(name, measure, window, grainToDate);

    private static SemanticMetricEvaluationPlan PlanFor(params DbtMetric[] metrics) => SemanticTimeTestModels.PlanFor(metrics);

    // ---- cumulative definitions

    [Theory]
    [InlineData("active_users")]
    public void CumulativeMetric_OverANonAdditiveMeasure_IsRefusedAtPlanning(string measure)
    {
        var plan = PlanFor(Cumulative("running_users", measure));

        Should.Throw<ArgumentException>(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["metric_time__day"], [Orders], null));
    }

    [Fact]
    public void CumulativeMetric_WithAWindowShorterThanTheGrain_IsRefused()
    {
        var plan = PlanFor(Cumulative("seven_day", "revenue", window: "7 days"));

        Should.Throw<ArgumentException>(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["metric_time__month"], [Orders], null));
        Should.NotThrow(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["metric_time__day"], [Orders], null));
    }

    [Fact]
    public void CumulativeMetric_WithAWindowAndNoTimeDimension_IsRefused()
    {
        var plan = PlanFor(Cumulative("seven_day", "revenue", window: "7 days"));

        Should.Throw<ArgumentException>(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["region"], [Orders], null));
    }

    [Fact]
    public void CumulativeMetric_WithGrainToDateCoarserThanTheGroupGrainButNotWhole_IsRefused()
    {
        var plan = PlanFor(Cumulative("week_to_date", "revenue", grainToDate: "week"));

        Should.Throw<ArgumentException>(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["metric_time__month"], [Orders], null));
        Should.NotThrow(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["metric_time__day"], [Orders], null));
    }

    [Fact]
    public void CumulativeMetric_WithoutWindow_AndNoTimeDimension_StaysAllowed()
    {
        var plan = PlanFor(Cumulative("running_revenue", "revenue"));

        Should.NotThrow(() =>
            SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(plan, ["region"], [Orders], null));
    }

    [Fact]
    public async Task Import_RefusesACumulativeMetricOverANonAdditiveMeasure()
    {
        const string json = """
        {
          "version": "1.12.6",
          "semantic_models": [
            {
              "name": "orders",
              "description": "Orders",
              "node_relation": { "relation_name": "erp.analytics.orders" },
              "entities": [{ "name": "order_id", "type": "primary" }],
              "measures": [{ "name": "users", "agg": "count_distinct", "expr": "user_id" }, { "name": "rev", "agg": "sum", "expr": "amount" }],
              "dimensions": [{ "name": "order_dt", "type": "time", "type_params": { "time_granularity": "day" } }]
            }
          ],
          "metrics": [
            { "name": "running_users", "type": "cumulative", "type_params": { "measure": "users", "cumulative_type_params": { "window": "28 days" } } },
            { "name": "running_rev", "type": "cumulative", "type_params": { "measure": "rev", "cumulative_type_params": { "window": "28 days" } } }
          ]
        }
        """;
        var opts = SemanticCatalogTestKit.Mode();
        var catalog = new InMemorySemanticCatalog(opts);
        var ingestion = new DbtSemanticManifestIngestionService(catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, gatewayOptions: opts);

        var ex = await Should.ThrowAsync<SemanticManifestInvalidException>(() => ingestion.ParseAndIngestAsync(json));

        ex.ErrorCodes.ShouldContain("CUMULATIVE_NON_ADDITIVE");
        ex.MetricDiagnostics.Single(d => d.SafeMetricName == "running_users").ErrorCodes.ShouldContain("CUMULATIVE_NON_ADDITIVE");
        ex.MetricDiagnostics.Any(d => d.SafeMetricName == "running_rev").ShouldBeFalse();
    }
}
