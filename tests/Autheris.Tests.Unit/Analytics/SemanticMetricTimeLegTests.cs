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

/// <summary>Measures with different time dimensions are planned in separate legs.</summary>
public sealed class SemanticMetricTimeLegTests
{
    private static readonly DbtSemanticModel Orders = SemanticTimeTestModels.Orders;

    private static DbtMetric Simple(string name, string measure) => SemanticTimeTestModels.Simple(name, measure);

    // ---- time dimension per measure

    [Fact]
    public void MetricTime_OfMeasuresWithDifferentTimeDimensions_IsPlannedInSeparateLegs()
    {
        var plan = SemanticMetricUnitPlanner.Plan(
            [Simple("total_revenue", "revenue"), Simple("shipped_total", "shipped_revenue")],
            [Orders],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase),
            splitByTimeDimension: true);

        plan.FilterGroups.Count.ShouldBe(2);
        plan.FilterGroups.Select(g => g.TimeDimension).ShouldBe(["ordered_at", "shipped_at"], ignoreOrder: true);
    }

    [Fact]
    public void MetricTime_WithoutMetricTimeInTheQuery_StaysOneGroup()
    {
        var plan = SemanticMetricUnitPlanner.Plan(
            [Simple("total_revenue", "revenue"), Simple("shipped_total", "shipped_revenue")],
            [Orders],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase));

        plan.FilterGroups.Count.ShouldBe(1);
    }

    [Fact]
    public void MetricTime_OfALeg_BucketsByTheTimeDimensionOfItsMeasures()
    {
        var plan = SemanticMetricUnitPlanner.Plan(
            [Simple("shipped_total", "shipped_revenue"), Simple("total_revenue", "revenue")],
            [Orders],
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase),
            splitByTimeDimension: true);
        var shippedLeg = plan.FilterGroups.Single(g => g.TimeDimension == "shipped_at");
        var join = SemanticEntityJoinPlanner.BuildPlanForFilterGroup(shippedLeg, [], [Orders], plan.AllDependencyMetrics, ["metric_time__month"]);

        var legJoin = SemanticMetricQueryService.ApplyLegTimeDimension(join, "shipped_at");
        var sql = SqlEngineSemanticBackend.BuildJoinedAggregationSql(new SemanticQueryPlan(
            legJoin.AnchorModel,
            legJoin.InvolvedModels,
            new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["orders"] = SemanticTimeTestModels.Table() },
            legJoin.Joins,
            [],
            plan.AllDependencyMetrics,
            legJoin.RequiredMeasures,
            legJoin.DimensionToModel,
            ["metric_time__month"],
            null,
            null,
            null,
            null,
            null,
            null,
            new Dictionary<string, TableAccessDecision>(),
            false,
            "1.12"));

        sql.ShouldContain("DATE_TRUNC('month', m0.\"shipped_at\")");
        sql.ShouldNotContain("ordered_at");
    }
}
