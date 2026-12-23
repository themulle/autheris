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

/// <summary>Time conditions stay in the SQL unless a cumulative or offset metric needs them later.</summary>
public sealed class SemanticTimeConditionTests
{
    private static readonly DbtSemanticModel Orders = SemanticTimeTestModels.Orders;

    private static DbtMetric Simple(string name, string measure) => SemanticTimeTestModels.Simple(name, measure);

    private static DbtMetric Cumulative(string name, string measure, string? window = null, string? grainToDate = null) => SemanticTimeTestModels.Cumulative(name, measure, window, grainToDate);

    private static SemanticMetricEvaluationPlan PlanFor(params DbtMetric[] metrics) => SemanticTimeTestModels.PlanFor(metrics);

    private static (TableFilterClause? Execution, TrinoSqlEngine.Ast.Nodes.Expression? Post) Partition(
        string predicate,
        SemanticMetricEvaluationPlan plan,
        params string[] groupBy) =>
        SemanticTimeConditionRules.PartitionWhereForTimeWindowedEvaluation(
            ClientFilterPredicate.Parse(predicate),
            plan,
            groupBy,
            [Orders],
            new Dictionary<string, TableMetadata>(),
            new Dictionary<string, TableAccessDecision>(),
            timeGranularity: null);

    // ---- time conditions

    [Fact]
    public void TimeCondition_WithoutCumulativeOrOffsetMetric_StaysInTheSql()
    {
        var plan = PlanFor(Simple("total_revenue", "revenue"));

        var (execution, post) = Partition("metric_time__day <= '2026-03-15'", plan, "metric_time__month");

        post.ShouldBeNull();
        execution.ShouldNotBeNull();
        execution!.SqlPredicate.ShouldContain("metric_time__day");
    }

    [Fact]
    public void TimeCondition_OnAnotherColumnToo_StaysInTheSqlWithoutCumulativeMetric()
    {
        var plan = PlanFor(Simple("total_revenue", "revenue"));

        var (execution, post) = Partition("region = 'EU' OR metric_time__month >= '2026-03-01'", plan, "metric_time__month");

        post.ShouldBeNull();
        execution!.SqlPredicate.ShouldContain("region");
    }

    [Fact]
    public void TimeCondition_AtACoarserGrainOfTheGroupedDimension_IsAppliedToTheGroupsForCumulativeMetrics()
    {
        var plan = PlanFor(Cumulative("running_revenue", "revenue"));

        var (execution, post) = Partition("metric_time__year >= '2026-01-01'", plan, "metric_time__month");

        post.ShouldNotBeNull();
        execution.ShouldBeNull();
    }

    [Theory]
    [InlineData("metric_time__day <= '2026-03-15'", "metric_time__month")]
    [InlineData("shipped_at__month >= '2026-03-01'", "ordered_at__month")]
    [InlineData("region = 'EU' OR metric_time__month >= '2026-03-01'", "metric_time__month")]
    [InlineData("date_trunc('month', metric_time) >= DATE '2026-03-01'", "metric_time__month")]
    [InlineData("metric_time >= '2026-03-15'", "metric_time__month")]
    public void TimeCondition_ThatIsNotConstantPerGroup_IsRefusedForCumulativeMetrics(string predicate, string groupBy)
    {
        var plan = PlanFor(Cumulative("running_revenue", "revenue"));

        Should.Throw<ArgumentException>(() => Partition(predicate, plan, groupBy));
    }
}
