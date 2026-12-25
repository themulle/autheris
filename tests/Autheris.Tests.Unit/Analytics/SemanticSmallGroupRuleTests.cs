namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>The semantic paths apply the same small-group protection as the single-table aggregation.</summary>
[Trait("Category", "Security")]
public sealed class SemanticSmallGroupRuleTests
{
    private static readonly DbtSemanticModel Model = new(
        "hr", "HR", "db.dbo.people", [], [new DbtMeasure("top_salary", "max", "salary", null), new DbtMeasure("headcount", "sum", "one", null)],
        [new DbtDimension("dept", "categorical", null)]);

    private static SemanticQueryPlan Plan(params string[] measures) => new(
        Model,
        [Model],
        new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
        {
            ["hr"] = new() { Identifier = new TableIdentifier("db", "dbo", "people"), Table = new Table { SchemaName = "dbo", TableName = "people" } },
        },
        [],
        [],
        new Dictionary<string, DbtMetric>(),
        measures.ToDictionary(m => m, m => new ResolvedSemanticMeasure(Model, Model.Measures.Single(x => x.Name == m)), StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, string>(),
        ["dept"],
        null,
        null,
        null,
        null,
        null,
        null,
        new Dictionary<string, TableAccessDecision>(),
        false,
        "1");

    private static string? Column(DbtMeasure measure, AggregateFunction function, TableMetadata table) => measure.Expr;

    private static AggregateFunction Parse(string? name) => Enum.Parse<AggregateFunction>(name == "max" ? "Max" : "Sum");

    [Fact]
    public void ExtremeOfNonGroupColumn_IsRefusedForSuppress_AndPassesWithoutMinimum()
    {
        var plan = Plan("top_salary");

        Should.Throw<ArgumentException>(() => SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, 5, SmallGroupStrategy.Suppress, Column, Parse));
        Should.NotThrow(() => SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, 1, SmallGroupStrategy.Suppress, Column, Parse));
        Should.NotThrow(() => SemanticGroupSizePolicy.EnforceExtremeAggregateRule(Plan("headcount"), 5, SmallGroupStrategy.Suppress, Column, Parse));
    }

    /// <summary>A grain publishes the bucket, so a negated filter may name the grouped grain but not the date behind it.</summary>
    [Theory]
    [InlineData("hired__year", "hired__year <> '2020-01-01'", "date", false)]
    [InlineData("hired__year", "hired <> '2020-03-04'", "date", true)]
    [InlineData("hired__year", "hired_at <> '2020-03-04'", "date", true)]
    [InlineData("hired__day", "hired <> '2020-03-04'", "date", false)]
    [InlineData("hired__day", "hired <> '2020-03-04'", "timestamp", true)]
    [InlineData("hired__year", "hired >= '2020-01-01' AND hired < '2021-01-01'", "date", false)]
    [InlineData("dept", "dept <> 'x'", "date", false)]
    public void A_negated_filter_on_a_bucketed_time_dimension_follows_what_the_bucket_publishes(string groupBy, string predicate, string dataType, bool refused)
    {
        var model = Model with { Dimensions = [.. Model.Dimensions, new DbtDimension("hired", "time", null, Expr: "hired_at")] };
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("db", "dbo", "people"),
            Table = new Table { SchemaName = "dbo", TableName = "people" },
            Columns = [new TableColumn { ColumnName = "dept", DataType = "varchar" }, new TableColumn { ColumnName = "hired_at", DataType = dataType }]
        };
        var plan = Plan("headcount") with
        {
            AnchorModel = model,
            InvolvedModels = [model],
            ResolvedTables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["hr"] = table },
            GroupByDimensions = [groupBy],
            Where = new Autheris.Application.Common.Interfaces.TableFilterClause(predicate, new Dictionary<string, object?>(), [])
        };

        var act = () => SemanticGroupSizePolicy.EnforceNegatedFilterGuard(plan, 5, restrictNegatedFilters: true);

        if (refused)
        {
            Should.Throw<AggregationFilterRejectedException>(act);
        }
        else
        {
            Should.NotThrow(act);
        }
    }

    [Fact]
    public void SmallGroup_SuppressesAComplementaryGroup_SoSubtractionDoesNotIsolateIt()
    {
        var groups = new[] { ("a", 10L), ("b", 7L), ("c", 1L) };

        var (kept, suppressed) = SemanticGroupSizePolicy.SplitSmallGroups(groups, g => g.Item2 < 5, g => g.Item2, grouped: true);

        kept.Select(g => g.Item1).ShouldBe(["a"]);
        suppressed.Select(g => g.Item1).OrderBy(x => x).ShouldBe(["b", "c"]);
    }

    [Fact]
    public void SmallGroup_WithOneSurvivor_SuppressesEverything()
    {
        var (kept, suppressed) = SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("c", 1L) }, g => g.Item2 < 5, g => g.Item2, grouped: true);

        kept.ShouldBeEmpty();
        suppressed.Count.ShouldBe(2);
    }

    [Fact]
    public void WithoutSmallGroups_NothingIsSuppressed_AndUngroupedKeepsSurvivors()
    {
        SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("b", 7L) }, g => false, g => g.Item2, grouped: true).Suppressed.ShouldBeEmpty();
        SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("c", 1L) }, g => g.Item2 < 5, g => g.Item2, grouped: false).Kept.Count.ShouldBe(1);
    }
}
