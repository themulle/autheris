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
