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

    private static IReadOnlyDictionary<string, object?> Key((string Name, long Count) group) => new Dictionary<string, object?> { ["name"] = group.Name };

    /// <summary>
    /// MIN, MAX and COUNT DISTINCT of a column pass only when every group shows its exact value. The grain that hides it can come from the name,
    /// the request or the model, and a dimension that is only named like the column does not show it.
    /// </summary>
    [Theory]
    [InlineData("birth", null, null, "birth", "date", false)]
    [InlineData("birth", "year", null, "birth", "date", true)]
    [InlineData("birth", null, "month", "birth", "date", true)]
    [InlineData("birth__year", null, null, "birth", "date", true)]
    [InlineData("birth", "day", null, "birth", "date", false)]
    [InlineData("birth", "day", null, "birth", "timestamp", true)]
    [InlineData("born", null, null, "birth", "date", false)]
    [InlineData("born", "year", null, "birth", "date", true)]
    [InlineData("birth", null, null, "date_trunc('year', birth)", "date", true)]
    public void AnExtremeOfATimeColumn_FollowsWhatTheGroupsPublish(string groupBy, string? requestGrain, string? modelGrain, string expression, string dataType, bool refused)
    {
        var model = Model with
        {
            Measures = [new DbtMeasure("oldest", "max", "birth", null)],
            Dimensions = [new DbtDimension(groupBy.Split("__")[0], "time", null, Expr: expression, TimeGranularity: modelGrain)]
        };
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("db", "dbo", "people"),
            Table = new Table { SchemaName = "dbo", TableName = "people" },
            Columns = [new TableColumn { ColumnName = "birth", DataType = dataType }]
        };
        var plan = Plan("top_salary") with
        {
            AnchorModel = model,
            InvolvedModels = [model],
            ResolvedTables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["hr"] = table },
            RequiredMeasures = new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase) { ["oldest"] = new(model, model.Measures[0]) },
            GroupByDimensions = [groupBy],
            TimeGranularity = requestGrain
        };

        var act = () => SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, 5, SmallGroupStrategy.Suppress, Column, Parse);

        if (refused)
        {
            Should.Throw<ArgumentException>(act);
        }
        else
        {
            Should.NotThrow(act);
        }
    }

    /// <summary>A grouped column of a joined model says nothing about the column with the same name behind the measure.</summary>
    [Theory]
    [InlineData("hr", false)]
    [InlineData("offices", true)]
    public void AnExtreme_IsNotReleasedByAColumnOfAnotherModel(string ownerOfTheDimension, bool refused)
    {
        var model = Model with { Measures = [new DbtMeasure("latest", "max", "opened", null)], Dimensions = [new DbtDimension("opened", "categorical", null)] };
        var offices = new DbtSemanticModel("offices", "Offices", "db.dbo.offices", [], [], [new DbtDimension("opened", "categorical", null)]);
        var plan = Plan("top_salary") with
        {
            AnchorModel = model,
            InvolvedModels = [model, offices],
            RequiredMeasures = new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase) { ["latest"] = new(model, model.Measures[0]) },
            DimensionToModel = new Dictionary<string, string> { ["opened"] = ownerOfTheDimension },
            GroupByDimensions = ["opened"]
        };

        var act = () => SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, 5, SmallGroupStrategy.Suppress, Column, Parse);

        if (refused)
        {
            Should.Throw<ArgumentException>(act);
        }
        else
        {
            Should.NotThrow(act);
        }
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

        var (kept, suppressed) = SemanticGroupSizePolicy.SplitSmallGroups(groups, g => g.Item2 < 5, g => g.Item2, Key, grouped: true);

        kept.Select(g => g.Item1).ShouldBe(["a"]);
        suppressed.Select(g => g.Item1).OrderBy(x => x).ShouldBe(["b", "c"]);
    }

    /// <summary>Two requests that differ in their order must not each show the group the other one withholds.</summary>
    [Fact]
    public void AComplementaryGroupAmongEqualSizes_DoesNotDependOnTheOrderOfTheRows()
    {
        (string, long)[] groups = [("CH", 1L), ("EU", 40L), ("FR", 30L), ("US", 30L)];

        foreach (var rows in new[] { groups, [.. groups.Reverse()], [groups[3], groups[0], groups[2], groups[1]] })
        {
            SemanticGroupSizePolicy.SplitSmallGroups(rows, g => g.Item2 < 5, g => g.Item2, Key, grouped: true).Kept
                .Select(g => g.Item1).Order().ShouldBe(["EU", "US"]);
        }
    }

    /// <summary>Neither the order nor the names of the dimensions of a request change which of two equal groups is withheld.</summary>
    [Fact]
    public void AComplementaryGroupAmongEqualSizes_DoesNotDependOnTheOrderOfTheDimensions()
    {
        (object? Region, object? Year, long Count)[] groups = [("CH", 2020, 1L), ("EU", null, 30L), ("EU", new DateTime(2021, 1, 1), 30L), ("US", 2020, 30L)];
        List<object?> KeptOf(Func<(object? Region, object? Year, long Count), IReadOnlyDictionary<string, object?>> key) =>
            [.. SemanticGroupSizePolicy.SplitSmallGroups(groups, g => g.Count < 5, g => g.Count, key, grouped: true).Kept.Select(g => (object?)(g.Region, g.Year))];

        KeptOf(g => new Dictionary<string, object?> { ["customer__region"] = g.Region, ["year"] = g.Year })
            .ShouldBe(KeptOf(g => new Dictionary<string, object?> { ["a_year"] = g.Year, ["region"] = g.Region }));
    }

    /// <summary>The sources return a month as a date, a timestamp or a text; the same group is withheld for each of them.</summary>
    [Fact]
    public void AComplementaryGroupAmongEqualSizes_DoesNotDependOnTheTypeOfADate()
    {
        static string KeptMonth(Func<DateOnly, object> value)
        {
            (DateOnly Month, long Count)[] groups = [(new(2026, 1, 1), 30L), (new(2025, 12, 1), 30L), (new(2025, 11, 1), 1L)];
            return SemanticGroupSizePolicy.SplitSmallGroups(
                groups, g => g.Count < 5, g => g.Count, g => new Dictionary<string, object?> { ["month"] = value(g.Month) }, grouped: true).Kept.ShouldHaveSingleItem().Month.ToString("O");
        }

        KeptMonth(d => d).ShouldBe("2026-01-01");
        KeptMonth(d => d.ToDateTime(TimeOnly.MinValue)).ShouldBe("2026-01-01");
        KeptMonth(d => d.ToString("O")).ShouldBe("2026-01-01");
    }

    [Fact]
    public void SmallGroup_WithOneSurvivor_SuppressesEverything()
    {
        var (kept, suppressed) = SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("c", 1L) }, g => g.Item2 < 5, g => g.Item2, Key, grouped: true);

        kept.ShouldBeEmpty();
        suppressed.Count.ShouldBe(2);
    }

    [Fact]
    public void WithoutSmallGroups_NothingIsSuppressed_AndUngroupedKeepsSurvivors()
    {
        SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("b", 7L) }, g => false, g => g.Item2, Key, grouped: true).Suppressed.ShouldBeEmpty();
        SemanticGroupSizePolicy.SplitSmallGroups(new[] { ("a", 10L), ("c", 1L) }, g => g.Item2 < 5, g => g.Item2, Key, grouped: false).Kept.Count.ShouldBe(1);
    }
}
