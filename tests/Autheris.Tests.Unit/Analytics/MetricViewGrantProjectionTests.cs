using Autheris.Application.Analytics;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Analytics;

/// <summary>The grants of the source tables are projected onto a metric view as alternatives, like the SQL engine combines them.</summary>
public sealed class MetricViewGrantProjectionTests
{
    private static readonly TableMetadata View = new()
    {
        Identifier = new TableIdentifier("dbx", "analytics", "orders_mv"),
        Table = new Table { Id = Guid.NewGuid(), SourceName = "dbx", SchemaName = "analytics", TableName = "orders_mv", ObjectKind = DiscoveryObjectKind.MetricView }
    };

    private static Consent Grant(string? region) => new()
    {
        Id = Guid.NewGuid(),
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-USER"),
        RowFilters = region is null
            ? []
            : [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueJson = $"[\"{region}\"]" }]
    };

    private static readonly IReadOnlyList<ConsentColumnRule> Columns =
        [new ConsentColumnRule { ColumnName = "revenue", AccessLevel = ColumnAccessLevel.Clear }];

    [Fact]
    public void TwoFilteredGrants_StayTwoAlternativeGrants()
    {
        var projected = SemanticMetricQueryService.ProjectSourceGrantsOntoMetricView([Grant("EU"), Grant("US")], View, Columns);

        projected.Count.ShouldBe(2);
        projected.ShouldAllBe(g => g.RowFilters.Count == 1 && g.TableIdentifier == View.Identifier && g.ColumnRules.Count == 1);
        projected.Select(g => g.RowFilters.Single().ValueJson).ShouldBe(["[\"EU\"]", "[\"US\"]"]);
    }

    [Fact]
    public void AnUnfilteredGrant_MakesTheViewGrantUnfiltered()
    {
        var projected = SemanticMetricQueryService.ProjectSourceGrantsOntoMetricView([Grant("EU"), Grant(null)], View, Columns);

        projected.Count.ShouldBe(1);
        projected[0].RowFilters.ShouldBeEmpty();
    }

    [Fact]
    public void OneFilteredGrant_KeepsItsFilters()
    {
        var projected = SemanticMetricQueryService.ProjectSourceGrantsOntoMetricView([Grant("EU")], View, Columns);

        projected.Count.ShouldBe(1);
        projected[0].RowFilters.Count.ShouldBe(1);
    }
}
