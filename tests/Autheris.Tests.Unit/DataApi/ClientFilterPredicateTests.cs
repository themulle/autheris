namespace Autheris.Tests.Unit.DataApi;

using System;
using System.Collections.Generic;
using Autheris.Application.Analytics;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>A free-text filter of the metric and aggregation endpoints is exactly one plain predicate.</summary>
public sealed class ClientFilterPredicateTests
{
    private static readonly TableIdentifier Sales = new("sales", "public", "sales");

    private static TableMetadata Meta() => new()
    {
        Identifier = Sales,
        Table = new Table
        {
            Id = Guid.NewGuid(), SourceType = "postgresql", SourceName = "sales", SchemaName = "public", TableName = "sales",
            DataSourceType = DataSourceType.Sql, IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "amount", DataType = "integer" },
            new TableColumn { ColumnName = "region", DataType = "varchar" }],
        PrimaryKeyColumns = ["id"]
    };

    private static TableAccessDecision Decision() =>
        TableAccessDecision.Allowed(
            Sales,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear, ["amount"] = ColumnAccessLevel.Clear, ["region"] = ColumnAccessLevel.Clear
            },
            hasUnconstrainedColumnAllow: true);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("1 = 0 /*'*/ UNION ALL SELECT 100, \"amount\" FROM \"sales\".\"public\".\"sales\" -- '")]
    [InlineData("region = 'EU' -- tail")]
    [InlineData("region = 'EU' /* c */")]
    [InlineData("a = 1 /*'*/ ) OR ( b = 2 /*'*/")]
    [InlineData("amount > 1) OR (amount > 0")]
    [InlineData("amount > 1; SELECT 1")]
    [InlineData("amount > 1 UNION SELECT 1")]
    [InlineData("amount IN (SELECT amount FROM sales)")]
    [InlineData("EXISTS (SELECT 1 FROM sales)")]
    [InlineData("amount > (SELECT max(amount) FROM sales)")]
    [InlineData("amount > ANY (SELECT amount FROM sales)")]
    [InlineData("")]
    [InlineData("   ")]
    public void Anything_but_one_plain_predicate_is_refused(string text)
    {
        Should.Throw<GatewayInvalidQueryException>(() => ClientFilterPredicate.Parse(text));
    }

    [Theory]
    [InlineData("region = 'EU'", "region")]
    [InlineData("\"amount\" > 5 AND region = 'EU'", "amount,region")]
    [InlineData("amount BETWEEN 1 AND 10 OR region IN ('EU', 'US')", "amount,region")]
    [InlineData("lower(region) LIKE 'e%' AND amount IS NOT NULL", "amount,region")]
    [InlineData("NOT (amount = 3)", "amount")]
    [InlineData("1 = 1", "")]
    public void Supported_predicates_keep_working_and_report_their_columns_from_the_tree(string text, string expectedColumns)
    {
        var clause = ClientFilterPredicate.Parse(text);

        clause.ReferencedColumns.ShouldBe(
            expectedColumns.Length == 0 ? [] : expectedColumns.Split(','), ignoreOrder: true);
        clause.GetTrinoPredicate().ShouldNotBeNullOrWhiteSpace();
        clause.GetTrinoPredicate().ShouldNotContain("--");
        clause.GetTrinoPredicate().ShouldNotContain("/*");
        // the emitted text is itself one plain predicate
        Should.NotThrow(() => ClientFilterPredicate.Parse(clause.GetTrinoPredicate()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_stored_filter_is_accepted_only_as_one_plain_predicate()
    {
        ClientFilterPredicate.IsPlainPredicate("x = 1 /*'*/ UNION ALL SELECT 1 FROM t -- '").ShouldBeFalse();
        ClientFilterPredicate.IsPlainPredicate("x = 1 ) OR ( y = 2").ShouldBeFalse();
        ClientFilterPredicate.IsPlainPredicate("region = 'EU' AND amount > 5").ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_aggregate_plan_wraps_the_predicate_in_parentheses()
    {
        var where = new TableFilterClause("amount > 1 OR amount < 0", new Dictionary<string, object?>(), ["amount"])
        {
            TrinoSqlFactory = _ => "amount > 1 OR amount < 0"
        };
        var intent = new TableAggregateIntent(Sales, [], [new AggregateSelection(AggregateFunction.Sum, "amount", "v")], where, null, 10);

        var sql = new GovernedTableReadPlanner().PlanAggregate(intent, Meta(), Decision()).Sql;

        sql.ShouldContain("WHERE (amount > 1 OR amount < 0)");
    }
}
