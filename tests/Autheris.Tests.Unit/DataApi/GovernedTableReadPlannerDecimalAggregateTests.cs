namespace Autheris.Tests.Unit.DataApi;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Analytics;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// SUM and AVG of the typed aggregation cast every value to a decimal with spelled-out precision and scale on every source type:
/// the dialect generators read a bare <c>decimal</c> as <c>decimal(38,0)</c>, which would round each value before it is aggregated.
/// </summary>
public sealed class GovernedTableReadPlannerDecimalAggregateTests
{
    private static readonly TableIdentifier Sales = new("sales", "public", "sales");

    private static TableMetadata Meta(string sourceType, string column, string dataType) => new()
    {
        Identifier = Sales,
        Table = new Table
        {
            Id = Guid.NewGuid(), SourceType = sourceType, SourceName = "sales", SchemaName = "public", TableName = "sales",
            DataSourceType = DataSourceType.Sql, IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = column, DataType = dataType }],
        PrimaryKeyColumns = ["id"]
    };

    private static TableAccessDecision Decision(string column) =>
        TableAccessDecision.Allowed(
            Sales,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                [column] = ColumnAccessLevel.Clear
            },
            hasUnconstrainedColumnAllow: true);

    private static string PlanSql(string sourceType, string dataType, AggregateFunction function)
    {
        var intent = new TableAggregateIntent(Sales, [], [new AggregateSelection(function, "amount", "v")], null, null, 10);
        return new GovernedTableReadPlanner().PlanAggregate(intent, Meta(sourceType, "amount", dataType), Decision("amount")).Sql;
    }

    [Theory]
    [InlineData("postgresql", "decimal", AggregateFunction.Sum, "SUM(CAST(\"amount\" AS decimal(38, 10)))")]
    [InlineData("postgresql", "numeric(12,2)", AggregateFunction.Sum, "SUM(CAST(\"amount\" AS decimal(38, 2)))")]
    [InlineData("postgresql", "numeric(12,2)", AggregateFunction.Avg, "AVG(CAST(\"amount\" AS decimal(38, 10)))")]
    [InlineData("postgresql", "integer", AggregateFunction.Sum, "SUM(CAST(\"amount\" AS decimal(38, 0)))")]
    [InlineData("postgresql", "integer", AggregateFunction.Avg, "AVG(CAST(\"amount\" AS decimal(38, 10)))")]
    [InlineData("oracle", "number(12,2)", AggregateFunction.Sum, "SUM(CAST(\"amount\" AS decimal(38, 2)))")]
    [InlineData("oracle", "decimal", AggregateFunction.Avg, "AVG(CAST(\"amount\" AS decimal(38, 10)))")]
    [InlineData("sqlserver", "decimal(12,2)", AggregateFunction.Sum, "SUM(TRY_CAST(\"amount\" AS decimal(38, 2)))")]
    public void SumAndAvg_CastToDecimalWithExplicitPrecisionAndScale(string sourceType, string dataType, AggregateFunction function, string expected)
    {
        var sql = PlanSql(sourceType, dataType, function);

        sql.ShouldContain(expected);
        sql.ShouldNotContain("AS decimal)");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("oracle")]
    public void Sum_OfFloatingColumn_StaysDouble(string sourceType) =>
        PlanSql(sourceType, "double precision", AggregateFunction.Sum).ShouldContain("SUM(CAST(\"amount\" AS double))");
}
