namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>Issue #2022: the statement set the integration tests run on the databases compiles for every dialect, for both callers.</summary>
public sealed class MaskedAggregateStatementSetTests
{
    public static TheoryData<TargetSqlDialect> Dialects() => [.. Enum.GetValues<TargetSqlDialect>().Where(d => d != TargetSqlDialect.Ansi)];

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void EveryStatement_CompilesForBothCallers_AndFlagsExactlyTheMaskedItems(TargetSqlDialect dialect)
    {
        var problems = new List<string>();
        foreach (var sql in new[] { MaskedAggregateStatementSet.Filled, MaskedAggregateStatementSet.Empty }.SelectMany(MaskedAggregateStatementSet.Statements))
        {
            try
            {
                var clear = Compile(dialect, restricted: false, sql);
                var restricted = Compile(dialect, restricted: true, sql);
                if (clear.OutputColumnMasks.Contains(true)) problems.Add($"clear caller has a masked column: {sql}");
                if (clear.OutputColumnMasks.Length != restricted.OutputColumnMasks.Length) problems.Add($"another number of columns: {sql}");
                if (!restricted.OutputColumnMasks.Contains(true)) problems.Add($"restricted caller has no masked column: {sql}");
                if (!restricted.Sql.Contains("NULL AS ", StringComparison.OrdinalIgnoreCase)) problems.Add($"no typed NULL: {restricted.Sql}");
            }
            catch (Exception ex)
            {
                problems.Add($"{ex.GetType().Name}: {ex.Message} in {sql}");
            }
        }

        problems.ShouldBeEmpty();
    }

    /// <summary>The order may name the alias of a clear item, and never the one of a replaced item.</summary>
    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void OrderBy_AcceptsTheAliasOfAClearItem_AndRefusesTheOneOfAReplacedItem(TargetSqlDialect dialect)
    {
        const string sql = "SELECT region, COUNT(*) AS items, SUM(amount) AS total FROM mask_sales GROUP BY region ORDER BY ";

        Compile(dialect, restricted: true, sql + "items").OutputColumnMasks.ShouldBe([false, false, true]);
        Should.Throw<System.Security.SecurityException>(() => Compile(dialect, restricted: true, sql + "total"));
        Compile(dialect, restricted: false, sql + "total").OutputColumnMasks.ShouldBe([false, false, false]);
    }

    private static CompiledSql Compile(TargetSqlDialect dialect, bool restricted, string sql) =>
        MaskedAggregateStatementSet.Compile(dialect, "app", dialect == TargetSqlDialect.Databricks ? "main" : null, restricted, sql);
}
