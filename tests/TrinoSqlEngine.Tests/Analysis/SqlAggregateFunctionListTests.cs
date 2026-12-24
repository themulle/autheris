using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Functions;
using Xunit;

namespace TrinoSqlEngine.Tests;

/// <summary>
/// The mask guards and the analyzer decide by <see cref="SqlAggregateFunctions.Names"/> what an aggregate is. Every aggregate a dialect
/// allowlist permits must be in that list, otherwise the call is judged like a scalar function.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed class SqlAggregateFunctionListTests
{
    /// <summary>Permitted names without a catalog entry of their own, with the kind they have.</summary>
    private static readonly Dictionary<string, bool> UndocumentedIsAggregate = new(StringComparer.OrdinalIgnoreCase)
    {
        ["approx_distinct"] = true,
        ["arbitrary"] = true,
        ["current_time"] = false,
        ["localtime"] = false,
        // MEASURE evaluates a metric of a metric view; metric views have their own guard, which refuses every masked column.
        ["measure"] = false,
    };

    [Theory]
    [InlineData(TargetSqlDialect.Ansi)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.Databricks)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void EveryPermittedAggregate_IsInTheSharedList(TargetSqlDialect dialect)
    {
        var permitted = SqlFunctionAllowlists.CompilerNames(dialect).Concat(SqlFunctionAllowlists.GetDefault(dialect)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var unknown = permitted.Where(n => !SqlFunctionCatalog.Functions.ContainsKey(n) && !UndocumentedIsAggregate.ContainsKey(n)).Order(StringComparer.Ordinal).ToList();
        Assert.True(unknown.Count == 0, "Permitted functions of unknown kind (document them or add them above): " + string.Join(", ", unknown));

        var missing = permitted
            .Where(n => SqlFunctionCatalog.Functions.TryGetValue(n, out var entry) ? entry.Kind == SqlFunctionKind.Aggregate : UndocumentedIsAggregate[n])
            .Where(n => !SqlAggregateFunctions.Names.Contains(n)).Order(StringComparer.Ordinal).ToList();
        Assert.True(missing.Count == 0, "Permitted aggregates missing in SqlAggregateFunctions.Names: " + string.Join(", ", missing));
    }
}
