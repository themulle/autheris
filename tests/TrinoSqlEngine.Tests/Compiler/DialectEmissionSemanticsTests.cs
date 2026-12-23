using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>Row cap on DISTINCT and set operations (SQL Server), NULL results of projected predicates, integral averages and counts.</summary>
[Trait("Category", "SqlGate")]
public class DialectEmissionSemanticsTests
{
    private static readonly TableIdentity Items = new("dbo", "items");

    private static CompiledSql Compile(TargetSqlDialect dialect, string sql, long maxRows = 0)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Items);
        var catalog = new InMemoryTableCatalog(new[]
        {
            new TableCatalogEntry(Items, ImmutableArray.Create(
                new CatalogColumn("id", "integer"), new CatalogColumn("qty", "integer"), new CatalogColumn("amount", "DECIMAL(10, 2)")), 1)
        }, "dbo");
        return new FastSqlEngine().Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = dialect,
            AllowExperimentalDialect = true,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            EnforcedMaxRows = maxRows,
            Policy = new GovernancePolicy { RowFilters = rowFilters, Masks = new DictMaskProvider(), Catalog = catalog }
        }, CancellationToken.None);
    }

    [Theory]
    [InlineData("SELECT DISTINCT id FROM items")]
    [InlineData("SELECT id FROM items UNION SELECT qty FROM items")]
    [InlineData("SELECT id FROM items INTERSECT SELECT qty FROM items")]
    public void SqlServer_RowCapOnDistinctOrSetOperation_OrdersByAnOutputPosition(string sql)
    {
        var emitted = Compile(TargetSqlDialect.SqlServer, sql, maxRows: 10).Sql;
        Assert.DoesNotContain("(SELECT NULL)", emitted, StringComparison.Ordinal);
        Assert.Contains("ORDER BY 1 OFFSET 0 ROWS FETCH NEXT", emitted, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_RowCapOnAPlainSelect_KeepsTheConstantOrder() =>
        Assert.Contains("ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT", Compile(TargetSqlDialect.SqlServer, "SELECT id FROM items", maxRows: 10).Sql, StringComparison.Ordinal);

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void ProjectedComparison_KeepsNullAsNull(TargetSqlDialect dialect)
    {
        var emitted = Compile(dialect, "SELECT id, amount > 15 AS flag FROM items").Sql;
        Assert.Matches(@"CASE WHEN .*> .* THEN 1 WHEN NOT \(.*> .*\) THEN 0 END", emitted);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void ProjectedNullTest_StaysTwoValued(TargetSqlDialect dialect)
    {
        var emitted = Compile(dialect, "SELECT id, amount IS NULL AS flag FROM items").Sql;
        Assert.Contains("THEN 1 ELSE 0 END", emitted, StringComparison.Ordinal);
        Assert.DoesNotContain("WHEN NOT", emitted, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_AverageOfAnIntegralColumn_IsComputedAsFloatingPoint() =>
        Assert.Matches(@"AVG\(CAST\(.*qty.* AS float\)\)", Compile(TargetSqlDialect.SqlServer, "SELECT avg(qty) AS m FROM items").Sql);

    [Fact]
    public void SqlServer_AverageOfADecimalColumn_IsUnchanged() =>
        Assert.DoesNotContain("CAST", Compile(TargetSqlDialect.SqlServer, "SELECT avg(amount) AS m FROM items").Sql, StringComparison.Ordinal);

    [Theory]
    [InlineData("count(*) / 2")]
    [InlineData("count(id) / 2")]
    [InlineData("length('abc') / 2")]
    public void Databricks_DivisionOfACountOrLength_IsIntegral(string expr)
    {
        var emitted = Compile(TargetSqlDialect.Databricks, $"SELECT {expr} AS q FROM items").Sql;
        Assert.Contains(" DIV ", emitted, StringComparison.Ordinal);
    }
}
