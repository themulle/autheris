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
        var masks = new DictMaskProvider();
        masks.Masks[(Items, "secret")] = new MaskSpec(MaskKind.Redact, new MaskArguments(), System.Collections.Frozen.FrozenDictionary<string, PolicyValue>.Empty);
        var catalog = new InMemoryTableCatalog(new[]
        {
            new TableCatalogEntry(Items, ImmutableArray.Create(
                new CatalogColumn("id", "integer"), new CatalogColumn("qty", "integer"), new CatalogColumn("amount", "DECIMAL(10, 2)"),
                new CatalogColumn("note", "varchar(40)"), new CatalogColumn("secret", "integer"), new CatalogColumn("units", "numeric(20, 0)")), 1)
        }, "dbo");
        return new FastSqlEngine().Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = dialect,
            AllowExperimentalDialect = true,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            EnforcedMaxRows = maxRows,
            Policy = new GovernancePolicy { RowFilters = rowFilters, Masks = masks, Catalog = catalog }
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

    /// <summary>SQL Server averages decimal(p,0) exactly as decimal(38,6); floating point would lose digits.</summary>
    [Theory]
    [InlineData("units", false)]
    [InlineData("units + qty", false)]
    [InlineData("CAST(note AS decimal(30, 0))", false)]
    [InlineData("qty + 1", true)]
    [InlineData("CAST(units AS bigint)", true)]
    [InlineData("length(note)", true)]
    public void SqlServer_AverageOfAWholeNumber_IsWidenedOnlyForMachineIntegers(string operand, bool widened) =>
        Assert.Equal(widened, Compile(TargetSqlDialect.SqlServer, $"SELECT avg({operand}) AS m FROM items").Sql.Contains(" AS float)", StringComparison.Ordinal));

    [Theory]
    [InlineData("count(*) / 2")]
    [InlineData("count(id) / 2")]
    [InlineData("length('abc') / 2")]
    public void Databricks_DivisionOfACountOrLength_IsIntegral(string expr)
    {
        var emitted = Compile(TargetSqlDialect.Databricks, $"SELECT {expr} AS q FROM items").Sql;
        Assert.Contains(" DIV ", emitted, StringComparison.Ordinal);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT avg(secret) AS m FROM items")]
    [InlineData("SELECT avg(note) AS m FROM items")]
    [InlineData("SELECT avg(ghost) AS m FROM items")]
    [InlineData("SELECT avg(qty) FILTER (WHERE secret > 1) AS m FROM items")]
    public void AverageGuards_AnswerTheSameOnSqlServerAsOnPostgreSql(string sql)
    {
        static string? Run(TargetSqlDialect d, string text)
        {
            try { Compile(d, text); return null; }
            catch (Exception ex) { return ex.GetType().Name; }
        }

        Assert.Equal(Run(TargetSqlDialect.PostgreSql, sql), Run(TargetSqlDialect.SqlServer, sql));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_AverageOfAMaskedColumn_IsNeverReadInClear()
    {
        string? emitted = null;
        try { emitted = Compile(TargetSqlDialect.SqlServer, "SELECT avg(secret) AS m FROM items").Sql; } catch (Exception) { }
        if (emitted is not null)
        {
            Assert.DoesNotContain("AVG(CAST([secret]", emitted, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void ProjectedPredicate_BindsTheSameValueInBothCopies(TargetSqlDialect dialect)
    {
        var compiled = Compile(dialect, "SELECT amount > 15 AS f, note = 'abc' AS g FROM items");

        Assert.All(compiled.Parameters, p => Assert.Contains(p.Marker, compiled.Sql, StringComparison.Ordinal));
        Assert.True(compiled.Parameters.Length >= 2);
        Assert.All(compiled.Parameters, p => Assert.Contains(p.Value?.ToString(), new[] { "15", "abc" }));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void NestedProjectedPredicates_GrowLinearly(TargetSqlDialect dialect)
    {
        static string Nested(int depth) => string.Concat(Enumerable.Repeat("NOT (", depth)) + "amount > 15" + new string(')', depth);

        int Length(int depth) => Compile(dialect, $"SELECT {Nested(depth)} AS f FROM items").Sql.Length;
        int baseLength = Length(1);
        int step = Length(11) - Length(10);

        Assert.True(Length(30) <= baseLength + 2 * 30 * step + 50, "the text must grow by a constant per level");
    }
}
