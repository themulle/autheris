using System.Collections.Immutable;
using DuckDB.NET.Data;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;

namespace TrinoSqlEngine.Tests.DialectSemantics;

/// <summary>
/// #1839: the same statement answers the same value on every engine: DuckDB integer division and zero divisors, the precision of a
/// bare <c>decimal</c> cast, and SQL Server <c>||</c> on non-text operands.
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class CrossDialectArithmeticParityTests
{
    private static readonly TableIdentity Items = new("dbo", "Items");

    private readonly FastSqlEngine _engine = new();

    private static InMemoryTableCatalog Catalog() =>
        new(new[]
        {
            new TableCatalogEntry(Items, ImmutableArray.Create(
                new CatalogColumn("TenantId", "varchar(64)"),
                new CatalogColumn("qty", "INTEGER"),
                new CatalogColumn("zero", "INTEGER"),
                new CatalogColumn("price", "DECIMAL(10, 2)"),
                new CatalogColumn("label", "varchar(20)")),
                null, 1)
        }, "dbo");

    private CompiledSql Compile(TargetSqlDialect dialect, string sql) =>
        _engine.Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            Policy = new GovernancePolicy
            {
                RowFilters = new DictPolicyProvider { NoPolicy = { Items } },
                Masks = new DictMaskProvider(),
                Catalog = Catalog(),
                Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
            }
        }, CancellationToken.None);

    private static DuckDBConnection OpenDuckDb()
    {
        var connection = new DuckDBConnection("Data Source=:memory:");
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            CREATE SCHEMA dbo;
            CREATE TABLE dbo."items" ("tenantid" VARCHAR, "qty" INTEGER, "zero" INTEGER, "price" DECIMAL(10, 2), "label" VARCHAR);
            INSERT INTO dbo."items" VALUES ('acme', 7, 0, 2.50, 'a'), ('acme', -7, 0, -2.50, 'b');
            """;
        cmd.ExecuteNonQuery();
        return connection;
    }

    private List<object?> RunDuckDb(string sql)
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, sql);
        using var conn = OpenDuckDb();
        using var cmd = conn.CreateCommand();
        CompiledSqlBinders.For(TargetSqlDialect.DuckDb).Bind(cmd, compiled, new Dictionary<string, object?>());
        using var reader = cmd.ExecuteReader();
        var values = new List<object?>();
        while (reader.Read())
        {
            values.Add(reader.IsDBNull(0) ? null : reader.GetValue(0));
        }

        return values;
    }

    // ---- DuckDB integer division ----

    [Fact]
    public void DuckDb_IntegralDivision_EmitsFloorDivisionOperator()
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, "SELECT qty / 2 AS q FROM items");
        Assert.Contains("\"qty\" // $", compiled.Sql, StringComparison.Ordinal);
    }

    [Fact]
    public void DuckDb_DecimalDivision_KeepsSlash()
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, "SELECT price / 2 AS q FROM items");
        Assert.DoesNotContain("//", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("\"price\" / $", compiled.Sql, StringComparison.Ordinal);
    }

    [Fact]
    public void LiveDuckDb_IntegerColumnDividedByLiteral_TruncatesTowardZero_LikeTrino()
    {
        var values = RunDuckDb("SELECT qty / 2 AS q FROM items ORDER BY qty DESC");
        Assert.Equal([3L, -3L], values.Select(v => Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture)));
    }

    [Theory]
    [InlineData("7 / 2", 3L)]
    [InlineData("(-7) / 2", -3L)]
    [InlineData("-7 / 2", -3L)]
    [InlineData("-7 % 2", -1L)]
    public void LiveDuckDb_IntegerLiteralDivision_MatchesTrino(string expression, long expected)
    {
        var values = RunDuckDb($"SELECT {expression} AS q FROM items WHERE qty = 7");
        Assert.Equal(expected, Convert.ToInt64(Assert.Single(values), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void LiveDuckDb_ResidualIntegerDivisionPredicate_SelectsTheSameRowsAsTrino()
    {
        // 7 / 10 = 0 under integer division; float division (0.7) would select no row.
        var values = RunDuckDb("SELECT qty FROM items WHERE qty / 10 = 0 ORDER BY qty");
        Assert.Equal(2, values.Count);
    }

    // ---- DuckDB division by zero ----

    [Theory]
    [InlineData("qty / zero")]
    [InlineData("qty % zero")]
    [InlineData("qty / 0")]
    [InlineData("price / zero")]
    [InlineData("qty / (zero * 1)")]
    [InlineData("qty / (qty / (zero + 1) - 7)")]
    [Trait("Category", "Security")]
    public void LiveDuckDb_ZeroDivisor_Fails_InsteadOfAnsweringNull(string expression)
    {
        var ex = Assert.ThrowsAny<DuckDBException>(() => RunDuckDb($"SELECT {expression} AS q FROM items WHERE qty = 7"));
        Assert.Contains("Division by zero", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("qty / (zero + 2)", 3L)]
    [InlineData("qty / (qty - 5)", 3L)]
    [InlineData("qty % (zero + 4)", 3L)]
    public void LiveDuckDb_NonZeroComputedDivisor_Divides(string expression, long expected)
    {
        var values = RunDuckDb($"SELECT {expression} AS q FROM items WHERE qty = 7");
        Assert.Equal(expected, Convert.ToInt64(Assert.Single(values), System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void LiveDuckDb_AggregateDivisor_IsGuardedOnce()
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, "SELECT SUM(qty) / COUNT(*) AS q FROM items");
        Assert.Equal(1, CountOccurrences(compiled.Sql, "count(*)", StringComparison.OrdinalIgnoreCase));
        Assert.Single(RunDuckDb("SELECT SUM(qty) / COUNT(*) AS q FROM items"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DuckDb_NestedComputedDivisors_EmitEachOperandOnce_SoTheTextGrowsLinearly()
    {
        static string Nested(int depth)
        {
            string expr = "zero";
            for (int i = 0; i < depth; i++) expr = $"qty / ({expr} + 1)";
            return $"SELECT {expr} AS q FROM items";
        }

        int l5 = Compile(TargetSqlDialect.DuckDb, Nested(5)).Sql.Length;
        int l10 = Compile(TargetSqlDialect.DuckDb, Nested(10)).Sql.Length;
        int l20 = Compile(TargetSqlDialect.DuckDb, Nested(20)).Sql.Length;

        Assert.True(l20 - l10 <= 3 * (l10 - l5), $"lengths {l5}, {l10}, {l20}");
    }

    [Fact]
    public void DuckDb_NonZeroLiteralDivisor_IsNotGuarded()
    {
        var compiled = Compile(TargetSqlDialect.DuckDb, "SELECT price / 2 AS q, qty / -3 AS r FROM items");
        Assert.DoesNotContain("error(", compiled.Sql, StringComparison.Ordinal);
    }

    // ---- CAST(x AS decimal) without precision ----

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(38,0)")]
    [InlineData(TargetSqlDialect.DuckDb, "decimal(38,0)")]
    [InlineData(TargetSqlDialect.SqlServer, "decimal(38,0)")]
    [InlineData(TargetSqlDialect.Oracle, "NUMBER(38,0)")]
    [InlineData(TargetSqlDialect.Databricks, "DECIMAL(38,0)")]
    public void BareDecimalCast_SpellsOutTheTrinoDefaultPrecision(TargetSqlDialect dialect, string expected)
    {
        Assert.Contains($"AS {expected})", Compile(dialect, "SELECT CAST(price AS decimal) AS d FROM items").Sql, StringComparison.Ordinal);
        Assert.Contains($"AS {expected})", Compile(dialect, "SELECT CAST(price AS NUMERIC) AS d FROM items").Sql.Replace("numeric", "decimal", StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(10,2)")]
    [InlineData(TargetSqlDialect.SqlServer, "decimal(10,2)")]
    [InlineData(TargetSqlDialect.Oracle, "NUMBER(10,2)")]
    public void DecimalCastWithPrecision_IsKept(TargetSqlDialect dialect, string expected) =>
        Assert.Contains($"AS {expected})", Compile(dialect, "SELECT CAST(price AS decimal(10, 2)) AS d FROM items").Sql.Replace(", ", ",", StringComparison.Ordinal), StringComparison.Ordinal);

    [Fact]
    public void LiveDuckDb_BareDecimalCast_RoundsToScaleZero_LikeTrino()
    {
        var values = RunDuckDb("SELECT CAST(price AS decimal) AS d FROM items ORDER BY qty DESC");
        Assert.Equal([3m, -3m], values.Select(v => Convert.ToDecimal(v, System.Globalization.CultureInfo.InvariantCulture)));
    }

    // ---- SQL Server || ----

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_ConcatOfNumbers_ConvertsEachOperandToText_NeverAdds()
    {
        var sql = Compile(TargetSqlDialect.SqlServer, "SELECT qty || zero AS c FROM items").Sql;
        Assert.Contains("CAST([qty] AS nvarchar(max)) + CAST([zero] AS nvarchar(max))", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_ConcatOfLiteralAndNumber_ConvertsOnlyTheNumber()
    {
        var sql = Compile(TargetSqlDialect.SqlServer, "SELECT '#' || qty AS c FROM items").Sql;
        Assert.Matches(@"@\w+ \+ CAST\(\[qty\] AS nvarchar\(max\)\)", sql);
    }

    [Fact]
    public void SqlServer_ConcatChain_IsEmittedFlat()
    {
        var sql = Compile(TargetSqlDialect.SqlServer, "SELECT label || '-' || qty || CAST(qty AS varchar(5)) AS c FROM items").Sql;
        Assert.Matches(@"CAST\(\[label\] AS nvarchar\(max\)\) \+ @\w+ \+ CAST\(\[qty\] AS nvarchar\(max\)\) \+ CAST\(\[qty\] AS nvarchar\(5\)\)", sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_LongConcatChain_ConvertsEveryOperand()
    {
        string expr = string.Join(" || ", Enumerable.Range(0, 500).Select(_ => "label"));
        var sql = Compile(TargetSqlDialect.SqlServer, $"SELECT {expr} AS c FROM items").Sql;
        Assert.Equal(500, CountOccurrences(sql, "CAST([label] AS nvarchar(max))", StringComparison.Ordinal));
    }

    private static int CountOccurrences(string text, string value, StringComparison comparison)
    {
        int count = 0;
        int idx = 0;
        while ((idx = text.IndexOf(value, idx, comparison)) >= 0)
        {
            count++;
            idx += value.Length;
        }

        return count;
    }
}
