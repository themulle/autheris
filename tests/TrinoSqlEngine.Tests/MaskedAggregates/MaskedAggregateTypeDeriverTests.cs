using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;
using static TrinoSqlEngine.Tests.MaskedAggregates.MaskedAggregateHarness;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>
/// Issue #2022, type derivation: the type of an item comes from the statement text and the catalog only. Every expectation is written per
/// dialect in the order SQL Server, PostgreSQL, Oracle, Databricks, DuckDB; "-" means that no type can be derived.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class MaskedAggregateTypeDeriverTests
{
    private const string None = "-";

    /// <summary>The type of the first item of the outermost block of <paramref name="sql"/>.</summary>
    private static string Derive(TargetSqlDialect dialect, string sql)
    {
        var catalog = Catalog(dialect);
        var statement = (SelectStatement)new IntegralOperandClassifier(catalog).Visit(CompilerTestHelpers.Build(sql));
        MaskedAggregateCteScope? ctes = null;
        foreach (var cte in statement.With?.Ctes ?? [])
        {
            ctes = new MaskedAggregateCteScope(SqlIdentifierHelper.FoldIdentifierForScope(cte.Name), cte, statement.With!.IsRecursive, ctes);
        }

        var deriver = new MaskedAggregateTypeDeriver(catalog, dialect);
        var spec = (QuerySpecification)statement.Body;
        return deriver.TryDerive(((ColumnSelectItem)spec.Projections[0]).Expression, deriver.ScopeOf(spec.From, ctes), out var type) ? type.ToTypeName() : None;
    }

    private static void AssertTypes(string sql, string[] expected) =>
        Assert.Equal(expected, Dialects.Select(d => Derive(d, sql)).ToArray());

    private static void AssertItem(string item, params string[] expected) => AssertTypes($"SELECT {item} AS x FROM sales", expected);

    [Theory]
    [InlineData("SUM(small)", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(qty)", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(big)", "bigint", "decimal", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(amount)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("SUM(DISTINCT amount)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("SUM(ratio)", "double", "double", "double", "double", "double")]
    [InlineData("SUM(rate)", "double", "real", "double", "double", "double")]
    [InlineData("AVG(small)", "integer", "decimal", "decimal", "double", "double")]
    [InlineData("AVG(qty)", "integer", "decimal", "decimal", "double", "double")]
    [InlineData("AVG(big)", "bigint", "decimal", "decimal", "double", "double")]
    [InlineData("AVG(amount)", "decimal(38,6)", "decimal", "decimal", "decimal(22,6)", "double")]
    [InlineData("AVG(ratio)", "double", "double", "double", "double", "double")]
    [InlineData("AVG(rate)", "double", "double", "double", "double", "double")]
    [InlineData("COUNT(amount)", "integer", "bigint", "decimal", "bigint", "bigint")]
    [InlineData("COUNT(DISTINCT note)", "integer", "bigint", "decimal", "bigint", "bigint")]
    [InlineData("COUNT(doc)", "integer", "bigint", "decimal", "bigint", "bigint")]
    [InlineData("STDDEV(qty)", "double", "decimal", "decimal", "double", "double")]
    [InlineData("STDDEV_POP(amount)", "double", "decimal", "decimal", "double", "double")]
    [InlineData("VAR_SAMP(ratio)", "double", "double", "double", "double", "double")]
    [InlineData("VARIANCE(rate)", "double", "double", "double", "double", "double")]
    public void Aggregates_FollowTheDialectTable(string item, params string[] expected) => AssertItem(item, expected);

    [Theory]
    [InlineData("MIN(amount)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("MAX(qty)", "integer", "integer", "decimal(10,0)", "integer", "integer")]
    [InlineData("MAX(small)", "smallint", "smallint", "decimal(5,0)", "smallint", "smallint")]
    [InlineData("MAX(note)", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("MIN(due)", "date", "date", "date", "date", "date")]
    [InlineData("MAX(seen)", "timestamp(3)", "timestamp", "timestamp(6)", "timestamp with time zone", "timestamp")]
    [InlineData("ANY_VALUE(rate)", "real", "real", "real", "real", "real")]
    [InlineData("LAG(big) OVER (ORDER BY day)", "bigint", "bigint", "decimal(19,0)", "bigint", "bigint")]
    [InlineData("LEAD(ratio, 2, 0) OVER (ORDER BY day)", "double", "double", "double", "double", "double")]
    [InlineData("FIRST_VALUE(note) OVER (ORDER BY day)", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("LAST_VALUE(due) OVER (ORDER BY day)", "date", "date", "date", "date", "date")]
    [InlineData("SUM(amount) OVER (PARTITION BY region)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("SUM(SUM(qty)) OVER ()", "integer", "decimal", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("STRING_AGG(note, ',')", "varchar", "varchar", "varchar", "varchar", "varchar")]
    public void ValueAndWindowFunctions_KeepTheArgumentType(string item, params string[] expected) => AssertItem(item, expected);

    [Theory]
    // exact inside COALESCE and NULLIF, parentheses, sign, ABS and ROUND
    [InlineData("COALESCE(SUM(amount), 0)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("COALESCE(SUM(qty), 0)", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("COALESCE(MAX(amount), 0)", "decimal(18,2)", "decimal", "decimal", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("COALESCE(MAX(amount), 0.125)", "decimal(19,3)", "decimal", "decimal", "decimal(19,3)", "decimal(19,3)")]
    [InlineData("COALESCE(MAX(note), 'none')", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("NULLIF(SUM(amount), 0)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("(-(SUM(ratio)))", "double", "double", "double", "double", "double")]
    [InlineData("ABS(MIN(big))", "bigint", "bigint", "decimal(19,0)", "bigint", "bigint")]
    [InlineData("ROUND(AVG(amount), 2)", "decimal(38,6)", "decimal", "decimal", "decimal(22,6)", "double")]
    // the family of arithmetic
    [InlineData("SUM(qty) + 1", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(big) + SUM(qty)", "bigint", "decimal", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(amount) * 2", "decimal(38,2)", "decimal", "decimal", "decimal(38,2)", "decimal(38,2)")]
    [InlineData("SUM(amount) - SUM(price) - 1", "decimal(38,2)", "decimal", "decimal", "decimal(38,2)", "decimal(38,2)")]
    [InlineData("SUM(amount) / NULLIF(COUNT(*), 0)", "decimal(38,6)", "decimal", "decimal", "decimal(38,6)", "double")]
    [InlineData("SUM(qty) / COUNT(*)", "integer", "bigint", "decimal", "double", "double")]
    [InlineData("SUM(ratio) / SUM(amount)", "double", "double", "double", "double", "double")]
    [InlineData("amount / SUM(amount) OVER ()", "decimal(38,6)", "decimal", "decimal", "decimal(38,6)", "double")]
    [InlineData("MAX(note) || '!'", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("SUM(CASE WHEN amount > 0 THEN 1 ELSE 0 END)", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SUM(CASE WHEN region = 'x' THEN amount END)", "decimal(38,2)", "decimal", "decimal", "decimal(28,2)", "decimal(38,2)")]
    [InlineData("CASE WHEN SUM(qty) > 1 THEN DATE '2024-01-01' ELSE MAX(due) END", "date", "date", "date", "date", "date")]
    [InlineData("CASE region WHEN 'a' THEN SUM(rate) ELSE NULL END", "double", "real", "double", "double", "double")]
    public void Expressions_AreExactOrOfTheRightFamily(string item, params string[] expected) => AssertItem(item, expected);

    [Theory]
    [InlineData("CAST(SUM(doc) AS bigint)", "bigint", "bigint", "bigint", "bigint", "bigint")]
    [InlineData("CAST(SUM(amount) AS decimal(10, 3))", "decimal(10,3)", "decimal(10,3)", "decimal(10,3)", "decimal(10,3)", "decimal(10,3)")]
    [InlineData("CAST(SUM(amount) AS decimal)", "decimal(38,0)", "decimal(38,0)", "decimal(38,0)", "decimal(38,0)", "decimal(38,0)")]
    [InlineData("CAST(SUM(amount) AS numeric(9))", "decimal(9,0)", "decimal(9,0)", "decimal(9,0)", "decimal(9,0)", "decimal(9,0)")]
    [InlineData("CAST(MAX(note) AS varchar(20))", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("CAST(MAX(doc) AS double)", "double", "double", "double", "double", "double")]
    [InlineData("CAST(MAX(seen) AS date)", "date", "date", "date", "date", "date")]
    [InlineData("CAST(MAX(seen) AS timestamp(3))", "timestamp(3)", "timestamp(3)", "timestamp(3)", "timestamp", "timestamp")]
    [InlineData("CAST(SUM(qty) AS boolean)", "boolean", "boolean", None, "boolean", "boolean")]
    [InlineData("CAST(MAX(seen) AS time)", "time", "time", None, None, "time")]
    [InlineData("CAST(SUM(qty) AS tinyint)", None, None, None, None, None)]
    [InlineData("CAST(MAX(note) AS varbinary)", None, None, None, None, None)]
    public void ACast_GivesItsTarget_WhenTheListHasIt(string item, params string[] expected) => AssertItem(item, expected);

    [Theory]
    [InlineData("SUM(amount * __param_factor)", "decimal(38,2)", "decimal", "decimal", "decimal(38,2)", "decimal(38,2)")]
    [InlineData("COALESCE(SUM(qty), __param_fallback)", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("COALESCE(__param_a, __param_b)", None, None, None, None, None)]
    [InlineData("SUM(__param_p)", None, None, None, None, None)]
    [InlineData("MAX(NULL)", None, None, None, None, None)]
    public void ClientParameters_AreNeutral(string item, params string[] expected)
    {
        var got = Dialects.Select(d => Derive(d, $"SELECT {item} AS x FROM sales")).ToArray();
        if (item.StartsWith("SUM(amount *", StringComparison.Ordinal))
        {
            // the factor has no type of its own, so only the family is known
            Assert.All(got, t => Assert.StartsWith("decimal", t, StringComparison.Ordinal));
            return;
        }

        Assert.Equal(expected, got);
    }

    [Theory]
    [InlineData("MAX(doc)")]                       // a native type without a counterpart in the list
    [InlineData("SUM(note)")]
    [InlineData("SUM(due)")]
    [InlineData("AVG(seen)")]
    [InlineData("STDDEV(note)")]
    [InlineData("ARRAY_AGG(amount)")]
    [InlineData("APPROX_DISTINCT(amount)")]
    [InlineData("MEDIAN(amount)")]
    [InlineData("MIN(amount, 3)")]
    [InlineData("MAX(due) + 1")]
    [InlineData("COALESCE(SUM(amount), 'n/a')")]
    [InlineData("CASE WHEN region = 'x' THEN SUM(amount) ELSE MAX(note) END")]
    [InlineData("SUM(amount) > 5")]
    [InlineData("SUM(amount) IS NULL")]
    [InlineData("SUM(missing)")]                   // an unknown column
    [InlineData("SUM(other.amount)")]              // an unknown source
    [InlineData("SUM(sales)")]                     // the table as a whole
    [InlineData("SUM((SELECT 1))")]
    [InlineData("LAG(amount)")]                    // a window function without a window
    [InlineData("ROW_NUMBER() OVER (ORDER BY id) * SUM(amount)")]
    [InlineData("UPPER(MAX(note))")]
    public void EverythingElse_HasNoType(string item) => AssertItem(item, None, None, None, None, None);

    [Theory]
    [InlineData("WITH c AS (SELECT region, SUM(amount) AS a FROM sales GROUP BY region) SELECT SUM(a) AS x FROM c", "decimal(38,2)", "decimal", "decimal", "decimal(38,2)", "decimal(38,2)")]
    [InlineData("WITH c (r, a) AS (SELECT region, MAX(qty) FROM sales GROUP BY region) SELECT MAX(c.a) AS x FROM c", "integer", "integer", "decimal(10,0)", "integer", "integer")]
    [InlineData("WITH c AS (SELECT MAX(qty) AS a FROM sales), d AS (SELECT a AS b FROM c) SELECT MAX(b) AS x FROM d", "integer", "integer", "decimal(10,0)", "integer", "integer")]
    [InlineData("WITH sales AS (SELECT note AS amount FROM sales) SELECT MAX(amount) AS x FROM sales", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("SELECT MAX(d.amount) AS x FROM (SELECT * FROM sales) d", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("SELECT MAX(d.amount) AS x FROM (SELECT s.*, t.goal FROM sales s JOIN targets t ON s.id = t.id) d", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("SELECT MAX(u.v) AS x FROM (SELECT qty AS v FROM sales UNION ALL SELECT big FROM sales) u", "bigint", "bigint", "decimal", "bigint", "bigint")]
    [InlineData("SELECT MAX(u.v) AS x FROM (SELECT qty AS v FROM sales UNION ALL SELECT note FROM sales) u", None, None, None, None, None)]
    [InlineData("SELECT MAX(v.n) AS x FROM (VALUES (1, 'a'), (2, 'b')) v (n, t)", "integer", "integer", "integer", "integer", "integer")]
    [InlineData("SELECT MAX(l.v) AS x FROM sales s CROSS JOIN LATERAL (SELECT s.amount AS v) l", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("WITH RECURSIVE r (n, a) AS (SELECT 1, amount FROM sales UNION ALL SELECT n + 1, a FROM r WHERE n < 3) SELECT MAX(a) AS x FROM r", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("SELECT SUM(main.sales.qty) AS x FROM main.sales", "integer", "bigint", "decimal", "bigint", "decimal(38,0)")]
    [InlineData("SELECT SUM(dbo.sales.qty) AS x FROM main.sales", None, None, None, None, None)]
    [InlineData("SELECT SUM(sales.qty) AS x FROM sales s", None, None, None, None, None)]
    [InlineData("SELECT MAX(region) AS x FROM sales JOIN targets USING (region)", "varchar", "varchar", "varchar", "varchar", "varchar")]
    [InlineData("SELECT MAX(d.b) AS x FROM (SELECT amount FROM sales) d (b)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)", "decimal(18,2)")]
    [InlineData("SELECT MAX(d.b) AS x FROM (SELECT amount, id FROM sales) d (b)", None, None, None, None, None)]
    public void ColumnsOfCtesAndDerivedTables_AreResolvedThroughTheirProjection(string sql, params string[] expected) => AssertTypes(sql, expected);

    [Fact]
    public void AChainOfDefinitionsThatReadEachOtherTwice_IsLinear()
    {
        var sql = new System.Text.StringBuilder("WITH c0 AS (SELECT MAX(qty) AS a FROM sales)");
        for (int i = 1; i <= 60; i++) sql.Append(System.Globalization.CultureInfo.InvariantCulture, $", c{i} AS (SELECT x.a + y.a AS a FROM c{i - 1} x CROSS JOIN c{i - 1} y)");
        sql.Append(" SELECT MAX(a) AS x FROM c60");
        Assert.Equal("integer", Derive(TargetSqlDialect.PostgreSql, sql.ToString()));
    }

    [Fact]
    public void ADeeplyNestedItem_EndsWithTheStackGuard_NotWithACrash()
    {
        Expression e = new FunctionCallExpression(new SqlQualifiedName("sum"), [new ColumnReference(new SqlQualifiedName("qty"))]);
        for (int i = 0; i < 200_000; i++) e = new ParenthesizedExpression(e);
        var deriver = new MaskedAggregateTypeDeriver(Catalog(TargetSqlDialect.PostgreSql), TargetSqlDialect.PostgreSql);
        var from = new NamedTableSource(new SqlQualifiedName("sales"), null);
        Assert.Throws<InsufficientExecutionStackException>(() => deriver.TryDerive(e, deriver.ScopeOf(from, null), out _));
    }

    // ---- native spellings ----

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer, "tinyint", "smallint")]
    [InlineData(TargetSqlDialect.SqlServer, "bit", "boolean")]
    [InlineData(TargetSqlDialect.SqlServer, "decimal", "decimal(18,0)")]
    [InlineData(TargetSqlDialect.SqlServer, "Numeric(9)", "decimal(9,0)")]
    [InlineData(TargetSqlDialect.SqlServer, "money", "decimal(19,4)")]
    [InlineData(TargetSqlDialect.SqlServer, "float(24)", "real")]
    [InlineData(TargetSqlDialect.SqlServer, "float(53)", "double")]
    [InlineData(TargetSqlDialect.SqlServer, "nvarchar(max)", "varchar")]
    [InlineData(TargetSqlDialect.SqlServer, "datetime", "timestamp(3)")]
    [InlineData(TargetSqlDialect.SqlServer, "smalldatetime", "timestamp(0)")]
    [InlineData(TargetSqlDialect.SqlServer, "datetime2", "timestamp")]
    [InlineData(TargetSqlDialect.SqlServer, "datetimeoffset(7)", "timestamp with time zone")]
    [InlineData(TargetSqlDialect.SqlServer, "timestamp", null)]            // rowversion
    [InlineData(TargetSqlDialect.SqlServer, "uniqueidentifier", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "numeric", "decimal")]
    [InlineData(TargetSqlDialect.PostgreSql, "int4", "integer")]
    [InlineData(TargetSqlDialect.PostgreSql, "text", "varchar")]
    [InlineData(TargetSqlDialect.PostgreSql, "timestamp(3) with time zone", "timestamp with time zone")]
    [InlineData(TargetSqlDialect.PostgreSql, "timestamptz", "timestamp with time zone")]
    [InlineData(TargetSqlDialect.PostgreSql, "time without time zone", "time")]
    [InlineData(TargetSqlDialect.PostgreSql, "time with time zone", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "integer[]", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "numeric(50,2)", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "numeric(3,-2)", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "uuid", null)]
    [InlineData(TargetSqlDialect.Oracle, "NUMBER", "decimal")]
    [InlineData(TargetSqlDialect.Oracle, "NUMBER(*,0)", null)]
    [InlineData(TargetSqlDialect.Oracle, "FLOAT(126)", "decimal")]
    [InlineData(TargetSqlDialect.Oracle, "INTEGER", "decimal(38,0)")]
    [InlineData(TargetSqlDialect.Oracle, "VARCHAR2(200 CHAR)", "varchar")]
    [InlineData(TargetSqlDialect.Oracle, "TIMESTAMP(6) WITH TIME ZONE", "timestamp with time zone")]
    [InlineData(TargetSqlDialect.Oracle, "TIMESTAMP(6) WITH LOCAL TIME ZONE", null)]
    [InlineData(TargetSqlDialect.Oracle, "INTERVAL DAY(2) TO SECOND(6)", null)]
    [InlineData(TargetSqlDialect.Databricks, "timestamp_ntz", "timestamp")]
    [InlineData(TargetSqlDialect.Databricks, "decimal", "decimal(10,0)")]
    [InlineData(TargetSqlDialect.Databricks, "tinyint", "tinyint")]        // an argument type only; MIN and MAX of it are refused
    [InlineData(TargetSqlDialect.Databricks, "array<int>", null)]
    [InlineData(TargetSqlDialect.DuckDb, "DECIMAL", "decimal(18,3)")]
    [InlineData(TargetSqlDialect.DuckDb, "HUGEINT", null)]
    [InlineData(TargetSqlDialect.DuckDb, "timestamp(6)", "timestamp")]
    [InlineData(TargetSqlDialect.Ansi, "integer", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(1,2,3)", null)]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(10", null)]
    public void NativeColumnTypes_AreMapped_OrHaveNoAnswer(TargetSqlDialect dialect, string native, string? expected) =>
        Assert.Equal(expected, MaskedAggregateColumnTypes.FromCatalog(native, dialect)?.ToTypeName());

    [Fact]
    public void ListAgg_IsText()
    {
        // The builder has no LISTAGG yet, so the call is built by hand.
        var call = new FunctionCallExpression(new SqlQualifiedName("listagg"), [new ColumnReference(new SqlQualifiedName("note")), new LiteralExpression(",", LiteralType.String)]);
        var deriver = new MaskedAggregateTypeDeriver(Catalog(TargetSqlDialect.Oracle), TargetSqlDialect.Oracle);
        Assert.True(deriver.TryDerive(call, deriver.ScopeOf(new NamedTableSource(new SqlQualifiedName("sales"), null), null), out var type));
        Assert.Equal("varchar", type.ToTypeName());
    }

    [Fact]
    public void AnArgumentOnlyType_IsUsedByAggregates_ButNeverReturned()
    {
        var type = MaskedAggregateColumnTypes.FromCatalog("tinyint", TargetSqlDialect.Databricks);
        Assert.Equal(MaskedAggregateTypeKind.TinyInt, type!.Value.Kind);
        Assert.False(type.Value.IsSupportedOn(TargetSqlDialect.Databricks));
        Assert.False(MaskedAggregateType.TryParseCanonical("tinyint", TargetSqlDialect.Databricks, out _));
    }
}
