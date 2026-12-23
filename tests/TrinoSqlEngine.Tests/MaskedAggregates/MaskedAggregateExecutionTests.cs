using DuckDB.NET.Data;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>
/// Issue #2022: the emitted DuckDB statements run against in-process DuckDB, once for the person (nothing masked) and once for the restricted
/// caller, on an empty and on a filled table. Column names, types, row count and clear values are the same; the masked aggregates are NULL.
/// </summary>
[Trait("Category", "SqlGate")]
public class MaskedAggregateExecutionTests
{
    private static DuckDBConnection Open(bool filled)
    {
        var connection = new DuckDBConnection("Data Source=:memory:");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE sales (id INTEGER, region VARCHAR, day DATE, cnt INTEGER, price DECIMAL(18,2), amount DECIMAL(18,2), qty INTEGER, big BIGINT,
                small SMALLINT, ratio DOUBLE, rate FLOAT, note VARCHAR, due DATE, seen TIMESTAMP, doc UUID);
            CREATE TABLE targets (id INTEGER, region VARCHAR, goal DECIMAL(18,2));
            CREATE TABLE regions (region VARCHAR, label VARCHAR, weight INTEGER);
            """ + (!filled ? string.Empty : """
            INSERT INTO sales VALUES
                (1, 'N', '2026-01-01', 1, 1.50, 10.25, 3, 30, 2, 0.5, 0.25, 'a', '2026-02-01', '2026-01-01 10:00:00', uuid()),
                (2, 'N', '2026-01-02', 1, 2.50, 20.25, 4, 40, 3, 1.5, 0.75, 'b', '2026-02-02', '2026-01-02 10:00:00', uuid()),
                (3, 'S', '2026-01-01', 2, 3.50, 30.25, 5, 50, 4, 2.5, 1.25, 'c', '2026-02-03', '2026-01-03 10:00:00', uuid());
            INSERT INTO targets VALUES (1, 'N', 100), (2, 'S', 200);
            INSERT INTO regions VALUES ('N', 'North', 1), ('S', 'South', 2), ('E', 'East', 3);
            """);
        command.ExecuteNonQuery();
        return connection;
    }

    private sealed record Result(string[] Names, string[] Types, List<object?[]> Rows);

    private static Result Run(DuckDBConnection connection, CompiledSql compiled)
    {
        using var command = connection.CreateCommand();
        new DuckDbCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        using var reader = command.ExecuteReader();
        var rows = new List<object?[]>();
        while (reader.Read())
        {
            rows.Add(Enumerable.Range(0, reader.FieldCount).Select(i => reader.IsDBNull(i) ? null : reader.GetValue(i)).ToArray());
        }

        return new Result(Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray(), Enumerable.Range(0, reader.FieldCount).Select(reader.GetDataTypeName).ToArray(), rows);
    }

    private static (Result Clear, Result Masked, bool[] Flags) RunBoth(bool filled, string sql)
    {
        var person = new MaskedAggregateHarness();
        person.Masks.Masks.Clear();
        var restricted = new MaskedAggregateHarness();
        using var connection = Open(filled);
        var masked = restricted.Compile(TargetSqlDialect.DuckDb, sql);
        return (
            Run(connection, person.Compile(TargetSqlDialect.DuckDb, sql, configure: r => r with { Policy = r.Policy with { TablesWithMaskedColumns = new HashSet<string>() } })),
            Run(connection, masked), [.. masked.OutputColumnMasks]);
    }

    private static void AssertSameShape(bool filled, string sql, bool compareTypes = true)
    {
        var (clear, masked, flags) = RunBoth(filled, sql);
        Assert.Equal(clear.Names, masked.Names);
        if (compareTypes) Assert.Equal(clear.Types.Select(Family), masked.Types.Select(Family));
        Assert.Equal(clear.Rows.Count, masked.Rows.Count);
        for (int r = 0; r < clear.Rows.Count; r++)
        {
            for (int c = 0; c < flags.Length; c++) Assert.Equal(flags[c] ? null : clear.Rows[r][c], masked.Rows[r][c]);
        }
    }

    // DuckDB sums integers to HUGEINT, which has no Trino name: the item is typed decimal(38,0), the same range.
    private static string Family(string type) => type.Equals("HugeInt", StringComparison.OrdinalIgnoreCase) ? "Decimal" : type;

    [Theory]
    [InlineData("SELECT SUM(amount) AS a FROM sales")]
    [InlineData("SELECT SUM(amount) AS a, COUNT(*) AS n, MAX(cnt) AS k FROM sales")]
    [InlineData("SELECT SUM(amount) AS a FROM sales WHERE cnt = 77")]
    [InlineData("SELECT SUM(amount) AS a FROM sales GROUP BY ()")]
    [InlineData("SELECT SUM(amount) AS a FROM sales HAVING COUNT(*) > 100")]
    [InlineData("SELECT COALESCE(MAX(note), 'none') AS a FROM sales LIMIT 5")]
    [InlineData("WITH c AS (SELECT SUM(amount) AS a FROM sales) SELECT a, 1 AS one FROM c")]
    [InlineData("WITH c AS (SELECT region, MAX(amount) AS a FROM sales GROUP BY region) SELECT MAX(a) AS m, COUNT(*) AS n FROM c")]
    [InlineData("SELECT r.label, (SELECT SUM(t.goal) FROM targets t WHERE t.region = r.region) AS g FROM regions r ORDER BY r.label")]
    public void WithoutAGroup_ExactlyTheRowsOfTheOriginal_OnAnEmptyAndAFilledTable(string sql)
    {
        AssertSameShape(filled: false, sql);
        AssertSameShape(filled: true, sql);
    }

    [Theory]
    [InlineData("SELECT SUM(amount) AS a FROM sales")]
    [InlineData("SELECT AVG(ratio) AS a FROM sales GROUP BY ()")]
    public void TheGrandTotal_IsOneNullRow_AlsoOnAnEmptyTable(string sql)
    {
        foreach (bool filled in new[] { false, true }) Assert.Equal([null], Assert.Single(RunBoth(filled, sql).Masked.Rows));
    }

    [Theory]
    [InlineData("SELECT region, SUM(amount) AS a, COUNT(*) AS n, SUM(price) AS p FROM sales GROUP BY region ORDER BY region")]
    [InlineData("SELECT region, day, SUM(amount) AS a, COUNT(*) AS n FROM sales GROUP BY ROLLUP (region, day) ORDER BY region, day")]
    [InlineData("SELECT id, SUM(amount) OVER (PARTITION BY region) AS a, amount / SUM(amount) OVER () AS share FROM sales ORDER BY id")]
    [InlineData("SELECT id, LAG(amount) OVER (ORDER BY day, id) AS a FROM sales ORDER BY id")]
    [InlineData("SELECT region, SUM(price) AS a FROM sales GROUP BY region UNION ALL SELECT region, SUM(goal) FROM targets GROUP BY region ORDER BY region")]
    public void WithGroupsAndWindows_ExactlyTheRowsOfTheOriginal(string sql)
    {
        AssertSameShape(filled: false, sql);
        // A set operation flags the position when one branch is masked; its clear branch keeps its values, so only the shape is compared.
        if (sql.Contains("UNION", StringComparison.Ordinal))
        {
            var (clear, masked, _) = RunBoth(true, sql);
            Assert.Equal(clear.Types, masked.Types);
            Assert.Equal(clear.Rows.Count, masked.Rows.Count);
            Assert.Equal(2, masked.Rows.Count(r => r[1] is null));
            return;
        }

        AssertSameShape(filled: true, sql);
    }

    /// <summary>The derivation table against the type the database itself reports for the same item.</summary>
    [Theory]
    [InlineData("SUM(small)")]
    [InlineData("SUM(qty)")]
    [InlineData("SUM(big)")]
    [InlineData("SUM(amount)")]
    [InlineData("SUM(ratio)")]
    [InlineData("SUM(rate)")]
    [InlineData("AVG(small)")]
    [InlineData("AVG(qty)")]
    [InlineData("AVG(big)")]
    [InlineData("AVG(amount)")]
    [InlineData("AVG(rate)")]
    [InlineData("COUNT(note)")]
    [InlineData("MIN(amount)")]
    [InlineData("MAX(small)")]
    [InlineData("MAX(note)")]
    [InlineData("MAX(due)")]
    [InlineData("MAX(seen)")]
    [InlineData("STDDEV_POP(qty)")]
    [InlineData("VAR_SAMP(amount)")]
    [InlineData("COALESCE(SUM(amount), 0)")]
    [InlineData("COALESCE(MAX(qty), 0)")]
    [InlineData("NULLIF(SUM(amount), 0)")]
    [InlineData("SUM(amount) / NULLIF(COUNT(*), 0)")]
    [InlineData("SUM(qty) / COUNT(*)")]
    [InlineData("SUM(amount) - SUM(price)")]
    [InlineData("MAX(qty) + 1")]
    [InlineData("SUM(ratio) * 2")]
    [InlineData("CAST(SUM(amount) AS decimal(10,3))")]
    [InlineData("SUM(CASE WHEN amount > 1 THEN 1 ELSE 0 END)")]
    [InlineData("MAX(note) || '!'")]
    public void TheDerivedType_IsTheTypeDuckDbReports(string item)
    {
        var (clear, masked, _) = RunBoth(true, $"SELECT region, {item} AS x FROM sales GROUP BY region");
        Assert.Equal(Family(clear.Types[1]), masked.Types[1]);
    }
}
