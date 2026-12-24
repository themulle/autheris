using Xunit;

namespace TrinoSqlEngine.Tests;

[Trait("Category", "SqlGate")]
public sealed class SqlQueryAnalyzerAggregateTests
{
    private static bool IsAggregate(string sql) => FastSqlEngine.Default.Analyze(sql.AsMemory()).IsRootAggregate;

    [Theory]
    [InlineData("SELECT a, COUNT(*) FROM t GROUP BY a")]
    [InlineData("SELECT a, COUNT(*) FROM t GROUP BY a ORDER BY a LIMIT 10")]
    [InlineData("SELECT DISTINCT a FROM t")]
    [InlineData("SELECT COUNT(*) FROM t")]
    [InlineData("SELECT COUNT_BIG(*) FROM t")]
    [InlineData("SELECT COUNT(*), SUM(x) FROM t WHERE x > 1")]
    [InlineData("WITH c AS (SELECT a FROM t) SELECT a, COUNT(*) FROM c GROUP BY a")]
    public void RootAggregate_IsDetected(string sql) => Assert.True(IsAggregate(sql));

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT a FROM t")]
    [InlineData("SELECT *  FROM t")]
    [InlineData("SELECT COUNT(*) OVER () FROM t")]
    [InlineData("SELECT COUNT(*) + 1 FROM t")]
    [InlineData("SELECT COUNT(*), a FROM t")]
    [InlineData("SELECT * FROM (SELECT a, COUNT(*) FROM t GROUP BY a) s")]
    [InlineData("WITH c AS (SELECT a, COUNT(*) AS n FROM t GROUP BY a) SELECT a FROM c")]
    [InlineData("SELECT a FROM t GROUP BY a UNION ALL SELECT b FROM u")]
    [InlineData("SELECT a FROM (SELECT DISTINCT a FROM t) s")]
    [InlineData("SELECT COUNT(*) FROM t UNION ALL SELECT COUNT(*) FROM u")]
    public void NonAggregateShapes_KeepFullWeight(string sql) => Assert.False(IsAggregate(sql));
}
