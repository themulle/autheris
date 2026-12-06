using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>T-SQL IIF takes a search condition: a projected predicate must not be wrapped into a CASE value (issue 1583).</summary>
public sealed class IifPredicateSqlServerTests
{
    private static string Sql(string sql) => CompilerTestHelpers.Generate(TargetSqlDialect.SqlServer, sql).Sql;

    [Fact]
    public void Iif_PredicateArgument_StaysSearchCondition()
    {
        string sql = Sql("SELECT iif(a > 0, 1, 0) AS v FROM t");

        Assert.Matches(@"IIF\(\[a\] > @p0, @p1, @p0\)", sql);
        Assert.DoesNotContain("CASE WHEN", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Iif_CompoundPredicate_StaysSearchCondition()
    {
        string sql = Sql("SELECT iif(a > 0 AND b IS NOT NULL, 'y', 'n') AS v FROM t");

        Assert.StartsWith("SELECT IIF(", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CASE WHEN", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void ProjectedPredicateOutsideIif_IsStillWrappedAsValue()
    {
        string sql = Sql("SELECT a > 0 AS v FROM t");

        Assert.Contains("CASE WHEN", sql, StringComparison.Ordinal);
    }
}
