using TrinoSqlEngine.Ast.Generators;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>Emitted SQL keeps the grouping of the parsed statement for joins and null tests over negations.</summary>
[Trait("Category", "SqlGate")]
public class GeneratorGroupingTests
{
    private static string Gen(TargetSqlDialect d, string sql) => CompilerTestHelpers.Generate(d, sql).Sql;

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Oracle)]
    public void RightNestedOuterJoin_UnderACrossJoin_KeepsItsParentheses(TargetSqlDialect d)
    {
        var sql = Gen(d, "SELECT a.id FROM a CROSS JOIN (b RIGHT JOIN c ON b.id = c.id)");
        Assert.Matches(@"CROSS JOIN \(.*RIGHT OUTER JOIN.*\)", sql);
    }

    [Fact]
    public void RightNestedOuterJoin_FromACommaList_KeepsItsParentheses()
    {
        var sql = Gen(TargetSqlDialect.PostgreSql, "SELECT a.id FROM a, b RIGHT JOIN c ON b.id = c.id");
        Assert.Matches(@"CROSS JOIN \(.*RIGHT OUTER JOIN.*\)", sql);
    }

    [Fact]
    public void RightNestedJoin_WithOnConditions_KeepsTheExistingForm()
    {
        var sql = Gen(TargetSqlDialect.PostgreSql, "SELECT a.id FROM a LEFT JOIN (b JOIN c ON b.id = c.id) ON a.id = b.id");
        Assert.DoesNotContain("JOIN (", sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SELECT id FROM t WHERE (NOT active) IS NULL")]
    [InlineData("SELECT id FROM t WHERE (NOT active) IS NOT NULL")]
    [InlineData("SELECT id FROM t WHERE (NOT (name LIKE 'A%')) IS NULL")]
    public void NullTestOverANegation_KeepsTheNegationInsideTheParentheses(string sql)
    {
        var generated = Gen(TargetSqlDialect.PostgreSql, sql);
        Assert.Matches(@"\(NOT .*\) IS (NOT )?NULL", generated);
    }
}
