namespace TrinoSqlEngine.Tests.Ast;

using System;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

/// <summary>
/// #1968: parsed constructs the AST builder used to drop (BETWEEN SYMMETRIC/ASYMMETRIC, partial WHEN predicates of a simple CASE) and
/// constructs that were rejected only by the generic fallback (AT LOCAL, window frame EXCLUDE, JSON_QUERY, JSON_TABLE, JSON_OBJECT,
/// JSON_ARRAY) are rejected with a catalogued construct, both in a full statement and in a standalone expression.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed class DroppedConstructRejectionTests
{
    private readonly FastSqlEngine _engine = new();

    private static AstBuilderOptions Plain() => new() { EnforceFunctionPolicy = false };

    private static AstBuilderOptions Exposed() => Plain().WithRejectionDetailsExposed();

    private AstBuildException StatementFailure(string sql, AstBuilderOptions options)
    {
        var (tree, _) = _engine.Parse(sql.AsMemory(), SqlTokenSecurityOptions.None);
        return Assert.Throws<AstBuildException>(() => new SqlAstBuilder(options).BuildStatement(tree));
    }

    private AstBuildException StandaloneExpressionFailure(string expression, AstBuilderOptions options)
    {
        var (tree, _) = _engine.ParseExpression(expression.AsMemory(), SqlTokenSecurityOptions.None);
        return Assert.Throws<AstBuildException>(() => new SqlAstBuilder(options).BuildStandaloneExpression(tree));
    }

    private AstBuildException ExpressionFailure(string expression, AstBuilderOptions options)
    {
        var (tree, _) = _engine.ParseExpression(expression.AsMemory(), SqlTokenSecurityOptions.None);
        return Assert.Throws<AstBuildException>(() => new SqlAstBuilder(options).BuildExpression(tree.expression()));
    }

    public static TheoryData<string, string> RejectedExpressions => new()
    {
        { "amount BETWEEN SYMMETRIC 10 AND 1", SqlConstructCatalog.BetweenSymmetric },
        { "amount NOT BETWEEN SYMMETRIC 10 AND 1", SqlConstructCatalog.BetweenSymmetric },
        { "amount BETWEEN ASYMMETRIC 1 AND 10", SqlConstructCatalog.BetweenSymmetric },
        { "amount NOT BETWEEN ASYMMETRIC 1 AND 10", SqlConstructCatalog.BetweenSymmetric },
        { "CASE amount WHEN < 0 THEN 'negative' ELSE 'other' END = 'other'", SqlConstructCatalog.SimpleCasePartialWhen },
        { "CASE amount WHEN BETWEEN 1 AND 10 THEN 'small' ELSE 'other' END = 'other'", SqlConstructCatalog.SimpleCasePartialWhen },
        { "CASE amount WHEN IS NULL THEN 'none' ELSE 'other' END = 'other'", SqlConstructCatalog.SimpleCasePartialWhen },
        { "CASE amount WHEN IN (1, 2) THEN 'few' ELSE 'other' END = 'other'", SqlConstructCatalog.SimpleCasePartialWhen },
        { "CASE amount WHEN 1 THEN 'one' WHEN IS NOT NULL THEN 'some' END = 'one'", SqlConstructCatalog.SimpleCasePartialWhen },
        { "created_at AT LOCAL IS NOT NULL", SqlConstructCatalog.AtLocal },
        { "sum(amount) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE CURRENT ROW) > 0", SqlConstructCatalog.WindowFrameExclusion },
        { "sum(amount) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE NO OTHERS) > 0", SqlConstructCatalog.WindowFrameExclusion },
        { "JSON_QUERY(payload, 'lax $.a') IS NOT NULL", SqlConstructCatalog.JsonQuery },
        { "JSON_OBJECT(KEY 'a' VALUE amount) IS NOT NULL", SqlConstructCatalog.JsonObject },
        { "JSON_ARRAY(amount, id) IS NOT NULL", SqlConstructCatalog.JsonArray },
    };

    [Theory]
    [MemberData(nameof(RejectedExpressions))]
    public void Statement_RejectsAndNamesTheConstruct(string expression, string construct)
    {
        var ex = StatementFailure($"SELECT id FROM t WHERE {expression}", Exposed());
        Assert.Equal(construct, ex.PublicConstruct);
        Assert.Equal(1, ex.Line);
        Assert.NotNull(ex.Column);
    }

    [Theory]
    [MemberData(nameof(RejectedExpressions))]
    public void ProjectedStatement_RejectsTheConstruct(string expression, string construct)
    {
        var ex = StatementFailure($"SELECT {expression} AS x FROM t", Exposed());
        Assert.Equal(construct, ex.PublicConstruct);
    }

    [Theory]
    [MemberData(nameof(RejectedExpressions))]
    public void StandaloneExpression_RejectsAndNamesTheConstruct(string expression, string construct)
    {
        Assert.Equal(construct, StandaloneExpressionFailure(expression, Exposed()).PublicConstruct);
        Assert.Equal(construct, ExpressionFailure(expression, Exposed()).PublicConstruct);
    }

    [Theory]
    [MemberData(nameof(RejectedExpressions))]
    public void DefaultOptions_RejectWithoutNamingTheConstruct(string expression, string construct)
    {
        _ = construct;
        foreach (var ex in new[]
                 {
                     StatementFailure($"SELECT id FROM t WHERE {expression}", Plain()),
                     StandaloneExpressionFailure(expression, Plain()),
                 })
        {
            Assert.Contains("not supported", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Null(ex.PublicConstruct);
            Assert.Null(ex.Line);
        }
    }

    [Fact]
    public void JsonTable_RejectsAndNamesTheConstruct()
    {
        const string Sql = "SELECT * FROM JSON_TABLE(payload, 'lax $' COLUMNS (a varchar PATH 'lax $.a'))";
        Assert.Equal(SqlConstructCatalog.JsonTable, StatementFailure(Sql, Exposed()).PublicConstruct);
        Assert.Null(StatementFailure(Sql, Plain()).PublicConstruct);
    }

    [Fact]
    public void NewLabels_AreCatalogued()
    {
        foreach (var label in new[]
                 {
                     SqlConstructCatalog.BetweenSymmetric, SqlConstructCatalog.SimpleCasePartialWhen, SqlConstructCatalog.AtLocal,
                     SqlConstructCatalog.WindowFrameExclusion, SqlConstructCatalog.JsonQuery, SqlConstructCatalog.JsonTable,
                     SqlConstructCatalog.JsonObject, SqlConstructCatalog.JsonArray,
                 })
        {
            Assert.True(SqlConstructCatalog.IsPublic(label), label);
        }
    }

    // Further children the coverage guard (SqlAstBuilderChildCoverageTests) found unconsumed.
    [Theory]
    [InlineData("flag IS UNKNOWN")]
    [InlineData("flag IS NOT UNKNOWN")]
    [InlineData("status = U&'\\0041'")]
    [InlineData("status = U&'#0041' UESCAPE '#'")]
    public void FurtherDroppedExpression_IsRejected(string expression)
    {
        Assert.Contains("not supported", StandaloneExpressionFailure(expression, Plain()).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not supported", StatementFailure($"SELECT id FROM t WHERE {expression}", Plain()).Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("SELECT a.id FROM a NATURAL LEFT JOIN b")]
    [InlineData("SELECT a.id FROM a NATURAL RIGHT OUTER JOIN b")]
    [InlineData("SELECT a.id FROM a NATURAL FULL JOIN b")]
    [InlineData("SELECT j.id FROM (a JOIN b ON a.id = b.id) AS j")]
    [InlineData("SELECT j.x FROM (a CROSS JOIN b) j (x, y)")]
    public void FurtherDroppedRelation_IsRejected(string sql) =>
        Assert.Contains("not supported", StatementFailure(sql, Plain()).Message, StringComparison.OrdinalIgnoreCase);

    [Fact]
    public void PermittedButUnrepresentableStatementParts_AreRejected()
    {
        Assert.Contains("not supported", StatementFailure(
            "SELECT id FROM t FOR VERSION AS OF 3", Plain() with { RejectTimeTravelQueries = false }).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not supported", StatementFailure(
            "WITH SESSION query_max_run_time = '1h' SELECT id FROM t",
            Plain() with { AllowedSessionProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "query_max_run_time" } }).Message,
            StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not supported", StatementFailure(
            "WITH FUNCTION twice(x bigint) RETURNS bigint RETURN x * 2 SELECT twice(id) FROM t",
            Plain() with { AllowInlineFunctionDefinitions = true }).Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("SELECT a.id FROM a NATURAL JOIN b")]
    [InlineData("SELECT a.id FROM a NATURAL INNER JOIN b")]
    [InlineData("SELECT j.id FROM (a) AS j")]
    [InlineData("SELECT id FROM t WHERE flag IS NOT TRUE AND status = 'A'")]
    public void PlainRelationsAndPredicates_StillBuild(string sql)
    {
        var (tree, _) = _engine.Parse(sql.AsMemory(), SqlTokenSecurityOptions.None);
        Assert.IsType<SelectStatement>(new SqlAstBuilder(Plain()).BuildStatement(tree));
    }

    [Theory]
    [InlineData("amount BETWEEN 1 AND 10")]
    [InlineData("amount NOT BETWEEN 1 AND 10")]
    [InlineData("CASE amount WHEN 1 THEN 'one' WHEN 2 THEN 'two' ELSE 'other' END = 'one'")]
    [InlineData("sum(amount) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) > 0")]
    public void PlainForms_StillBuild(string expression)
    {
        var (tree, _) = _engine.ParseExpression(expression.AsMemory(), SqlTokenSecurityOptions.None);
        Assert.IsAssignableFrom<Expression>(new SqlAstBuilder(Plain()).BuildStandaloneExpression(tree));
    }

    [Fact]
    public void SimpleCase_KeepsEveryWhenOperand()
    {
        var (tree, _) = _engine.ParseExpression("CASE amount WHEN 1 THEN 'one' WHEN 2 THEN 'two' END".AsMemory(), SqlTokenSecurityOptions.None);
        var built = Assert.IsType<CaseExpression>(new SqlAstBuilder(Plain()).BuildStandaloneExpression(tree));
        Assert.All(built.WhenClauses, w => Assert.IsType<LiteralExpression>(w.Condition));
        Assert.Equal(new object?[] { 1L, 2L }, built.WhenClauses.Select(w => ((LiteralExpression)w.Condition).Value));
    }
}
