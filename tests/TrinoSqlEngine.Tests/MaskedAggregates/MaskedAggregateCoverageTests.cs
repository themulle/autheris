using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using Xunit;
using static TrinoSqlEngine.Tests.MaskedAggregates.MaskedAggregateHarness;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>
/// Issue #2022: the coverage proof on the final tree does not trust the visitor. When the replacement is skipped, or a faulty injector puts a
/// masked column back into an aggregate at any place, nothing is emitted; a statement without such a use passes.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class MaskedAggregateCoverageTests
{
    private const string Violation = "An aggregate or window function reads a masked column.";

    private readonly MaskedAggregateHarness _harness = new();

    // ---- mutation: the replacement is skipped ----

    public static TheoryData<string> ReplaceableStatements() => new()
    {
        "SELECT region, SUM(amount) AS x FROM sales GROUP BY region",
        "SELECT s.region, SUM(s.amount) AS x FROM sales s GROUP BY s.region",
        "SELECT id, SUM(amount) OVER (PARTITION BY region) AS x FROM sales",
        "SELECT COALESCE(SUM(CASE WHEN amount > 0 THEN 1 END), 0) AS x FROM sales",
        "WITH c AS (SELECT region, SUM(amount) AS a FROM sales GROUP BY region) SELECT * FROM c",
        "WITH c AS (SELECT region, amount AS a FROM sales) SELECT SUM(a) AS x FROM c",
        "WITH c (r, a) AS (SELECT region, amount FROM sales) SELECT r, MAX(c.a) AS x FROM c GROUP BY r",
        "SELECT MAX(d.a) AS x FROM (SELECT amount AS a FROM sales) d",
        "SELECT MAX(d.b) AS x FROM (SELECT amount, id FROM sales) d (b, i)",
        "SELECT MAX(d.amount) AS x FROM (SELECT * FROM sales) d",
        "SELECT MAX(d.a) AS x FROM (SELECT price AS a FROM sales UNION ALL SELECT goal FROM targets) d",
        "SELECT MAX(d.a) AS x FROM (SELECT CASE WHEN amount > 0 THEN 1 ELSE 0 END AS a FROM sales) d",
        "SELECT r.label, (SELECT SUM(goal) FROM targets t WHERE t.region = r.region) AS x FROM regions r",
        "SELECT region, SUM(price) AS s FROM sales GROUP BY region UNION ALL SELECT region, SUM(goal) FROM targets GROUP BY region",
        "WITH RECURSIVE q (n, a) AS (SELECT 1, amount FROM sales UNION ALL SELECT n + 1, a FROM q WHERE n < 3) SELECT MAX(a) AS x FROM q",
        "WITH RECURSIVE q (n, a, b) AS (SELECT 1, price, amount FROM sales UNION ALL SELECT n + 1, b, a FROM q WHERE n < 3) SELECT MAX(a) AS x FROM q",
    };

    [Theory]
    [MemberData(nameof(ReplaceableStatements))]
    public void WhenTheReplacementIsSkipped_TheVerifierRefuses(string sql)
    {
        foreach (var dialect in Dialects)
        {
            var harness = new MaskedAggregateHarness();
            Assert.Contains("CAST(NULL AS ", harness.Compile(dialect, sql).Sql, StringComparison.Ordinal);

            harness = new MaskedAggregateHarness();
            using (CompilerHooks.Use(new MutantHooks { DisabledControls = new HashSet<SecurityControl> { SecurityControl.MaskedAggregateReplacement } }))
            {
                Assert.Equal(Violation, Assert.Throws<SecurityCoverageException>(() => harness.Compile(dialect, sql)).Message);
                Assert.Equal(0, harness.Engine.CompileCache.Stats.Entries);
            }
        }
    }

    // ---- mutation: the injector puts a masked column into an aggregate ----

    private static ColumnReference Col(params string[] parts) => new(new SqlQualifiedName(parts.Select(p => new SqlIdentifier(p, true)).ToArray()));

    private static FunctionCallExpression Sum(Expression argument) => new(new SqlQualifiedName("sum"), [argument]);

    private sealed class ReplaceColumn(string name, Expression replacement) : SqlAstRewriter
    {
        public override SqlNode VisitColumnReference(ColumnReference node) => node.Name.SimpleName == name && node.Name.Parts.Count == 1 ? replacement : node;

        // the secured derived tables stay as they are
        public override SqlNode VisitSubqueryTableSource(SubqueryTableSource node) =>
            node.Subquery.Body is QuerySpecification { From: NamedTableSource { Name.Parts.Count: > 1 } } ? node : base.VisitSubqueryTableSource(node);
    }

    private static void Tampered(string sql, string column, Expression replacement, string? message = Violation)
    {
        // The wildcard keeps every catalog column in the secured derived tables, so the injected columns exist.
        const string all = "WITH every_column AS (SELECT * FROM regions)";
        sql = sql.StartsWith("WITH ", StringComparison.Ordinal) ? all + ", " + sql["WITH ".Length..] : all + " " + sql;
        using var _ = CompilerHooks.Use(new MutantHooks { FaultyInjector = s => (SqlStatement)new ReplaceColumn(column, replacement).Visit(s) });
        var ex = Record.Exception(() => new MaskedAggregateHarness().Compile(TargetSqlDialect.PostgreSql, sql));   // a fresh plan cache per call
        if (message is null) Assert.Null(ex);
        else Assert.StartsWith(message, Assert.IsType<SecurityCoverageException>(ex).Message, StringComparison.Ordinal);
    }

    public static IEnumerable<object[]> TamperedPlaces()
    {
        const string q = "\"cnt\"";
        yield return ["projection", $"SELECT {q} AS x FROM sales"];
        yield return ["where", $"SELECT id FROM sales WHERE {q} > 1"];
        yield return ["having", $"SELECT region FROM sales GROUP BY region HAVING {q} > 1"];
        yield return ["order-by", $"SELECT region FROM sales GROUP BY region ORDER BY {q}"];
        yield return ["group-by", $"SELECT region FROM sales GROUP BY region, {q}"];
        yield return ["join-on", $"SELECT 1 AS o FROM sales JOIN regions r ON r.weight = {q}"];
        yield return ["cte", $"WITH c AS (SELECT {q} AS x FROM sales) SELECT x FROM c"];
        yield return ["derived-table", $"SELECT d.x FROM (SELECT {q} AS x FROM sales) d"];
        yield return ["scalar-subquery", $"SELECT (SELECT {q} FROM sales) AS x FROM regions"];
        yield return ["correlated-subquery", $"SELECT (SELECT {q} FROM regions) AS x FROM sales"];
        yield return ["exists", $"SELECT 1 AS o FROM regions WHERE EXISTS (SELECT 1 AS o FROM sales WHERE {q} > 1)"];
        yield return ["set-operation", $"SELECT id FROM sales UNION ALL SELECT {q} FROM sales"];
        yield return ["function-argument", $"SELECT ABS(COALESCE({q}, 1)) AS x FROM sales"];
        yield return ["lateral", $"SELECT l.x FROM sales CROSS JOIN LATERAL (SELECT {q} AS x) l"];
        yield return ["values", $"SELECT (SELECT v.a FROM (VALUES ({q})) v (a)) AS x FROM sales"];
    }

    [Theory]
    [MemberData(nameof(TamperedPlaces))]
    public void AMaskedAggregateInAnyPlace_IsRefused_AndAClearOnePasses(string place, string sql)
    {
        _ = place;
        Tampered(sql, "cnt", Sum(Col("amount")));
        Tampered(sql, "cnt", Sum(Col("sales", "amount")));
        Tampered(sql, "cnt", new FunctionCallExpression(new SqlQualifiedName("count"), [], IsStar: true, Filter: new UnaryExpression(UnaryOperator.IsNull, Col("note"))));
        Tampered(sql, "cnt", new FunctionCallExpression(new SqlQualifiedName("row_number"), [], Window: new WindowSpecification([Col("note")], null)));
        Tampered(sql, "cnt", new FunctionCallExpression(new SqlQualifiedName("row_number"), [], Window: new WindowSpecification(null, new OrderByClause([new OrderByElement(Col("note"))]))));
        Tampered(sql, "cnt", new FunctionCallExpression(new SqlQualifiedName("string_agg"), [Col("region")], OrderWithin: new OrderByClause([new OrderByElement(Col("note"))])));
        Tampered(sql, "cnt", Sum(Col("sales")), message: "A");                                      // the row of a masked source (the projection rule may answer first)
        Tampered(sql, "cnt", Sum(Col("elsewhere", "amount")));                                      // an unknown source: judged by name
        Tampered(sql, "cnt", Sum(Col("price")), message: null);
        Tampered(sql, "cnt", Col("amount"), message: null);                                         // no aggregate: not a matter of this proof
    }

    [Fact]
    public void ASubqueryInsideAnAggregate_IsFollowed()
    {
        const string sql = "SELECT cnt AS x FROM sales";
        SelectStatement Inner(Expression item, TableSource? from = null) =>
            new(null, new QuerySpecification(false, [new ColumnSelectItem(item, new SqlIdentifier("v", true))], from, null, null, null), null, null);

        Tampered(sql, "cnt", Sum(new ScalarSubqueryExpression(Inner(Col("amount")))));                                       // an outer masked column
        Tampered(sql, "cnt", Sum(new InSubqueryExpression(Col("amount"), Inner(new LiteralExpression(1L, LiteralType.Integer)), false)));
        Tampered(sql, "cnt", Sum(new ExistsExpression(Inner(new UnaryExpression(UnaryOperator.IsNull, Col("amount"))))));
        Tampered(sql, "cnt", Sum(new ScalarSubqueryExpression(Inner(Col("price")))), message: null);

        // The aggregate sits in an inner block and reads a column of the outer one.
        Tampered(sql, "cnt", new ScalarSubqueryExpression(Inner(Sum(Col("sales", "amount")))));
        // The inner output is masked even though its own name says nothing.
        Tampered(sql, "cnt", Sum(new ScalarSubqueryExpression(Inner(new MaskedAggregateNullExpression("bigint", false)))));
    }

    [Fact]
    public void AnUnnamedMaskedOutput_IsMaskedUnderAnyUnknownName()
    {
        // The database names the output itself; the proof cannot know the name, so every name it cannot place counts.
        Tampered("SELECT d.cnt AS y, cnt AS x FROM (SELECT upper(note), cnt FROM sales) d", "cnt", Sum(Col("d", "upper")));
        Tampered("SELECT cnt AS x FROM (SELECT upper(note), id, cnt FROM sales) d", "cnt", Sum(Col("id")), message: null);
    }

    [Fact]
    public void AnInnerClearColumn_HidesAMaskedColumnOfTheOuterBlock()
    {
        // regions.region is clear and nearer than the masked column of the outer source of the same name.
        _harness.Mask(Targets, "region");
        foreach (var dialect in Dialects)
        {
            Assert.NotNull(_harness.Compile(dialect, "SELECT t.id, (SELECT MAX(r.region) FROM regions r WHERE r.weight = t.id) AS m FROM targets t"));
        }
    }

    [Fact]
    public void WithoutTheOption_TheProofDoesNotRun()
    {
        // The default mode relies on the visitor's refusal and on the unchanged verifier.
        using var _ = CompilerHooks.Use(new MutantHooks { FaultyInjector = s => (SqlStatement)new ReplaceColumn("cnt", Sum(Col("amount"))).Visit(s) });
        Assert.NotNull(_harness.Compile(TargetSqlDialect.PostgreSql, "SELECT cnt AS x FROM sales", MaskedAggregateMode.Refuse));
    }

    [Fact]
    public void DefinitionsThatReadEachOtherTwice_AreVerifiedInLinearTime()
    {
        var sql = new System.Text.StringBuilder("WITH c0 AS (SELECT MAX(qty) AS a FROM sales)");
        for (int i = 1; i <= 40; i++) sql.Append(System.Globalization.CultureInfo.InvariantCulture, $", c{i} AS (SELECT x.a + y.a AS a FROM c{i - 1} x CROSS JOIN c{i - 1} y)");
        sql.Append(" SELECT MAX(a) AS x FROM c40");
        Assert.Equal(new[] { true }, _harness.Compile(TargetSqlDialect.PostgreSql, sql.ToString()).OutputColumnMasks);
    }
}
