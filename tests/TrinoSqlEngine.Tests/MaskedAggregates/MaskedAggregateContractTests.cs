using System.Collections.Immutable;
using System.Reflection;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;
using static TrinoSqlEngine.Tests.MaskedAggregates.MaskedAggregateHarness;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>Issue #2022, engine contract: the option, its validation and cache key, the placeholder node, its two emitted forms and where the verifier accepts it.</summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class MaskedAggregateContractTests
{
    private readonly MaskedAggregateHarness _harness = new();

    // ---- option ----

    [Fact]
    public void TheDefault_IsRefuse_AtEveryEngineLayer()
    {
        Assert.Equal(MaskedAggregateMode.Refuse, default);
        var request = new CompileRequest { TargetDialect = TargetSqlDialect.DuckDb, TokenGuards = SqlTokenSecurityOptions.Strict, Policy = _harness.Request(TargetSqlDialect.DuckDb).Policy };
        Assert.Equal(MaskedAggregateMode.Refuse, request.MaskedAggregates);
        foreach (var type in new[] { typeof(AstSecurityVisitor), typeof(SecurityCoverageVerifier) })
        {
            var parameter = type.GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance).SelectMany(c => c.GetParameters()).Single(p => p.Name == "maskedAggregates");
            Assert.Equal(MaskedAggregateMode.Refuse, (MaskedAggregateMode)parameter.DefaultValue!);
        }
    }

    [Fact]
    public void CacheKey_DiffersByMode()
    {
        var caps = DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql);
        Assert.NotEqual(
            CompileCacheKey.Material(_harness.Request(TargetSqlDialect.PostgreSql, MaskedAggregateMode.Refuse), "SELECT 1", caps),
            CompileCacheKey.Material(_harness.Request(TargetSqlDialect.PostgreSql, MaskedAggregateMode.Null), "SELECT 1", caps));
    }

    [Fact]
    public void AnUndefinedMode_IsAConfigurationError() =>
        Assert.Throws<SqlCompileConfigurationException>(() => _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id FROM sales", (MaskedAggregateMode)7));

    [Theory]
    [InlineData(StatementPermissions.Insert)]
    [InlineData(StatementPermissions.Update)]
    [InlineData(StatementPermissions.Delete)]
    public void NullMode_WithADmlPermission_IsAConfigurationError(StatementPermissions statements)
    {
        Assert.Throws<SqlCompileConfigurationException>(() =>
            _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id FROM sales", configure: r => r with { Statements = statements }));
        Assert.NotNull(_harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id FROM sales", MaskedAggregateMode.Refuse, r => r with { Statements = statements }));
    }

    [Fact]
    public void NullMode_WithAWritePermit_IsAConfigurationError()
    {
        var permit = new DmlWritePermit(DmlWriteOperation.Insert, new HashSet<string> { "id" }, new HashSet<string>());
        Assert.Throws<SqlCompileConfigurationException>(() =>
            _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id FROM sales", configure: r => r with { Policy = r.Policy with { Write = permit } }));
    }

    // ---- node ----

    [Fact]
    public void TheNode_IsALeaf_AndEveryRewriterKeepsIt()
    {
        var node = Node();
        Assert.Empty(node.EnumerateChildren());
        Assert.Same(node, new SqlAstRewriter().Visit(node));
        Assert.Equal(new[] { "KeepsSingleRow", "TypeName" },
            typeof(MaskedAggregateNullExpression).GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    // ---- closed type list ----

    public static IEnumerable<object[]> ClosedTypes()
    {
        string[] everywhere = ["smallint", "integer", "bigint", "real", "double", "decimal(38,2)", "decimal(1,0)", "varchar", "date", "timestamp", "timestamp with time zone"];
        foreach (var d in Dialects)
        {
            foreach (var t in everywhere) yield return [d, t];
            if (d != TargetSqlDialect.Oracle) yield return [d, "boolean"];
            if (d is TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle) yield return [d, "decimal"];
            if (d is TargetSqlDialect.SqlServer or TargetSqlDialect.PostgreSql or TargetSqlDialect.DuckDb) yield return [d, "time"];
            if (d is TargetSqlDialect.SqlServer or TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle) yield return [d, "timestamp(3)"];
        }
    }

    [Theory]
    [MemberData(nameof(ClosedTypes))]
    public void BothForms_AreEmitted_WithTheNativeTypeName(TargetSqlDialect dialect, string type)
    {
        foreach (bool singleRow in new[] { false, true })
        {
            var compiled = CompilerTestHelpers.Generate(dialect, Root(Node(type, singleRow)));
            Assert.Contains("SELECT " + NullItem(dialect, type, "a", singleRow) + " FROM", compiled.Sql, StringComparison.Ordinal);
            Assert.Empty(compiled.Parameters);
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "")]
    [InlineData(TargetSqlDialect.PostgreSql, "int")]
    [InlineData(TargetSqlDialect.PostgreSql, "BIGINT")]
    [InlineData(TargetSqlDialect.PostgreSql, "bigint ")]
    [InlineData(TargetSqlDialect.PostgreSql, "tinyint")]
    [InlineData(TargetSqlDialect.PostgreSql, "jsonb")]
    [InlineData(TargetSqlDialect.PostgreSql, "bigint[]")]
    [InlineData(TargetSqlDialect.PostgreSql, "varchar(20)")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(39,2)")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(4,5)")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(10)")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(010,2)")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(10,2")]
    [InlineData(TargetSqlDialect.PostgreSql, "decimal(10,2,1)")]
    [InlineData(TargetSqlDialect.PostgreSql, "timestamp(7)")]
    [InlineData(TargetSqlDialect.PostgreSql, "bigint(3)")]
    [InlineData(TargetSqlDialect.PostgreSql, "date) AS x, (SELECT 1")]
    [InlineData(TargetSqlDialect.SqlServer, "decimal")]
    [InlineData(TargetSqlDialect.Databricks, "decimal")]
    [InlineData(TargetSqlDialect.DuckDb, "decimal")]
    [InlineData(TargetSqlDialect.DuckDb, "timestamp(3)")]
    [InlineData(TargetSqlDialect.Oracle, "boolean")]
    [InlineData(TargetSqlDialect.Oracle, "time")]
    [InlineData(TargetSqlDialect.Databricks, "time")]
    [InlineData(TargetSqlDialect.Ansi, "bigint")]
    public void AnyOtherTypeName_IsRefused_ByTheEmitterAndByTheVerifier(TargetSqlDialect dialect, string type)
    {
        Assert.False(MaskedAggregateType.TryParseCanonical(type, dialect, out _));
        Assert.ThrowsAny<Exception>(() => CompilerTestHelpers.Generate(dialect, Root(Node(type))));
        Assert.Equal("A masked aggregate placeholder does not carry a permitted type.",
            Assert.Throws<SecurityCoverageException>(() => Verify(Root(Node(type)), dialect: dialect)).Message);
    }

    // ---- verifier: accepted only as an aliased projection item of a read, with the option on ----

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(new[] { new SqlIdentifier(name, true) }));

    private static SubqueryTableSource Secured(Expression? id = null, Expression? where = null) =>
        new(new SelectStatement(null,
                new QuerySpecification(false, [new ColumnSelectItem(id ?? Col("id"), new SqlIdentifier("id", true))],
                    new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("main", true), new SqlIdentifier("t", true) }), null), where, null, null), null, null),
            new SqlIdentifier("t", true));

    private static SelectStatement Root(Expression item, SqlIdentifier? alias = null, bool aliased = true, Expression? where = null, Expression? having = null,
        GroupByClause? groupBy = null, OrderByClause? orderBy = null, TableSource? from = null) =>
        new(null, new QuerySpecification(false, [new ColumnSelectItem(item, aliased ? alias ?? new SqlIdentifier("a", true) : null)], from ?? Secured(), where, groupBy, having), orderBy, null);

    private static void Verify(SqlStatement statement, MaskedAggregateMode mode = MaskedAggregateMode.Null, TargetSqlDialect dialect = TargetSqlDialect.PostgreSql) =>
        new SecurityCoverageVerifier(
            name => name.SimpleName == "t"
                ? new TableCoverageRequirement("main.t", "main", "t", [], [], CatalogColumns: ImmutableHashSet.Create("id"))
                : null,
            dialect, maskedAggregates: mode).Verify(statement, CancellationToken.None);

    [Fact]
    public void Verifier_AcceptsTheNode_AsAnAliasedItem_AlsoInACteADerivedTableAndASetOperation()
    {
        Verify(Root(Node()));
        Verify(Root(Node(singleRow: true)));

        var name = new SqlIdentifier("c", true);
        var fromCte = new NamedTableSource(new SqlQualifiedName(new[] { name }), null);
        Verify(new SelectStatement(new WithClause(false, [new CommonTableExpression(name, null, Root(Node()))]),
            new QuerySpecification(false, [new WildcardSelectItem(null)], fromCte, null, null, null), null, null));
        Verify(Root(Col("a"), from: new SubqueryTableSource(Root(Node()), new SqlIdentifier("d", true))));
        Verify(Root(new ScalarSubqueryExpression(Root(Node(singleRow: true)))));
        Verify(new SelectStatement(null, new SetOperationQuery(Root(Node()).Body, SetOperator.Union, false, Root(Node()).Body), null, null));
    }

    [Fact]
    public void Verifier_RejectsTheNode_WithoutTheOption() =>
        Assert.Throws<SecurityCoverageException>(() => Verify(Root(Node()), MaskedAggregateMode.Refuse));

    public static IEnumerable<object[]> ForbiddenPositions()
    {
        var n = Node();
        var one = new LiteralExpression(1L, LiteralType.Integer);
        var cases = new (string Name, SqlStatement Statement)[]
        {
            ("without-alias", Root(n, aliased: false)),
            ("where", Root(one, where: new UnaryExpression(UnaryOperator.IsNull, n))),
            ("where-direct", Root(one, where: n)),
            ("having", Root(one, having: new UnaryExpression(UnaryOperator.IsNull, n))),
            ("group-by", Root(one, groupBy: new GroupByClause([n]))),
            ("order-by", Root(one, orderBy: new OrderByClause([new OrderByElement(n)]))),
            ("join-on", Root(one, from: new JoinedTableSource(Secured(), JoinType.Inner, Secured() with { Alias = new SqlIdentifier("u", true) }, new OnJoinCondition(n)))),
            ("nested-in-an-item", Root(new ParenthesizedExpression(n))),
            ("aggregate-argument", Root(new FunctionCallExpression(new SqlQualifiedName("sum"), [n]))),
            ("values", new SelectStatement(null, new ValuesQueryBody([new RowValueExpression([n])]), null, null)),
            ("secured-derived-table", Root(Col("id"), from: Secured(id: n))),
            ("over-a-physical-table", new SelectStatement(null, ((QuerySpecification)Secured().Subquery.Body) with { Projections = [new ColumnSelectItem(n, new SqlIdentifier("id", true))] }, null, null)),
            ("security-predicate", Root(Col("id"), from: Secured(where: new SecurityPredicateExpression(n, new SecurityPredicateId("main.t", 1), SecurityScope.Root)))),
            ("policy-subquery", Root(Col("id"), from: Secured(where: new SecurityPredicateExpression(
                new ExistsExpression(new SelectStatement(null, new QuerySpecification(false, [new ColumnSelectItem(n, new SqlIdentifier("a", true))], null, null, null, null), null, null)),
                new SecurityPredicateId("main.t", 1), SecurityScope.Root)))),
            ("delete-where", new DeleteStatement(new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("main", true), new SqlIdentifier("t", true) }), null), n)),
            ("insert-select", new InsertStatement(new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("main", true), new SqlIdentifier("t", true) }), null),
                [new SqlIdentifier("id", true)], Root(n).Body)),
        };
        return cases.Select(c => new object[] { c.Name, c.Statement });
    }

    [Theory]
    [MemberData(nameof(ForbiddenPositions))]
    public void Verifier_RejectsTheNode_InEveryOtherPosition(string position, SqlStatement statement)
    {
        _ = position;
        Assert.ThrowsAny<System.Security.SecurityException>(() => Verify(statement));
    }

    [Fact]
    public void AFaultyInjectorThatPlacesTheNode_EmitsNothing_InTheDefaultMode()
    {
        using var _ = CompilerHooks.Use(new MutantHooks { FaultyInjector = s => ReplaceFirstItem((SelectStatement)s) });
        Assert.Throws<SecurityCoverageException>(() => _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id AS a FROM sales", MaskedAggregateMode.Refuse));
        Assert.Contains("CAST(NULL AS bigint)", _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT id AS a FROM sales").Sql, StringComparison.Ordinal);
    }

    private static SelectStatement ReplaceFirstItem(SelectStatement statement)
    {
        var spec = (QuerySpecification)statement.Body;
        return statement with { Body = spec with { Projections = [((ColumnSelectItem)spec.Projections[0]) with { Expression = Node() }] } };
    }
}
