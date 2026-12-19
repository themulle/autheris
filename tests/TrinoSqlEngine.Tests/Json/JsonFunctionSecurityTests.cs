namespace TrinoSqlEngine.Tests.Json;

using System.Security;
using TrinoSqlEngine.Ast;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;
using static TrinoSqlEngine.Tests.Json.JsonFunctionTestSupport;

/// <summary>
/// #1966 (security conditions): a masked column in a JSON_VALUE/JSON_EXISTS argument is refused with <see cref="MaskedColumnPredicateException"/> in
/// every clause; the path subset is closed (injection attempts and every other path, clause and returning type fail closed without echoing the
/// path); a subquery argument, a policy and every parser other than the governed compiler refuse the functions.
/// </summary>
[Trait("Category", "Security")]
[Trait("Category", "SqlGate")]
public sealed class JsonFunctionSecurityTests
{
    private static readonly FastSqlEngine Engine = new();

    public static IEnumerable<object[]> MaskedPositions()
    {
        var positions = new (string Name, string Sql, StatementPermissions Statements)[]
        {
            ("projection", "SELECT JSON_VALUE(d.Secret, '$.a') AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("projection unqualified", "SELECT JSON_VALUE(Secret, '$.a') AS v FROM dbo.Docs", StatementPermissions.ReadOnly),
            ("projection exists", "SELECT JSON_EXISTS(d.Secret, '$.a') AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("projection nested argument", "SELECT JSON_VALUE(coalesce(d.Secret, d.Payload), '$.a') AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("projection nested json", "SELECT JSON_VALUE(JSON_VALUE(d.Secret, '$.x'), '$.a') AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("case", "SELECT CASE WHEN JSON_EXISTS(d.Secret, '$.a') THEN 1 ELSE 0 END AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("aggregate", "SELECT max(JSON_VALUE(d.Secret, '$.a')) AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("window", "SELECT row_number() OVER (PARTITION BY JSON_VALUE(d.Secret, '$.a') ORDER BY d.Id) AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("where", "SELECT d.Id FROM dbo.Docs d WHERE JSON_EXISTS(d.Secret, '$.a')", StatementPermissions.ReadOnly),
            ("where comparison", "SELECT d.Id FROM dbo.Docs d WHERE JSON_VALUE(d.Secret, '$.a') = 'x'", StatementPermissions.ReadOnly),
            ("group by", "SELECT count(*) AS n FROM dbo.Docs d GROUP BY JSON_VALUE(d.Secret, '$.a')", StatementPermissions.ReadOnly),
            ("having", "SELECT d.Label FROM dbo.Docs d GROUP BY d.Label HAVING max(JSON_VALUE(d.Secret, '$.a')) = 'x'", StatementPermissions.ReadOnly),
            ("order by", "SELECT d.Id FROM dbo.Docs d ORDER BY JSON_VALUE(d.Secret, '$.a')", StatementPermissions.ReadOnly),
            ("join on", "SELECT d.Id FROM dbo.Docs d JOIN dbo.Other o ON JSON_VALUE(d.Secret, '$.a') = o.Label", StatementPermissions.ReadOnly),
            ("cte", "WITH c AS (SELECT d.Secret AS s FROM dbo.Docs d) SELECT JSON_VALUE(c.s, '$.a') AS v FROM c", StatementPermissions.ReadOnly),
            ("derived table", "SELECT JSON_VALUE(x.s, '$.a') AS v FROM (SELECT d.Secret AS s FROM dbo.Docs d) x", StatementPermissions.ReadOnly),
            ("derived table order by", "SELECT x.Id FROM (SELECT d.Id, d.Secret AS s FROM dbo.Docs d) x ORDER BY JSON_VALUE(x.s, '$.a')", StatementPermissions.ReadOnly),
            ("correlated scalar subquery", "SELECT (SELECT max(JSON_VALUE(d.Secret, '$.a')) FROM dbo.Other o) AS v FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("exists subquery", "SELECT d.Id FROM dbo.Docs d WHERE EXISTS (SELECT 1 FROM dbo.Other o WHERE JSON_EXISTS(d.Secret, '$.a'))", StatementPermissions.ReadOnly),
            ("in subquery", "SELECT o.Id FROM dbo.Other o WHERE o.Label IN (SELECT JSON_VALUE(d.Secret, '$.a') FROM dbo.Docs d)", StatementPermissions.ReadOnly),
            ("set operation arm", "SELECT o.Label AS v FROM dbo.Other o UNION ALL SELECT JSON_VALUE(d.Secret, '$.a') FROM dbo.Docs d", StatementPermissions.ReadOnly),
            ("insert select", "INSERT INTO dbo.Other (Id, Label) SELECT d.Id, JSON_VALUE(d.Secret, '$.a') FROM dbo.Docs d", StatementPermissions.Insert),
            ("update set", "UPDATE dbo.Docs SET Label = JSON_VALUE(Secret, '$.a') WHERE Id = 1", StatementPermissions.Update),
            ("update where", "UPDATE dbo.Docs SET Label = 'x' WHERE Id = 1 AND JSON_EXISTS(Secret, '$.a')", StatementPermissions.Update),
            ("delete where", "DELETE FROM dbo.Docs WHERE Id = 1 AND JSON_EXISTS(Secret, '$.a')", StatementPermissions.Delete),
        };

        foreach (var dialect in SupportedDialects)
        {
            foreach (var (name, sql, statements) in positions)
            {
                yield return [dialect, name, sql, statements];
            }
        }
    }

    [Theory, MemberData(nameof(MaskedPositions))]
    public void MaskedColumnInTheJsonArgument_IsRefusedInEveryPosition(TargetSqlDialect dialect, string position, string sql, StatementPermissions statements)
    {
        _ = position;
        var failure = Record.Exception(() => Compile(dialect, sql, MaskSecret(), statements, SqlServerVersion.Sql2022));
        Assert.True(failure is MaskedColumnPredicateException, $"{failure?.GetType().Name}: {failure?.Message}");

        // the same statement over the unmasked column compiles: the refusal is about the mask, not the shape
        Assert.NotNull(Compile(dialect, sql.Replace("Secret", "Payload", StringComparison.Ordinal), MaskSecret(), statements, SqlServerVersion.Sql2022));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void EveryMaskKind_GivesTheSameRefusal(TargetSqlDialect dialect)
    {
        foreach (var kind in Enum.GetValues<MaskKind>())
        {
            Assert.Throws<MaskedColumnPredicateException>(() => Compile(dialect, "SELECT JSON_VALUE(d.Secret, '$.a') AS v FROM dbo.Docs d", MaskSecret(kind)));
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void MaskedColumnProjectedBesideTheJsonFunction_StaysMasked(TargetSqlDialect dialect)
    {
        // the mask itself is untouched: a masked column outside the JSON argument keeps its mask, the JSON function reads only unmasked input
        Assert.NotNull(Compile(dialect, "SELECT d.Secret, JSON_VALUE(d.Payload, '$.a') AS v FROM dbo.Docs d", MaskSecret(MaskKind.Nullify)));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void Merge_IsRefused_WithOrWithoutAMaskedJsonArgument(TargetSqlDialect dialect)
    {
        string sql = "MERGE INTO dbo.Docs t USING dbo.Other s ON t.Id = s.Id WHEN MATCHED AND JSON_EXISTS(s.Payload, '$.a') THEN UPDATE SET Label = 'x'";
        // MERGE is refused for governed writes as a whole (WP-SIMPL-45 D-45-4), so a JSON function never reaches a MERGE clause.
        Assert.ThrowsAny<SecurityException>(() => Compile(dialect, sql, MaskSecret(), JsonFunctionTestSupport.AllDml, SqlServerVersion.Sql2022));
        Assert.ThrowsAny<SecurityException>(() => Compile(dialect, sql.Replace("s.Payload", "t.Secret", StringComparison.Ordinal), MaskSecret(), JsonFunctionTestSupport.AllDml, SqlServerVersion.Sql2022));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void DeniedColumn_IsNeverReadFromTheTable(TargetSqlDialect dialect)
    {
        // A denied column is absent from the catalog the compiler receives: the secured derived table never projects it, so the statement cannot
        // read it (the executor answers the denied/unknown column code).
        string sql = Compile(dialect, "SELECT JSON_VALUE(d.Salary, '$.a') AS v FROM dbo.Docs d").Sql;
        int inner = sql.IndexOf("FROM (SELECT", StringComparison.Ordinal);
        Assert.True(inner >= 0, sql);
        string innerProjection = sql[inner..sql.IndexOf("FROM", inner + 5, StringComparison.Ordinal)];
        Assert.DoesNotContain("Salary", innerProjection, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> RejectedPaths() => new[]
    {
        // injection attempts
        "$.a' OR 1=1 --", "$.a''", "$.\"a''b\"", "$.\"a\\\"b\"", "$.a;DROP TABLE x", "$.a/*c*/", "$.a--", "$.\"a;b\"", "$.\"a$b\"",
        // outside the subset
        "$..a", "$.a ? (@ > 1)", "$.*", "$[*]", "$.a[*]", "$[last]", "$.a[last]", "strict $.a", "STRICT $.a", "LAX $.a", "lax", "$.a.size()",
        "$.a.type()", "$.a[-1]", "$.a[01]", "$.a[1 to 2]", "$.a[1,2]", "$[\"a\"]", "$.a[1234567890]", "$.\"a.b\"", "$.\"\"", "$.1a", "$.@a",
        "$.$a", "@.a", "$ .a", "$.a ", " $.a", "$.a[0", "$.\"a", "a", "", "$.a ? (exists(@.b))", "$var", "$.a.b + 1",
        "$.\"\u0001\"", "$.\"a b\"", "$.\"😀\"",
        "$" + string.Concat(Enumerable.Repeat(".a", SqlJsonPath.MaxSteps + 1)),
        "$.\"" + new string('a', SqlJsonPath.MaxNameLength + 1) + "\"",
    }.Select(p => new object[] { p });

    private static string Literal(string path) => "'" + path.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static Exception? BuildFailure(string sql)
    {
        return Record.Exception(() =>
        {
            var (tree, _) = Engine.Parse(sql.AsMemory(), SqlTokenSecurityOptions.None);
            new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false }.WithRejectionDetailsExposed().WithJsonFunctionsAllowed()).BuildStatement(tree);
        });
    }

    [Theory, MemberData(nameof(RejectedPaths))]
    public void PathOutsideTheSubset_IsRefused_WithoutEchoingThePath(string path)
    {
        foreach (string sql in new[]
                 {
                     $"SELECT JSON_VALUE(payload, {Literal(path)}) FROM t",
                     $"SELECT id FROM t WHERE JSON_EXISTS(payload, {Literal(path)})",
                 })
        {
            var failure = BuildFailure(sql);
            Assert.NotNull(failure);
            if (failure is AstBuildException ex)
            {
                Assert.Contains(ex.PublicConstruct, new[] { SqlConstructCatalog.JsonValue, SqlConstructCatalog.JsonExists });
                if (path.Trim().Length > 1)
                {
                    Assert.DoesNotContain(path.Trim(), ex.Message, StringComparison.Ordinal);
                }
            }
            else
            {
                // a lexer-level refusal (for example an unterminated literal) is fail closed as well
                Assert.IsNotType<NullReferenceException>(failure);
                Assert.IsNotType<InvalidCastException>(failure);
            }
        }
    }

    [Theory]
    [InlineData("$", "$")]
    [InlineData("lax $", "$")]
    [InlineData("lax   $.a", "$.\"a\"")]
    [InlineData("$.a.b_c.D9", "$.\"a\".\"b_c\".\"D9\"")]
    [InlineData("$.\"first name\".\"x-y\"", "$.\"first name\".\"x-y\"")]
    [InlineData("$.\"Größe\"", "$.\"Größe\"")]
    [InlineData("$[0].a[12][999999999]", "$[0].\"a\"[12][999999999]")]
    public void PathInsideTheSubset_IsCanonicalized(string path, string canonical)
    {
        Assert.Equal(canonical, SqlJsonPath.TryCanonicalize(path, out _));
        Assert.Equal(canonical, SqlJsonPath.Canonical(SqlJsonPath.Parse(canonical)));
    }

    [Theory]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' PASSING 1 AS x) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload FORMAT JSON, '$.a') FROM t")]
    [InlineData("SELECT JSON_VALUE(payload FORMAT JSON ENCODING UTF8, '$.a') FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' AS p) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' ERROR ON ERROR) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' ERROR ON EMPTY) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' DEFAULT 'x' ON EMPTY) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' DEFAULT 'x' ON ERROR) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' NULL ON EMPTY ERROR ON ERROR) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING varchar(10)) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING timestamp) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING json) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING varbinary) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING real) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING decimal) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING decimal(39,0)) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING decimal(5,6)) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING decimal(0,0)) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, '$.a' RETURNING array(integer)) FROM t")]
    [InlineData("SELECT JSON_VALUE(payload, U&'$.a') FROM t")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a' TRUE ON ERROR)")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a' UNKNOWN ON ERROR)")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a' ERROR ON ERROR)")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a' PASSING 1 AS x)")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload FORMAT JSON, '$.a')")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a' AS p)")]
    [InlineData("SELECT JSON_VALUE((SELECT max(payload) FROM u), '$.a') FROM t")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(CASE WHEN EXISTS (SELECT 1 FROM u) THEN payload END, '$.a')")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(coalesce(payload, (SELECT max(payload) FROM u)), '$.a')")]
    public void ClauseOrArgumentOutsideTheSubset_IsRefusedAndNamed(string sql)
    {
        var failure = Assert.IsType<AstBuildException>(BuildFailure(sql));
        Assert.Contains(failure.PublicConstruct, new[] { SqlConstructCatalog.JsonValue, SqlConstructCatalog.JsonExists });
    }

    [Theory]
    [InlineData("SELECT JSON_VALUE(payload, '$.a') FROM t")]
    [InlineData("SELECT id FROM t WHERE JSON_EXISTS(payload, '$.a')")]
    public void ParsersOtherThanTheGovernedCompiler_KeepRefusing(string sql)
    {
        var (tree, _) = Engine.Parse(sql.AsMemory(), SqlTokenSecurityOptions.None);
        Assert.Throws<AstBuildException>(() => new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false }).BuildStatement(tree));
    }

    [Theory]
    [InlineData("JSON_EXISTS(Status, '$.a')")]
    [InlineData("JSON_VALUE(Status, '$.a') = 'x'")]
    public void RowPolicy_WithAJsonFunction_IsRefusedAndUnnamed(string policy)
    {
        var parser = new PolicyExpressionParser(Engine);
        var context = PolicyFixtures.Context(PolicyFixtures.Orders).Build();
        var ex = Assert.ThrowsAny<SecurityException>(() => parser.Parse(policy, context));
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            Assert.False(current is AstBuildException { PublicConstruct: not null } or AstBuildException { Line: not null });
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void InjectedPredicate_WithAHandBuiltJsonNode_FailsTheCoverageProof(TargetSqlDialect dialect)
    {
        // the policy parser refuses the syntax; a predicate built in code that holds the node anyway never reaches the database
        var filters = new DictPolicyProvider();
        filters.NoPolicy.Add(Other);
        filters.Predicates[Docs] = PolicyPredicate.Create(
            new JsonExistsExpression(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("Payload", true) })), "$.\"a\""),
            new Dictionary<string, PolicyValue>());
        var request = Request(dialect, sqlServerVersion: SqlServerVersion.Sql2022) with
        {
            Policy = Request(dialect).Policy with { RowFilters = filters }
        };

        Assert.ThrowsAny<SecurityException>(() => Engine.Compile("SELECT d.Id FROM dbo.Docs d".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public void AstReflectionWalk_ReachesTheJsonArgument()
    {
        var column = new ColumnReference(new SqlQualifiedName("Secret"));
        var tree = new BinaryExpression(new JsonValueExpression(column, "$.\"a\""), BinaryOperator.Equal, new JsonExistsExpression(column, "$"));
        Assert.Equal(2, TrinoSqlEngine.Ast.Security.AstReflection.Collect<ColumnReference>(tree).Count);
        Assert.Equal(2, tree.EnumerateChildren().SelectMany(c => c.EnumerateChildren()).OfType<ColumnReference>().Count());
    }

    [Fact]
    public void RowPolicy_OnAnUnfencedDialect_RefusesTheJsonFunctions_AndAFencedDialectAcceptsThem()
    {
        // JSON text that does not parse raises a data-dependent error on the backend; DuckDB has no evaluation fence (#1038), so under a row policy
        // the function could observe hidden rows and is refused there.
        CompileRequest WithRowPolicy(TargetSqlDialect dialect)
        {
            var filters = new DictPolicyProvider();
            filters.NoPolicy.Add(Other);
            filters.Predicates[Docs] = PolicyPredicate.Create(
                new BinaryExpression(
                    new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("TenantId", true) })),
                    BinaryOperator.Equal,
                    new PolicyParameterExpression("__pol_tenant", TrinoSqlEngine.Ast.Emit.SqlParameterType.String)),
                new Dictionary<string, PolicyValue> { ["__pol_tenant"] = new("acme", TrinoSqlEngine.Ast.Emit.SqlParameterType.String) });
            return Request(dialect) with { Policy = Request(dialect).Policy with { RowFilters = filters } };
        }

        const string Sql = "SELECT d.Id FROM dbo.Docs d WHERE JSON_VALUE(d.Payload, '$.a') = 'x'";
        Assert.ThrowsAny<SecurityException>(() => Engine.Compile(Sql.AsMemory(), WithRowPolicy(TargetSqlDialect.DuckDb), CancellationToken.None));
        Assert.NotNull(Engine.Compile(Sql.AsMemory(), WithRowPolicy(TargetSqlDialect.PostgreSql), CancellationToken.None));
    }

    [Theory]
    [InlineData("$.a")]
    [InlineData("$.\"a'\"")]
    [InlineData("lax $")]
    [InlineData("$.\"a\" ? (@ > 1)")]
    public void Nodes_AcceptOnlyTheCanonicalPath(string path)
    {
        var input = new ColumnReference(new SqlQualifiedName("Payload"));
        Assert.Throws<ArgumentException>(() => new JsonValueExpression(input, path));
        Assert.Throws<ArgumentException>(() => new JsonExistsExpression(input, path));
    }

    [Theory]
    [InlineData("VARCHAR")]
    [InlineData("int")]
    [InlineData("decimal(10, 2)")]
    [InlineData("timestamp")]
    public void Nodes_AcceptOnlyACanonicalReturningType(string type)
    {
        var input = new ColumnReference(new SqlQualifiedName("Payload"));
        Assert.Throws<ArgumentException>(() => new JsonValueExpression(input, "$", type));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void DelimitedGenericCall_NeverReachesTheBackend(TargetSqlDialect dialect)
    {
        // a quoted spelling parses as a plain function call; it must never pass through as the backend's own JSON function
        Assert.ThrowsAny<Exception>(() => Compile(dialect, "SELECT \"json_value\"(d.Payload, '$.a') AS v FROM dbo.Docs d"));
        Assert.ThrowsAny<Exception>(() => Compile(dialect, "SELECT \"json_exists\"(d.Payload, '$.a') AS v FROM dbo.Docs d"));
    }

    [Theory]
    [InlineData("$.a' OR 1=1 --")]
    [InlineData("$.\"a''b\"")]
    [InlineData("$.a ? (@ like_regex \"x\")")]
    public void InjectionAttempt_IsRefusedByTheGovernedCompilerOnEveryDialect(string path)
    {
        foreach (var dialect in AllDialects)
        {
            var failure = Record.Exception(() => Compile(dialect, $"SELECT JSON_VALUE(d.Payload, {Literal(path)}) AS v FROM dbo.Docs d", sqlServerVersion: SqlServerVersion.Sql2022));
            Assert.NotNull(failure);
            Assert.IsAssignableFrom<Exception>(failure);
            Assert.DoesNotContain(path, failure.Message, StringComparison.Ordinal);
        }
    }
}
