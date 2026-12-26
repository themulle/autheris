using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using System.Text.RegularExpressions;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Conformance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>SQL Server before 2022 has no GREATEST/LEAST; greatest/least must also carry Trino NULL semantics on every dialect.</summary>
[Trait("Category", "SqlGate")]
public class SqlServerPortableSqlTests
{
    private static readonly TargetSqlDialect[] OtherDialects =
    [
        TargetSqlDialect.PostgreSql, TargetSqlDialect.DuckDb, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks
    ];

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(new[] { new SqlIdentifier(name, true) }));

    private static PolicyParameterExpression P(string name) => new(name, SqlParameterType.Int32, ParameterOrigin.Mask);

    private static CompiledSql Sql(string sql) => CompilerTestHelpers.GenerateSqlServer(sql);

    private static CompiledSql MaskSql()
    {
        var mask = new MaskExpression(MaskKind.PartialMask, Col("Email"), new MaskArguments(
            KeepPrefix: P("m_p"), KeepSuffix: P("m_s"), MaskChar: new PolicyParameterExpression("m_c", SqlParameterType.String, ParameterOrigin.Mask)),
            "nvarchar(200)");
        var stmt = new SelectStatement(null,
            new QuerySpecification(false,
                new SelectItem[] { new ColumnSelectItem(mask, new SqlIdentifier("Email", true)) },
                new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("dbo", true), new SqlIdentifier("t", true) }), null),
                null, null, null), null, null);
        return CompilerTestHelpers.GenerateSqlServer(stmt, new Dictionary<string, PolicyValue>
        {
            ["m_p"] = new(2, SqlParameterType.Int32), ["m_s"] = new(4, SqlParameterType.Int32), ["m_c"] = new("*", SqlParameterType.String)
        });
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_PartialMask_UsesCaseClamp_NoGreatest()
    {
        var c = MaskSql();
        Assert.DoesNotContain("GREATEST", c.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LEFT([Email], CASE WHEN CAST(@p0 AS int) > 0 THEN CAST(@p0 AS int) ELSE 0 END)", c.Sql);
        Assert.Contains("RIGHT([Email], CASE WHEN CAST(@p1 AS int) > 0 THEN CAST(@p1 AS int) ELSE 0 END)", c.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_PartialMask_ReusesBoundMarkers_NoExtraParameters()
    {
        var c = MaskSql();
        Assert.Equal(3, c.Parameters.Length);
        Assert.DoesNotContain("@p3", c.Sql);
        Assert.Equal(["@p0", "@p1", "@p2"], c.Parameters.Select(p => p.Marker).ToArray());
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_Least_CompileToNullPropagatingCase()
    {
        var g = Sql("SELECT greatest(a, b, c) AS r FROM t");
        Assert.DoesNotContain("GREATEST(", g.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SELECT CASE WHEN ([a]) IS NULL OR ([b]) IS NULL OR ([c]) IS NULL THEN NULL " +
                        "WHEN ([a]) >= ([b]) AND ([a]) >= ([c]) THEN ([a]) WHEN ([b]) >= ([c]) THEN ([b]) ELSE ([c]) END AS [r]", g.Sql);

        var l = Sql("SELECT LEAST(a, b) AS r FROM t");
        Assert.DoesNotContain("LEAST(", l.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CASE WHEN ([a]) IS NULL OR ([b]) IS NULL THEN NULL WHEN ([a]) <= ([b]) THEN ([a]) ELSE ([b]) END", l.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OtherDialects_Greatest_Least_EmitNullGuardAroundNativeFunction()
    {
        foreach (var dialect in OtherDialects)
        {
            var g = CompilerTestHelpers.Generate(dialect, "SELECT greatest(a, b) AS r FROM t").Sql;
            var l = CompilerTestHelpers.Generate(dialect, "SELECT least(a, b, c) AS r FROM t").Sql;
            Assert.Matches(new Regex(@"CASE WHEN \(.*a.*\) IS NULL OR \(.*b.*\) IS NULL THEN NULL ELSE GREATEST\(.*a.*, .*b.*\) END", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), g);
            Assert.Matches(new Regex(@"IS NULL OR \(.*c.*\) IS NULL THEN NULL ELSE LEAST\(", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), l);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_SingleArgument_EmitsParenthesizedArgument()
    {
        var c = Sql("SELECT greatest(a) AS r FROM t");
        Assert.Contains("SELECT ([a]) AS [r]", c.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_MoreThanCapArguments_Throws()
    {
        Sql("SELECT greatest(a1, a2, a3, a4, a5, a6, a7, a8) AS r FROM t");
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a1, a2, a3, a4, a5, a6, a7, a8, a9) AS r FROM t"));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            CompilerTestHelpers.Generate(TargetSqlDialect.PostgreSql, "SELECT least(a1, a2, a3, a4, a5, a6, a7, a8, a9) AS r FROM t"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_NestedExpansionOverBudget_Throws()
    {
        // Two nested calls of eight arguments: 9 x 9 emitted copies of the innermost argument.
        const string inner = "greatest(a1, a2, a3, a4, a5, a6, a7, a8)";
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() =>
            Sql($"SELECT greatest({inner}, b2, b3, b4, b5, b6, b7, b8) AS r FROM t"));
        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);

        // The inner call under another function still counts.
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            Sql($"SELECT greatest(abs({inner}), b2, b3, b4, b5, b6, b7, b8) AS r FROM t"));

        // Guard form: seven nested levels give 2^7 = 128 copies.
        string deep = "a";
        for (int i = 0; i < 7; i++) deep = $"greatest({deep}, b)";
        Assert.Throws<SqlCompileNotSupportedException>(() => CompilerTestHelpers.Generate(TargetSqlDialect.PostgreSql, $"SELECT {deep} AS r FROM t"));

        // Counter case: small nesting still compiles.
        var ok = Sql("SELECT greatest(greatest(a, b), c) AS r FROM t");
        Assert.DoesNotContain("GREATEST(", ok.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ELSE ([c]) END", ok.Sql);
    }

    private static SelectStatement SelectOf(Expression expression) => new(null,
        new QuerySpecification(false,
            new SelectItem[] { new ColumnSelectItem(expression, new SqlIdentifier("r", true)) },
            new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("t", true) }), null),
            null, null, null), null, null);

    private static FunctionCallExpression Call(bool quoted, params string[] nameParts) => new(
        new SqlQualifiedName(nameParts.Select((n, i) => new SqlIdentifier(n, quoted && i == nameParts.Length - 1)).ToArray()),
        new Expression[] { Col("a"), Col("b") });

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_QuotedOrQualifiedName_NeverEmitsNative()
    {
        // The AST builder already rejects delimited function names; the generator must not depend on that.
        Assert.ThrowsAny<System.Security.SecurityException>(() => Sql("SELECT \"greatest\"(a, b) AS r FROM t"));

        foreach (string name in new[] { "greatest", "LEAST" })
        {
            var quoted = CompilerTestHelpers.GenerateSqlServer(SelectOf(Call(true, name)));
            Assert.DoesNotContain("GREATEST(", quoted.Sql, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("LEAST(", quoted.Sql, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("IS NULL THEN NULL", quoted.Sql);

            Assert.Throws<SqlCompileNotSupportedException>(() => CompilerTestHelpers.GenerateSqlServer(SelectOf(Call(false, "sys", name))));
            Assert.Throws<SqlCompileNotSupportedException>(() => CompilerTestHelpers.GenerateSqlServer(SelectOf(Call(true, "dbo", name))));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OtherDialects_Greatest_QuotedName_EmitsNullGuard()
    {
        var sql = CompilerTestHelpers.Generate(TargetSqlDialect.PostgreSql, SelectOf(Call(true, "greatest"))).Sql;
        Assert.Contains("IS NULL OR", sql);
        Assert.Contains("THEN NULL ELSE", sql);
        Assert.Throws<SqlCompileNotSupportedException>(() =>
            CompilerTestHelpers.Generate(TargetSqlDialect.PostgreSql, SelectOf(Call(false, "pg_catalog", "greatest"))));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_DistinctFilterOver_Throws()
    {
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(DISTINCT a, b) AS r FROM t"));
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a, b) FILTER (WHERE c > 1) AS r FROM t"));
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a, b) OVER (PARTITION BY c) AS r FROM t"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_SubqueryOrNondeterministicArgument_Throws()
    {
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a, (SELECT max(x) FROM u)) AS r FROM t"));
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a, random()) AS r FROM t"));
        Assert.Throws<SqlCompileNotSupportedException>(() => Sql("SELECT greatest(a, CAST(random() AS bigint) + 1) AS r FROM t"));

        // Counter case: aggregates are deterministic per group and stay allowed.
        var ok = Sql("SELECT greatest(max(a), max(b)) AS r FROM t");
        Assert.DoesNotContain("GREATEST(", ok.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("MAX([a])", ok.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_Greatest_ExpandedLiterals_ReuseBoundMarkers()
    {
        // The MaxParameterBudget cannot be exceeded through greatest/least: each emitted copy of a literal reuses the marker it was bound to,
        // so the parameter count equals the number of distinct literals, not the number of emitted copies.
        var c = Sql("SELECT greatest(1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008) AS r FROM t");
        Assert.Equal(8, c.Parameters.Length);
        Assert.DoesNotContain("1001", c.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_TwoArgLtrimRtrimTrim_Throws()
    {
        foreach (string f in new[] { "ltrim", "rtrim" })
        {
            Assert.Throws<SqlCompileNotSupportedException>(() => Sql($"SELECT {f}(a, 'x') AS r FROM t"));
        }

        // The AST builder turns the two-argument trim into TRIM(chars FROM x), which SQL Server supports from 2017 (no 2022-only form).
        Assert.Contains("TRIM(@p0 FROM [a])", Sql("SELECT trim(a, 'x') AS r FROM t").Sql);

        Assert.Contains("LTRIM([a])", Sql("SELECT ltrim(a) AS r FROM t").Sql);
        Assert.Contains("RTRIM([a])", Sql("SELECT rtrim(a) AS r FROM t").Sql);
        Assert.Contains("TRIM([a])", Sql("SELECT trim(a) AS r FROM t").Sql);
    }

    private static readonly Regex[] Tokens2022 = new[]
    {
        @"GREATEST\(", @"LEAST\(", @"DATETRUNC\(", @"IS\s+DISTINCT\s+FROM", @"IS\s+NOT\s+DISTINCT\s+FROM", @"DATE_BUCKET\(", @"GENERATE_SERIES\(",
        @"JSON_OBJECT\(", @"JSON_ARRAY\(", @"APPROX_PERCENTILE", @"WINDOW\s", @"IGNORE\s+NULLS", @"BIT_COUNT\(", @"LEFT_SHIFT\(", @"RIGHT_SHIFT\(",
        @"JSON_PATH_EXISTS\("
    }.Select(p => new Regex(@"(?<![A-Za-z0-9_\[])" + p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))).ToArray();

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServer_AllConformanceOutputs_ContainNo2022OnlyTokens()
    {
        var cases = ConformanceStore.Load("SqlServer").Cases.Where(x => x.Outcome == "ok" && x.Expected != null).ToList();
        Assert.True(cases.Count >= ConformanceDialects.MinCasesPerDialect);
        var offenders = cases.Where(x => Tokens2022.Any(t => t.IsMatch(x.Expected!))).Select(x => x.Id).ToList();
        Assert.True(offenders.Count == 0, "SQL Server conformance outputs with 2022-only tokens: " + string.Join(", ", offenders));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RowPolicy_GreatestLeast_NullArgument_RowFilterRejectsRow_AllDialects()
    {
        foreach (string function in new[] { "greatest", "least" })
        {
            foreach (var dialect in Enum.GetValues<TargetSqlDialect>().Where(d => d != TargetSqlDialect.Ansi))
            {
                var predicate = PolicyPredicate.Create(
                    new BinaryExpression(
                        new FunctionCallExpression(new SqlQualifiedName(function),
                            new Expression[] { Col("Id"), new PolicyParameterExpression("__pol_b", SqlParameterType.Int32) }),
                        BinaryOperator.LessThanOrEqual, new PolicyParameterExpression("__pol_a", SqlParameterType.Int32)),
                    new Dictionary<string, PolicyValue>
                    {
                        ["__pol_a"] = new(3, SqlParameterType.Int32), ["__pol_b"] = new(1, SqlParameterType.Int32)
                    });
                var rowFilters = new DictPolicyProvider();
                rowFilters.Predicates[Orders] = predicate;
                var request = new CompileRequest
                {
                    TargetDialect = dialect,
                    TokenGuards = SqlTokenSecurityOptions.Strict,
                    Policy = new GovernancePolicy
                    {
                        RowFilters = rowFilters,
                        Masks = new DictMaskProvider(),
                        Catalog = Catalog()                    }
                };

                string sql = new FastSqlEngine().Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None).Sql;
                Assert.True(Regex.IsMatch(sql, @"IS NULL OR .*IS NULL THEN NULL", RegexOptions.None, TimeSpan.FromSeconds(1)),
                    $"{dialect}/{function}: row filter lacks the NULL guard: {sql}");
                if (dialect != TargetSqlDialect.SqlServer)
                {
                    Assert.Contains(function.ToUpperInvariant() + "(", sql, StringComparison.Ordinal);
                }
            }
        }
    }

    [Theory]
    [InlineData("SELECT a, b FROM t ORDER BY 2 DESC NULLS FIRST", "CASE WHEN [b] IS NULL THEN 0 ELSE 1 END, 2 DESC")]
    [InlineData("SELECT a, b AS c FROM t ORDER BY c DESC NULLS FIRST", "CASE WHEN [b] IS NULL THEN 0 ELSE 1 END, [c] DESC")]
    [InlineData("SELECT a, b FROM t ORDER BY 1 ASC NULLS LAST", "CASE WHEN [a] IS NULL THEN 1 ELSE 0 END, 1 ASC")]
    public void NullPlacement_OfAnOutputPositionOrAlias_TestsTheProjectedExpression(string sql, string expected)
    {
        var compiled = Sql(sql);

        Assert.Contains(expected, compiled.Sql);
    }

    /// <summary>A window sorts by source columns, a subquery by its own select list; only the ORDER BY of a statement may name its output columns.</summary>
    [Theory]
    [InlineData("SELECT COALESCE(a, 0) AS a, RANK() OVER (ORDER BY a DESC NULLS FIRST) AS r FROM t", "OVER (ORDER BY CASE WHEN [a] IS NULL THEN 0 ELSE 1 END, [a] DESC)")]
    [InlineData("SELECT ROW_NUMBER() OVER (ORDER BY a NULLS LAST) AS a FROM t", "OVER (ORDER BY CASE WHEN [a] IS NULL THEN 1 ELSE 0 END, [a] ASC) AS [a]")]
    [InlineData("SELECT x.a AS b FROM t x CROSS JOIN LATERAL (SELECT y.c FROM t y ORDER BY b NULLS LAST LIMIT 1) l", "ORDER BY CASE WHEN [b] IS NULL THEN 1 ELSE 0 END, [b] ASC")]
    [InlineData("SELECT x.a FROM t x CROSS JOIN LATERAL (SELECT y.c AS k FROM t y ORDER BY k NULLS LAST LIMIT 1) l", "ORDER BY CASE WHEN [y].[c] IS NULL THEN 1 ELSE 0 END, [k] ASC")]
    [InlineData("SELECT b AS c, (SELECT MAX(q.a) FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY c NULLS LAST) AS n FROM t) q) AS m FROM t ORDER BY c NULLS LAST", "ORDER BY CASE WHEN [b] IS NULL THEN 1 ELSE 0 END, [c] ASC")]
    public void NullPlacement_NamesOutputColumnsOnlyInTheOrderOfTheStatementItself(string sql, string expected)
    {
        Assert.Contains(expected, Sql(sql).Sql);
    }

    /// <summary>Distinct rows and the rows of a set operation are sorted by output columns only, so a CASE for the NULL rows cannot be executed.</summary>
    [Theory]
    [InlineData("SELECT DISTINCT b AS c FROM t ORDER BY c NULLS LAST")]
    [InlineData("SELECT DISTINCT a FROM t ORDER BY a DESC NULLS FIRST")]
    [InlineData("SELECT a FROM t UNION SELECT b FROM t ORDER BY a NULLS LAST")]
    [InlineData("SELECT a FROM t UNION SELECT b FROM t ORDER BY 1 NULLS LAST")]
    [InlineData("SELECT x.a FROM t x CROSS JOIN LATERAL (SELECT DISTINCT y.b FROM t y ORDER BY y.b NULLS LAST LIMIT 1) l")]
    public void NullPlacement_OfDistinctRowsAndSetOperations_IsRefused(string sql)
    {
        Assert.Contains("put the query into a subquery", Assert.Throws<TrinoSqlEngine.Ast.Builder.AstBuildException>(() => Sql(sql)).Message);
    }

    [Theory]
    [InlineData("SELECT DISTINCT b AS c FROM t ORDER BY c NULLS FIRST", "ORDER BY [c] ASC")]
    [InlineData("SELECT DISTINCT a FROM t ORDER BY a DESC NULLS LAST", "ORDER BY [a] DESC")]
    [InlineData("SELECT q.a FROM (SELECT DISTINCT a FROM t) q ORDER BY q.a NULLS LAST", "ORDER BY CASE WHEN [q].[a] IS NULL THEN 1 ELSE 0 END, [q].[a] ASC")]
    public void NullPlacement_ThatTheDialectHasByDefaultOrOutsideOfASubquery_IsEmitted(string sql, string expected)
    {
        Assert.Contains(expected, Sql(sql).Sql);
    }

    [Fact]
    public void NullPlacement_OfAWindowPosition_IsRefused()
    {
        Assert.Throws<TrinoSqlEngine.Ast.Builder.AstBuildException>(() => Sql("SELECT b, RANK() OVER (ORDER BY 1 NULLS LAST) AS r FROM t"));
    }
}
