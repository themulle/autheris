using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>Trino log(b, x) and ln(x) on SQL Server, and rejection of non-binary log on every dialect (issue 1555).</summary>
[Trait("Category", "Security")]
public sealed class LogFunctionDialectTests
{
    private static string Sql(TargetSqlDialect dialect, string sql) => CompilerTestHelpers.Generate(dialect, sql).Sql;

    [Fact]
    public void SqlServer_Log_TwoArgs_EmitsBaseSecond()
    {
        string sql = Sql(TargetSqlDialect.SqlServer, "SELECT log(2, a) AS r FROM t");

        Assert.Matches(@"LOG\(\[a\], @p0\)", sql);
        Assert.DoesNotContain("LN(", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SqlServer_Ln_EmitsLog()
    {
        string sql = Sql(TargetSqlDialect.SqlServer, "SELECT ln(a) AS r FROM t");

        Assert.Contains("LOG([a])", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("LN(", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql, "SELECT log(a) AS r FROM t")]
    [InlineData(TargetSqlDialect.SqlServer, "SELECT log(a) AS r FROM t")]
    [InlineData(TargetSqlDialect.DuckDb, "SELECT log(a) AS r FROM t")]
    [InlineData(TargetSqlDialect.Oracle, "SELECT log(a) AS r FROM t")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT log(a) AS r FROM t")]
    [InlineData(TargetSqlDialect.PostgreSql, "SELECT log(2, a, 3) AS r FROM t")]
    [InlineData(TargetSqlDialect.SqlServer, "SELECT log(2, a, 3) AS r FROM t")]
    [InlineData(TargetSqlDialect.DuckDb, "SELECT log(2, a, 3) AS r FROM t")]
    [InlineData(TargetSqlDialect.Oracle, "SELECT log(2, a, 3) AS r FROM t")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT log(2, a, 3) AS r FROM t")]
    public void AllDialects_Log_NonTwoArgs_Throws(TargetSqlDialect dialect, string sql)
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Sql(dialect, sql));

        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
    }

    [Fact]
    public void SqlServer_RowPolicy_Log_EmitsBaseSecond()
    {
        var predicate = PolicyPredicate.Create(
            new BinaryExpression(
                new FunctionCallExpression(
                    new SqlQualifiedName("log"),
                    new Expression[]
                    {
                        new PolicyParameterExpression("__pol_b", SqlParameterType.Int32),
                        new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("Amount", true) }))
                    }),
                BinaryOperator.GreaterThanOrEqual,
                new PolicyParameterExpression("__pol_min", SqlParameterType.Int32)),
            new Dictionary<string, PolicyValue>
            {
                ["__pol_b"] = new("2", SqlParameterType.Int32),
                ["__pol_min"] = new("3", SqlParameterType.Int32)
            });
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Orders] = predicate;
        rowFilters.NoPolicy.Add(Entitlements);
        rowFilters.NoPolicy.Add(Lookup);
        var request = new CompileRequest
        {
            TargetDialect = TargetSqlDialect.SqlServer,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowedFunctions = SqlFunctionAllowlists.Build(TargetSqlDialect.SqlServer, null),
            Policy = new GovernancePolicy
            {
                RowFilters = rowFilters,
                Masks = new DictMaskProvider(),
                Catalog = Catalog(),
                Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
            }
        };

        string sql = new FastSqlEngine().Compile("SELECT Id FROM Orders".AsMemory(), request, CancellationToken.None).Sql;

        Assert.Matches(@"LOG\(\S*Amount\S*, @\w+\) >= @\w+", sql);
        Assert.DoesNotContain("LN(", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PostgreSql_Log_TwoArgs_KeepsBaseFirst()
    {
        string sql = Sql(TargetSqlDialect.PostgreSql, "SELECT log(2, a) AS r FROM t");

        Assert.Contains("LOG(", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("LOG(a", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void SqlServer_Log10_Unchanged()
    {
        string sql = Sql(TargetSqlDialect.SqlServer, "SELECT log10(a) AS r FROM t");

        Assert.Contains("LOG10(", sql, StringComparison.Ordinal);
    }
}
