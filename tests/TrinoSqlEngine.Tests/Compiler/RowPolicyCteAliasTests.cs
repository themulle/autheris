using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Issue #1832: a CTE read under an alias keeps its column families under a row policy (recursive and non-recursive), and an alias that does
/// not name a CTE of the statement, or that shadows another one, never borrows a CTE's families.
/// </summary>
[Trait("Category", "SqlGate")]
public class RowPolicyCteAliasTests
{
    private readonly FastSqlEngine _engine = new();

    private static CompileRequest Request(TargetSqlDialect dialect)
    {
        // Orders carries the row policy "Region = 'EU'", so the row-policy guards judge every statement over it
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Orders] = ClientListHarness.OrdersRegionPolicy();
        rowFilters.NoPolicy.Add(Lookup);
        return new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowedFunctions = SqlFunctionAllowlists.Build(dialect, null),
            AllowRecursiveCte = true,
            Policy = new GovernancePolicy
            {
                RowFilters = rowFilters,
                Masks = new DictMaskProvider(),
                Catalog = Catalog()            }
        };
    }

    private CompiledSql Compile(string sql, TargetSqlDialect dialect) => _engine.Compile(sql.AsMemory(), Request(dialect), CancellationToken.None);

    private const string RecursiveWithAlias =
        "WITH RECURSIVE r (k) AS (" +
        "SELECT x.Id FROM (SELECT o.Id FROM Orders AS o ORDER BY o.Id LIMIT 1) AS x " +
        "UNION ALL " +
        "SELECT n.Id FROM (SELECT o.Id, ROW_NUMBER() OVER (ORDER BY o.Id) AS rn FROM Orders AS o JOIN r AS d ON o.Id > d.k) AS n WHERE n.rn = 1" +
        ") SELECT k FROM r";

    [Fact]
    public void Recursive_loose_index_scan_compared_under_an_alias_compiles()
    {
        // The statement of the issue; on SQL Server the unfenced recursive member is refused by the first guard stage for other reasons.
        Assert.False(string.IsNullOrEmpty(Compile(RecursiveWithAlias, TargetSqlDialect.PostgreSql).Sql));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    public void Recursive_cte_compared_under_an_alias_compiles(TargetSqlDialect dialect)
    {
        Assert.False(string.IsNullOrEmpty(Compile(
            "WITH RECURSIVE r (k) AS (SELECT Id FROM Orders WHERE Id = 1 UNION ALL SELECT e.OrderId FROM Entitlements AS e JOIN r AS d ON e.Id = d.k) SELECT k FROM r",
            dialect).Sql));
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    public void Cte_compared_under_an_alias_compiles(TargetSqlDialect dialect)
    {
        Assert.False(string.IsNullOrEmpty(Compile(
            "WITH c AS (SELECT Id AS k FROM Orders) SELECT e.Id FROM Entitlements AS e JOIN c AS a ON e.OrderId = a.k WHERE a.k > 3", dialect).Sql));
        Assert.False(string.IsNullOrEmpty(Compile(
            "WITH c AS (SELECT Id AS k FROM Orders) SELECT e.Id FROM Entitlements AS e JOIN c ON e.OrderId = c.k", dialect).Sql));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("mixed_family", "WITH c AS (SELECT Status AS s FROM Orders) SELECT o.Id FROM Orders AS o JOIN c AS a ON o.Id = a.s")]
    [InlineData("alias_shadows_other_cte", "WITH a AS (SELECT Id AS k FROM Orders), b AS (SELECT Status AS k FROM Orders) SELECT o.Id FROM Orders AS o JOIN b AS a ON o.Id = a.k")]
    [InlineData("qualified_name_is_not_the_cte", "WITH Lookup AS (SELECT Id AS Code FROM Orders) SELECT o.Id FROM Orders AS o JOIN dbo.Lookup AS l ON o.Id = l.Code")]
    [InlineData("recursive_mixed_family", "WITH RECURSIVE r (k, s) AS (SELECT Id, Status FROM Orders WHERE Id = 1 UNION ALL SELECT o.Id, o.Status FROM Orders AS o JOIN r AS d ON o.Id = d.s) SELECT k FROM r")]
    public void Alias_never_borrows_wrong_or_unknown_families(string item, string sql)
    {
        Assert.NotNull(item);
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.SqlServer));
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.PostgreSql));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Alias_of_a_cte_reused_after_a_derived_table_of_the_same_name_keeps_only_agreeing_families()
    {
        // The derived table x (text) and the CTE read as x (numeric) disagree on k: the comparison is refused, never judged by either alone.
        Assert.Throws<RowPolicyExpressionRejectedException>(() => Compile(
            "WITH c AS (SELECT Id AS k FROM Orders) " +
            "SELECT 1 AS one FROM (SELECT Status AS k FROM Orders) AS x WHERE x.k = 'a' " +
            "UNION ALL SELECT 1 AS one FROM c AS x WHERE x.k = 3",
            TargetSqlDialect.PostgreSql));
    }
}
