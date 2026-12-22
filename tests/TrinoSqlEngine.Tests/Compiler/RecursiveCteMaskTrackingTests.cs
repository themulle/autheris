using System.Collections.Frozen;
using System.Security;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Mutation-gate tests (M-12) of the masked column tracking through recursive CTEs: the output column a masked value reaches is found
/// by position in every member (anchor, middle and recursive members), through expressions, wildcards mark every output column, and
/// output names that cannot be resolved reject the statement (fail closed) instead of letting a masked value through.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
[RowPolicyGuardOff]
public class RecursiveCteMaskTrackingTests
{
    private readonly FastSqlEngine _engine = new();
    private readonly DictPolicyProvider _rowFilters = new();
    private readonly DictMaskProvider _masks = new();

    public RecursiveCteMaskTrackingTests()
    {
        _masks.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
        _rowFilters.NoPolicy.Add(Orders);
        _rowFilters.NoPolicy.Add(Entitlements);
        _rowFilters.NoPolicy.Add(Lookup);
    }

    private CompiledSql Compile(string sql, TargetSqlDialect dialect = TargetSqlDialect.SqlServer) => _engine.Compile(sql.AsMemory(), new CompileRequest
    {
        TargetDialect = dialect,
        AllowExperimentalDialect = true,
        AllowRecursiveCte = true,
        TokenGuards = SqlTokenSecurityOptions.Strict,
        Policy = new GovernancePolicy
        {
            RowFilters = _rowFilters,
            Masks = _masks,
            Catalog = Catalog(),
            TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "orders", "dbo.Orders" }
        }
    }, CancellationToken.None);

    [Theory]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT 1, 'x' UNION ALL SELECT 2, email FROM orders UNION ALL SELECT n, 'x' FROM r WHERE n < 3) ")]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT 1, 'x' UNION ALL SELECT 2, 'x' UNION ALL SELECT r.n, o.email FROM r JOIN orders o ON o.id = r.n WHERE r.n < 3) ")]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT id, email FROM orders UNION ALL SELECT 2, 'x' UNION ALL SELECT n, 'x' FROM r WHERE n < 3) ")]
    [InlineData("WITH RECURSIVE r (s, n) AS (SELECT email, 1 FROM orders UNION ALL SELECT 'x', n FROM r WHERE n < 3) ")]
    [InlineData("WITH RECURSIVE r (s, n) AS (SELECT 'x', 1 UNION ALL SELECT o.email, r.n FROM r JOIN orders o ON o.id = r.n WHERE r.n < 3) ")]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT 1, 'x' UNION ALL SELECT r.n, coalesce(o.email, 'y') FROM r JOIN orders o ON o.id = r.n WHERE r.n < 3) ")]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT 1, 'x' UNION ALL SELECT r.n, upper(o.email) FROM r JOIN orders o ON o.id = r.n WHERE r.n < 3) ")]
    [InlineData("WITH RECURSIVE r (n, s) AS (SELECT 1, 'x' UNION ALL SELECT r.n, CASE WHEN r.n > 0 THEN o.email END FROM r JOIN orders o ON o.id = r.n WHERE r.n < 3) ")]
    [InlineData("WITH RECURSIVE r AS (SELECT 1 AS n, 'x' AS s UNION ALL SELECT 2, email FROM orders UNION ALL SELECT n, s FROM r WHERE n < 3) ")]
    [InlineData("WITH RECURSIVE r AS (SELECT id AS n, 'x' AS s FROM orders UNION ALL SELECT r.n, e.email FROM r JOIN (SELECT id, email FROM orders) e ON e.id = r.n WHERE r.n < 3) ")]
    public void MaskedValueAtAnyMemberPosition_MarksThatOutputColumn(string head)
    {
        // the masked output column is never usable in a filter, a sort or an aggregate; the clear one still is
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(head + "SELECT n FROM r WHERE s = 'x'"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(head + "SELECT n FROM r ORDER BY s"));
        Assert.Throws<MaskedAggregationException>(() => Compile(head + "SELECT max(s) FROM r"));
        Assert.NotNull(Compile(head + "SELECT n FROM r WHERE n = 1"));
        Assert.NotNull(Compile(head + "SELECT max(n) FROM r"));
    }

    [Fact]
    public void MaskThatMovesBetweenRoundsThroughADerivedTable_IsTracked()
    {
        // round one marks "a"; only round two can see that the derived table hands "a" on to "b"
        const string Head = "WITH RECURSIVE r (n, a, b) AS (SELECT id, email, 'x' FROM orders UNION ALL SELECT s.n, 'x', s.a FROM (SELECT n, a, b FROM r) s WHERE s.n < 3) ";

        Assert.NotNull(Compile(Head + "SELECT n FROM r WHERE n = 1"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT n FROM r WHERE a = 'x'"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT n FROM r WHERE b = 'x'"));
    }

    [Fact]
    public void WildcardMember_MarksEveryOutputColumn()
    {
        const string Head = "WITH RECURSIVE r (a, b, c, d, e, f) AS (SELECT 1, 'x', 'x', 'x', 1, 'x' UNION ALL SELECT o.* FROM orders o CROSS JOIN r WHERE o.id < 3) ";

        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT a FROM r WHERE a = 1"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT a FROM r WHERE d = 'x'"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT a FROM r ORDER BY e"));
        Assert.Throws<MaskedAggregationException>(() => Compile(Head + "SELECT max(a) FROM r"));
        Assert.Throws<MaskedAggregationException>(() => Compile(Head + "SELECT count(f) FROM r"));
    }

    [Fact]
    public void WildcardMemberWithoutNamedOutputs_IsRejected()
    {
        const string Sql = "WITH RECURSIVE r AS (SELECT * FROM orders UNION ALL SELECT o.* FROM orders o CROSS JOIN r WHERE o.id < 3) SELECT id FROM r";

        var ex = Assert.Throws<SecurityException>(() => Compile(Sql));
        Assert.Equal("A masked column in a recursive CTE could not be tracked.", ex.Message);
    }

    [Fact]
    public void MaskedAnchorWithNamesFromTheAnchor_IsTrackedByName()
    {
        const string Head = "WITH RECURSIVE r AS (SELECT id AS n, email AS s FROM orders UNION ALL SELECT n, s FROM r WHERE n < 3) ";

        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT n FROM r WHERE s = 'x'"));
        Assert.NotNull(Compile(Head + "SELECT n FROM r WHERE n = 1"));
    }

    [Fact]
    public void MaskedAnchorWithUnaliasedColumn_KeepsItsSimpleName()
    {
        const string Head = "WITH RECURSIVE r AS (SELECT id, email FROM orders UNION ALL SELECT id, email FROM r WHERE id < 3) ";

        Assert.Throws<MaskedColumnPredicateException>(() => Compile(Head + "SELECT id FROM r WHERE email = 'x'"));
        Assert.NotNull(Compile(Head + "SELECT id FROM r WHERE id = 1"));
    }

    [Fact]
    public void NoMaskedColumnAnywhere_IsNotRestricted()
    {
        const string Head = "WITH RECURSIVE r (n, s) AS (SELECT id, region FROM orders UNION ALL SELECT n, s FROM r WHERE n < 3) ";

        Assert.NotNull(Compile(Head + "SELECT n FROM r WHERE s = 'x'"));
        Assert.NotNull(Compile(Head + "SELECT max(s) FROM r"));
    }
}
