using TrinoSqlEngine.Tests.Compiler;
using Xunit;

namespace TrinoSqlEngine.Tests.Paging;

public class KeysetShapeAnalyzerTests
{
    private static KeysetShape Analyze(string sql, params string[] key) =>
        KeysetShapeAnalyzer.Analyze(CompilerTestHelpers.Build(sql), KeysetTestEnv.Key(key));

    [Fact]
    public void Pk_SingleColumn_Eligible()
    {
        var shape = Analyze("SELECT id, name FROM crm.customers ORDER BY id", "id");
        Assert.Null(shape.Reason);
        Assert.Equal(["id"], shape.Columns.ToArray());
        Assert.Equal([false], shape.Descending.ToArray());
    }

    [Fact]
    public void Pk_CompositeMixedDirections_Eligible()
    {
        var shape = Analyze("SELECT * FROM crm.items c ORDER BY c.tenant_id DESC NULLS LAST, c.sku", "SKU", "tenant_id");
        Assert.Null(shape.Reason);
        Assert.Equal(["tenant_id", "SKU"], shape.Columns.ToArray());   // ORDER BY order, candidate spelling
        Assert.Equal([true, false], shape.Descending.ToArray());
    }

    [Fact]
    public void LeadingNonKeyFollowedByPk_Eligible()
    {
        var shape = Analyze("SELECT id, created_at, name FROM crm.t ORDER BY created_at DESC NULLS LAST, name ASC, id", "id");
        Assert.Null(shape.Reason);
        Assert.Equal(["created_at", "name", "id"], shape.Columns.ToArray());
        Assert.Equal([true, false, false], shape.Descending.ToArray());
        Assert.Equal([TrinoSqlEngine.Ast.Nodes.NullOrdering.Last, TrinoSqlEngine.Ast.Nodes.NullOrdering.Default, TrinoSqlEngine.Ast.Nodes.NullOrdering.Default], shape.NullOrders.ToArray());
        Assert.Equal(2, shape.LeadingCount);
    }

    [Fact]
    public void OrderByNonKeyWithoutTrailingPk_NotEligible()
    {
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id FROM crm.t ORDER BY name", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id, name FROM crm.t ORDER BY id, name", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT a, b, c FROM crm.t ORDER BY a, c, b", "a", "b").Reason);
    }

    [Fact]
    public void LeadingPlusPkExceedingMaxColumns_NotEligible() =>
        Assert.Equal(
            KeysetUnavailableReasons.KeyTooWide,
            Analyze("SELECT * FROM crm.t ORDER BY c1, c2, c3, c4, c5, c6, c7, c8, id", "id").Reason);

    [Fact]
    public void OrderByMissingPkColumn_NotEligible() =>
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id FROM crm.t ORDER BY a", "a", "b").Reason);

    [Fact]
    public void OrderByRepeatedOrOrdinalOrWrongQualifier_NotEligible()
    {
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id FROM crm.t ORDER BY id, id", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id FROM crm.t ORDER BY 1", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, Analyze("SELECT id FROM crm.t x ORDER BY other.id", "id").Reason);
    }

    [Fact]
    public void Join_NotEligible() =>
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT a.id FROM crm.a JOIN crm.b ON a.id = b.id ORDER BY a.id", "id").Reason);

    [Fact]
    public void SetOperation_NotEligible() =>
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a UNION SELECT id FROM crm.b ORDER BY id", "id").Reason);

    [Fact]
    public void GroupByOrDistinct_NotEligible()
    {
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a GROUP BY id ORDER BY id", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT DISTINCT id FROM crm.a ORDER BY id", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a GROUP BY id HAVING count(*) > 1 ORDER BY id", "id").Reason);
    }

    [Fact]
    public void WindowInProjection_NotEligible() =>
        Assert.Equal(KeysetUnavailableReasons.Window, Analyze("SELECT id, row_number() OVER (ORDER BY id) AS rn FROM crm.a ORDER BY id", "id").Reason);

    [Fact]
    public void AliasShadowsKey_NotEligible()
    {
        Assert.Equal(KeysetUnavailableReasons.AliasShadow, Analyze("SELECT name AS id FROM crm.a ORDER BY id", "id").Reason);
        Assert.Null(Analyze("SELECT id AS id, name FROM crm.a ORDER BY id", "id").Reason);
    }

    [Fact]
    public void RootCte_NotEligible() =>
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("WITH x AS (SELECT id FROM crm.a) SELECT id FROM x ORDER BY id", "id").Reason);

    [Fact]
    public void SubqueryAndRootLimit_NotEligible()
    {
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM (SELECT id FROM crm.a) s ORDER BY id", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a ORDER BY id LIMIT 5", "id").Reason);
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a", "id").Reason);
    }

    [Fact]
    public void MoreThanEightKeyColumns_NotEligible()
    {
        var key = Enumerable.Range(1, 9).Select(i => $"k{i}").ToArray();
        Assert.Equal(KeysetUnavailableReasons.KeyTooWide, Analyze($"SELECT * FROM crm.a ORDER BY {string.Join(", ", key)}", key).Reason);
        Assert.Equal(KeysetUnavailableReasons.Shape, Analyze("SELECT id FROM crm.a ORDER BY id").Reason);
    }

    [Fact]
    public void AlternateUniqueKey_MatchedWhenPrimaryKeyDoesNotMatch()
    {
        var candidate = new KeysetCandidate(
            ["code"],
            [System.Collections.Immutable.ImmutableArray.Create("id")]);
        var shape = KeysetShapeAnalyzer.Analyze(
            CompilerTestHelpers.Build("SELECT id, code, name FROM crm.items ORDER BY name DESC, id"),
            candidate);
        Assert.Null(shape.Reason);
        Assert.Equal(["name", "id"], shape.Columns.ToArray());
        Assert.Equal(1, shape.LeadingCount);
    }

    [Fact]
    public void LeadingSimpleCase_FollowedByKey_Eligible()
    {
        var shape = Analyze(
            "SELECT id, col_a, col_b FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN col_a END DESC NULLS LAST, CASE __param_sort WHEN 'b' THEN col_b END, id",
            "id");
        Assert.Null(shape.Reason);
        Assert.Equal(2, shape.LeadingCount);
        Assert.True(shape.HasLeadingCases);
        Assert.Equal([true, false, false], shape.Descending.ToArray());
        Assert.NotNull(shape.LeadingCases[0]);
        Assert.NotNull(shape.LeadingCases[1]);
        Assert.Null(shape.LeadingCases[2]);
        Assert.Equal("sort", shape.LeadingCases[0]!.Branches[0].ParameterName);
        Assert.Equal("a", shape.LeadingCases[0]!.Branches[0].LiteralValue);
        Assert.Equal("col_a", shape.LeadingCases[0]!.Branches[0].ColumnName);
    }

    [Fact]
    public void LeadingSearchedCase_FollowedByKey_Eligible()
    {
        var shape = Analyze(
            "SELECT id, col_a, col_b, col_c FROM crm.items ORDER BY CASE WHEN __param_sort = 'a' THEN col_a END DESC, CASE WHEN 'b' = __param_sort THEN col_b ELSE col_c END, id",
            "id");
        Assert.Null(shape.Reason);
        Assert.Equal(2, shape.LeadingCount);
        Assert.True(shape.HasLeadingCases);
        Assert.Equal("col_a", shape.LeadingCases[0]!.Branches[0].ColumnName);
        Assert.Equal("col_b", shape.LeadingCases[1]!.Branches[0].ColumnName);
        Assert.Equal("col_c", shape.LeadingCases[1]!.ElseColumnName);
    }

    [Fact]
    public void LeadingCase_NullElseAllowed_AllNullRejected()
    {
        var withNullElse = Analyze(
            "SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN col_a ELSE NULL END, id",
            "id");
        Assert.Null(withNullElse.Reason);
        Assert.Null(withNullElse.LeadingCases[0]!.ElseColumnName);

        var allNull = Analyze(
            "SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN NULL ELSE NULL END, id",
            "id");
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, allNull.Reason);
    }

    [Fact]
    public void LeadingCase_NonDeterministicOrUnsupported_Rejected()
    {
        // Column operand (not scalar parameter)
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a, col_x FROM crm.items ORDER BY CASE col_x WHEN 'a' THEN col_a END, id", "id").Reason);
        // Function in THEN branch
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN LOWER(col_a) END, id", "id").Reason);
        // Non-deterministic function
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN random() END, id", "id").Reason);
        // Compound condition in searched CASE
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a, col_x FROM crm.items ORDER BY CASE WHEN __param_sort = 'a' AND col_x = 1 THEN col_a END, id", "id").Reason);
        // NULL literal condition
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN NULL THEN col_a END, id", "id").Reason);
        // Positional parameter
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items ORDER BY CASE ? WHEN 'a' THEN col_a END, id", "id").Reason);
        // CASE in trailing key slot
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN id END", "id").Reason);
        // Alias shadow on CASE branch column
        Assert.Equal(KeysetUnavailableReasons.AliasShadow,
            Analyze("SELECT id, other AS col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN col_a END, id", "id").Reason);
        // Wrong table qualifier in CASE branch
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey,
            Analyze("SELECT id, col_a FROM crm.items t ORDER BY CASE __param_sort WHEN 'a' THEN other.col_a END, t.id", "id").Reason);
    }
}
