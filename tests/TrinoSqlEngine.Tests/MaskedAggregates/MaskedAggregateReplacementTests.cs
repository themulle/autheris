using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.MaskedAggregates.MaskedAggregateHarness;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>
/// Issue #2022: which projection items are replaced by a typed NULL, what the emitted statement looks like, what stays refused, and that the
/// default mode does not change. Unmarked cases run on every dialect.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class MaskedAggregateReplacementTests
{
    private readonly MaskedAggregateHarness _harness = new();

    private void ForEachDialect(Action<TargetSqlDialect> check)
    {
        foreach (var dialect in Dialects) check(dialect);
    }

    private void Refused<T>(string sql, params TargetSqlDialect[] dialects) where T : Exception
    {
        foreach (var dialect in dialects.Length == 0 ? Dialects : dialects)
        {
            var refused = Assert.Throws<T>(() => _harness.Compile(dialect, sql));
            var byDefault = Assert.Throws<T>(() => _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse));
            Assert.Equal(byDefault.Message, refused.Message);
        }
    }

    /// <summary>The same statement with a constant in the place of the item: what the caller could already submit.</summary>
    private void SameAsWithAConstant(TargetSqlDialect dialect, string sql, string item, string constant)
    {
        Assert.Contains(item, sql, StringComparison.Ordinal);
        string expected = _harness.Compile(dialect, sql.Replace(item, constant, StringComparison.Ordinal), MaskedAggregateMode.Refuse).Sql;
        Assert.Equal(Outline(expected), Outline(_harness.Compile(dialect, sql).Sql));

        // The secured derived table differs by the unused, still masked column only; blanks in a type name do not matter.
        static string Outline(string emitted) =>
            System.Text.RegularExpressions.Regex.Replace(emitted, @"\(SELECT .*? FROM \S+main\S+\)", "(secured)").Replace("38, 2", "38,2", StringComparison.Ordinal);
    }

    private static string Folded(TargetSqlDialect dialect, string unquoted) => dialect == TargetSqlDialect.Oracle ? unquoted.ToUpperInvariant() : unquoted;

    // ---- the item is replaced as a whole ----

    [Theory]
    [MemberData(nameof(DialectCases), MemberType = typeof(MaskedAggregateHarness))]
    public void TheReportQuery_KeepsItsShape_AndReturnsATypedNull(TargetSqlDialect dialect)
    {
        const string sql = "SELECT region, day, SUM(amount) AS total, COUNT(*) AS n, SUM(price) AS cost FROM sales WHERE cnt = 2026 GROUP BY region, day ORDER BY region, day";
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse));

        var compiled = _harness.Compile(dialect, sql);

        string type = dialect switch
        {
            TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle => "decimal",
            TargetSqlDialect.Databricks => "decimal(28,2)",
            _ => "decimal(38,2)"
        };
        Assert.Contains(", " + NullItem(dialect, type, Folded(dialect, "total")) + ", COUNT(*) AS " + Quoted(dialect, Folded(dialect, "n")) + ", ", compiled.Sql, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(compiled.Sql, @"\bSUM\(", System.Text.RegularExpressions.RegexOptions.IgnoreCase));   // the clear SUM(price)
        Assert.Contains("GROUP BY", compiled.Sql, StringComparison.Ordinal);
        Assert.Equal(new[] { false, false, true, false, false }, compiled.OutputColumnMasks);
        if (dialect != TargetSqlDialect.Oracle && dialect != TargetSqlDialect.PostgreSql) SameAsWithAConstant(dialect, sql, "SUM(amount)", $"CAST(NULL AS {type})");
    }

    public static TheoryData<string> WholeItems() => new()
    {
        "COALESCE(SUM(amount), 0)",
        "SUM(amount) / NULLIF(SUM(price), 0)",
        "COUNT(DISTINCT note)",
        "SUM(CASE WHEN amount > 4711 THEN 1 ELSE 0 END)",
        "SUM(CASE WHEN region = 'needle' THEN amount * __param_rate END) + 4711",
        "CAST(MAX(note) AS varchar(10))",
        "AVG(ratio + rate)",
        "MAX(due)",
        "COUNT(doc)",
        "SUM(amount) FILTER (WHERE cnt > 4711)",
        "SUM(sales.amount)",
        "SUM(amount) + SUM(price)",
        "CASE WHEN region = 'needle' THEN SUM(amount) END",
    };

    [Theory]
    [MemberData(nameof(WholeItems))]
    public void NothingOfTheOriginalItem_IsEmittedOrBound(string item) => ForEachDialect(dialect =>
    {
        string sql = $"SELECT region, {item} AS x FROM sales GROUP BY region";
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse));

        var compiled = _harness.Compile(dialect, sql);

        string list = compiled.Sql[..compiled.Sql.IndexOf(" FROM (", StringComparison.Ordinal)];
        Assert.Matches("^SELECT \\S+, CAST\\(NULL AS [A-Za-z0-9_ (),]+\\) AS \\S+$", list);
        Assert.Empty(compiled.Parameters);
        Assert.DoesNotContain("4711", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("needle", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch("\\b(SUM|AVG|MAX|MIN|COUNT|CASE|COALESCE|NULLIF|FILTER)\\b", compiled.Sql);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
    });

    [Theory]
    [InlineData("SUM(amount) OVER (PARTITION BY region)")]
    [InlineData("LAG(amount) OVER (ORDER BY day)")]
    [InlineData("LAST_VALUE(note) OVER (PARTITION BY region ORDER BY day)")]
    [InlineData("amount / SUM(amount) OVER ()")]
    [InlineData("COUNT(qty) OVER (ORDER BY day ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)")]
    public void AWindowItem_IsReplaced_AndNeverGetsTheSingleRowForm(string item) => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, $"SELECT id, {item} AS x FROM sales");
        Assert.Contains("CAST(NULL AS ", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("OVER", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("COUNT(", compiled.Sql, StringComparison.Ordinal);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
    });

    [Fact]
    public void AMaskedColumnOutsideAnAggregate_AndAClearAggregate_AreNotReplaced() => ForEachDialect(dialect =>
    {
        foreach (var sql in new[]
        {
            "SELECT region, COUNT(*) AS n, SUM(price) AS s, MAX(day) OVER () AS d, amount FROM sales",
            "SELECT region, SUM(price) + 1 AS s FROM sales WHERE region = 'x' GROUP BY region HAVING COUNT(*) > 1 ORDER BY 2 DESC",
            "WITH c AS (SELECT region, amount FROM sales) SELECT * FROM c UNION ALL SELECT label, NULL FROM regions",
            "SELECT id, upper(note) AS u, (SELECT MAX(weight) FROM regions r WHERE r.region = s.region) AS w FROM sales s LIMIT 5",
        })
        {
            var refuse = _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse);
            var asNull = _harness.Compile(dialect, sql);
            Assert.Equal(refuse.Sql, asNull.Sql);
            Assert.Equal(refuse.Parameters.Select(p => (p.Marker, p.Value)), asNull.Parameters.Select(p => (p.Marker, p.Value)));
            Assert.Equal(refuse.OutputColumnMasks.AsEnumerable(), asNull.OutputColumnMasks.AsEnumerable());
        }
    });

    [Theory]
    [InlineData("SELECT region, COUNT_BIG(amount) AS n FROM sales GROUP BY region", "SELECT [region], CAST(NULL AS bigint) AS [n] FROM (")]
    [InlineData("SELECT COUNT_BIG(DISTINCT note) AS n FROM sales", "SELECT CAST(CASE WHEN COUNT(*) IS NULL THEN CAST(NULL AS bigint) END AS bigint) AS [n] FROM (")]
    [InlineData("SELECT SUM(amount) OVER () + COUNT_BIG(*) AS n FROM sales", "SELECT CAST(CASE WHEN COUNT(*) IS NULL THEN CAST(NULL AS decimal(38,2)) END AS decimal(38,2)) AS [n] FROM (")]
    public void CountBig_IsTreatedLikeCount_InBothModes(string sql, string expected)
    {
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(TargetSqlDialect.SqlServer, sql, MaskedAggregateMode.Refuse));
        Assert.StartsWith(expected, _harness.Compile(TargetSqlDialect.SqlServer, sql).Sql, StringComparison.Ordinal);
        Assert.Contains("COUNT_BIG(*)", _harness.Compile(TargetSqlDialect.SqlServer, "SELECT COUNT_BIG(*) AS n FROM sales").Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(TargetSqlDialect.SqlServer, "SELECT region, COUNT(*) AS n FROM sales GROUP BY region, note"));
    }

    // ---- one row without GROUP BY ----

    [Theory]
    [InlineData("SELECT SUM(qty) AS a FROM sales")]
    [InlineData("SELECT SUM(qty) AS a FROM sales GROUP BY ()")]
    [InlineData("SELECT SUM(qty) AS a FROM sales HAVING COUNT(*) > 0")]
    [InlineData("SELECT SUM(SUM(qty)) OVER () AS a FROM sales")]
    public void WithoutAGroup_TheItemKeepsTheImplicitGroup(string sql) => ForEachDialect(dialect =>
        Assert.StartsWith("SELECT CAST(CASE WHEN COUNT(*) IS NULL THEN CAST(NULL AS ", _harness.Compile(dialect, sql).Sql, StringComparison.Ordinal));

    // ---- alias ----

    [Theory]
    [InlineData("SELECT region, SUM(amount) FROM sales GROUP BY region", "_col1")]
    [InlineData("SELECT SUM(amount) FROM sales", "_col0")]
    [InlineData("SELECT t.*, SUM(s.amount) OVER () FROM targets t JOIN sales s ON s.id = t.id", "_col3")]
    [InlineData("SELECT region AS _col1, SUM(amount) FROM sales GROUP BY region", "_col1_1")]
    public void AnItemWithoutAlias_GetsTheNameOfItsPosition(string sql, string alias) => ForEachDialect(dialect =>
        Assert.Contains(" AS " + Quoted(dialect, alias) + " FROM ", _harness.Compile(dialect, sql).Sql, StringComparison.Ordinal));

    [Fact]
    public void AnAlias_IsEmittedAsInTheOriginalStatement() => ForEachDialect(dialect =>
    {
        string Name(string sql, MaskedAggregateMode mode) => System.Text.RegularExpressions.Regex.Match(_harness.Compile(dialect, sql, mode).Sql, @" AS (\S+) FROM").Groups[1].Value;
        foreach (var alias in new[] { "Total", "\"Total\"" })
        {
            Assert.Equal(
                Name($"SELECT SUM(price) AS {alias} FROM sales", MaskedAggregateMode.Refuse),
                Name($"SELECT SUM(amount) AS {alias} FROM sales", MaskedAggregateMode.Null));
        }
    });

    // ---- clauses that stay refused ----

    [Theory]
    [InlineData("SELECT region, SUM(price) FILTER (WHERE amount > 0) AS x FROM sales GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) FILTER (WHERE amount > 0) AS x FROM sales GROUP BY region")]
    [InlineData("SELECT id, COUNT(*) OVER (PARTITION BY note) AS x FROM sales")]
    [InlineData("SELECT id, SUM(amount) OVER (PARTITION BY note) AS x FROM sales")]
    [InlineData("SELECT id, SUM(amount) OVER (ORDER BY amount) AS x FROM sales")]
    [InlineData("SELECT id, RANK() OVER (ORDER BY amount) AS x FROM sales")]
    [InlineData("SELECT id, SUM(SUM(price) FILTER (WHERE amount > 0)) OVER () AS x FROM sales GROUP BY id")]
    [InlineData("SELECT region, SUM(amount) + MAX(price) FILTER (WHERE qty > 0) AS x FROM sales GROUP BY region")]
    // grouping by a masked column: directly, by ordinal, by alias, ALL
    [InlineData("SELECT note, SUM(amount) AS x FROM sales GROUP BY note")]
    [InlineData("SELECT SUM(amount) AS x, region FROM sales GROUP BY 1")]
    [InlineData("SELECT SUM(amount) AS x, region FROM sales GROUP BY x")]
    [InlineData("SELECT SUM(amount) AS region FROM sales GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY ALL")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY ROLLUP (region, note)")]
    // the table as a whole, a nested subquery, an unknown column or source
    [InlineData("SELECT COUNT(sales) AS x FROM sales")]
    [InlineData("SELECT SUM(amount) + (SELECT MAX(weight) FROM regions) AS x FROM sales")]
    [InlineData("SELECT SUM((SELECT MAX(goal) FROM targets)) AS x FROM sales")]
    [InlineData("SELECT SUM(amount + missing) AS x FROM sales")]
    [InlineData("SELECT SUM(amount) + MAX(missing) AS x FROM sales")]
    [InlineData("SELECT SUM(amount + t.price) AS x FROM sales")]
    // a column of an enclosing block, masked or not
    [InlineData("SELECT id, (SELECT MAX(s.amount) FROM regions r WHERE r.region = s.region) AS x FROM sales s")]
    [InlineData("SELECT id, (SELECT MAX(t.goal * s.cnt) FROM targets t) AS x FROM sales s")]
    // arrays and JSON aggregates have no type in the list
    [InlineData("SELECT region, SUM(doc) AS x FROM sales GROUP BY region")]
    public void AnythingBeyondAnAggregateArgument_StaysRefused(string sql) => Refused<MaskedAggregationException>(sql);

    [Theory]
    [InlineData("SELECT region, STRING_AGG(note, ',' ORDER BY amount) AS x FROM sales GROUP BY region")]
    [InlineData("SELECT region, STRING_AGG(region, ',' ORDER BY note) AS x FROM sales GROUP BY region")]
    public void AnOrderedAggregateOverAMaskedOrder_StaysRefused(string sql)
    {
        Refused<MaskedAggregationException>(sql, TargetSqlDialect.PostgreSql, TargetSqlDialect.Databricks, TargetSqlDialect.SqlServer);
        Assert.Contains("CAST(NULL AS varchar)", _harness.Compile(TargetSqlDialect.PostgreSql, "SELECT region, STRING_AGG(note, ',' ORDER BY day) AS x FROM sales GROUP BY region").Sql, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales WHERE amount > 0 GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY region HAVING SUM(amount) > 0")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY region ORDER BY SUM(amount)")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY region ORDER BY x")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY region ORDER BY 2 DESC")]
    [InlineData("SELECT region, SUM(amount) FROM sales GROUP BY region ORDER BY 2")]
    [InlineData("SELECT s.region, SUM(s.amount) AS x FROM sales s JOIN targets t ON s.amount = t.id GROUP BY s.region")]
    // a masked aggregate returned by a subquery is not usable in a predicate
    [InlineData("SELECT id FROM regions r JOIN targets t ON t.region = r.region WHERE r.weight > (SELECT SUM(qty) FROM sales)")]
    [InlineData("SELECT region FROM regions WHERE weight IN (SELECT SUM(qty) FROM sales GROUP BY region)")]
    [InlineData("SELECT region FROM regions WHERE weight > ALL (SELECT SUM(qty) FROM sales GROUP BY region)")]
    [InlineData("SELECT region, COUNT(*) AS n FROM regions GROUP BY region HAVING COUNT(*) > (SELECT MAX(qty) FROM sales)")]
    [InlineData("SELECT region FROM regions ORDER BY (SELECT MAX(qty) FROM sales)")]
    public void FiltersJoinsAndOrdering_StayRefused(string sql) => Refused<MaskedColumnPredicateException>(sql);

    // ---- CTE and derived table outputs ----

    private const string Cte = "WITH c AS (SELECT region, SUM(amount) AS a, COUNT(*) AS n FROM sales GROUP BY region) ";

    [Theory]
    [InlineData("SELECT region, a FROM c", new[] { false, true })]
    [InlineData("SELECT * FROM c", new[] { false, true, false })]
    [InlineData("SELECT c.*, n FROM c", new[] { false, true, false, false })]
    [InlineData("SELECT COALESCE(a, 0) AS y, CASE WHEN a > 5 THEN 1 ELSE 2 END AS z, n + 1 AS m FROM c", new[] { true, true, false })]
    [InlineData("SELECT d.a FROM (SELECT * FROM c) d", new[] { true })]
    [InlineData("SELECT region, (SELECT MAX(a) FROM c) AS m FROM regions", new[] { false, true })]
    public void TheOutputOfADefinition_IsNull_AndFlaggedWhereverItGoes(string outer, bool[] masks) => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, Cte + outer);
        Assert.Equal(masks, compiled.OutputColumnMasks);
        Assert.DoesNotMatch("\\bSUM\\(", compiled.Sql);
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, Cte + outer, MaskedAggregateMode.Refuse));
    });

    [Fact]
    public void AnAggregateOfTheOutput_IsReplacedAgain_WithTheTypeOfTheDefinition()
    {
        var compiled = _harness.Compile(TargetSqlDialect.SqlServer, "WITH c AS (SELECT region, MAX(qty) AS a FROM sales GROUP BY region) SELECT SUM(a) AS s, AVG(c.a) AS v FROM c");
        Assert.Contains(NullItem(TargetSqlDialect.SqlServer, "integer", "s", singleRow: true) + ", " + NullItem(TargetSqlDialect.SqlServer, "integer", "v", singleRow: true), compiled.Sql, StringComparison.Ordinal);
        Assert.Equal(new[] { true, true }, compiled.OutputColumnMasks);
        ForEachDialect(d => Assert.Equal(new[] { true }, _harness.Compile(d, Cte + "SELECT SUM(a) AS s FROM c").OutputColumnMasks));
    }

    [Theory]
    [InlineData("SELECT region FROM c WHERE a > 0")]
    [InlineData("SELECT region, a FROM c ORDER BY a")]
    [InlineData("SELECT region, a FROM c ORDER BY 2")]
    [InlineData("SELECT r.label FROM regions r JOIN c ON c.a = r.weight")]
    [InlineData("SELECT * FROM (SELECT * FROM c) d WHERE d.a IS NULL")]
    public void TheOutputOfADefinition_IsNotUsableInAPredicate(string outer) => ForEachDialect(dialect =>
        Assert.Throws<MaskedColumnPredicateException>(() => _harness.Compile(dialect, Cte + outer)));

    [Theory]
    [InlineData("SELECT a, COUNT(*) AS k FROM c GROUP BY a")]
    [InlineData("SELECT n, COUNT(*) OVER (PARTITION BY a) AS k FROM c")]
    [InlineData("SELECT COUNT(*) FILTER (WHERE a > 1) AS k FROM c")]
    public void TheOutputOfADefinition_IsNotUsableForGrouping(string outer) => ForEachDialect(dialect =>
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, Cte + outer)));

    // ---- scalar subqueries ----

    [Fact]
    public void AScalarSubquery_IsReplacedInside_AndStillReturnsOneRow() => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, "SELECT r.label, (SELECT SUM(t.goal) FROM targets t WHERE t.region = r.region) AS g FROM regions r");
        Assert.Contains("(SELECT CAST(CASE WHEN COUNT(*) IS NULL THEN CAST(NULL AS ", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("WHERE", compiled.Sql, StringComparison.Ordinal);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
    });

    // ---- set operations and DISTINCT ----

    [Fact]
    public void ASetOperation_IsReplacedPerBranch_AndTheFlagIsPerPosition() => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, "SELECT region, SUM(price) AS s, COUNT(*) AS n FROM sales GROUP BY region UNION ALL SELECT region, SUM(goal), COUNT(*) FROM targets GROUP BY region");
        Assert.Equal(new[] { false, true, false }, compiled.OutputColumnMasks);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(compiled.Sql, @"\bSUM\("));
        Assert.Contains("AS " + Quoted(dialect, "_col1"), compiled.Sql, StringComparison.Ordinal);
    });

    [Theory]
    [InlineData("SELECT DISTINCT region, SUM(amount) AS s FROM sales GROUP BY region, day")]
    [InlineData("SELECT region, SUM(amount) AS s FROM sales GROUP BY region UNION SELECT region, SUM(goal) FROM targets GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) AS s FROM sales GROUP BY region INTERSECT SELECT region, SUM(goal) FROM targets GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) AS s FROM sales GROUP BY region EXCEPT SELECT region, SUM(goal) FROM targets GROUP BY region")]
    public void DistinctAndSetOperators_WorkOnTheNullOutput(string sql) => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, sql);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
        Assert.DoesNotMatch("\\bSUM\\(", compiled.Sql);
    });

    // ---- grouping sets ----

    [Theory]
    [InlineData("ROLLUP (region, day)", "ROLLUP")]
    [InlineData("CUBE (region, day)", "CUBE")]
    [InlineData("GROUPING SETS ((region), (day), ())", "GROUPING SETS")]
    public void GroupingSetsOverClearColumns_KeepTheirGroups(string grouping, string keyword) => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, $"SELECT region, day, SUM(amount) AS s, COUNT(*) AS n FROM sales GROUP BY {grouping}");
        Assert.Contains(keyword, compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("CASE WHEN COUNT(*)", compiled.Sql, StringComparison.Ordinal);
        Assert.Equal(new[] { false, false, true, false }, compiled.OutputColumnMasks);
    });

    // ---- row-dependent columns ----

    private sealed class PerCell(TableIdentity table, PerCellTablePolicy policy) : IPerCellColumnProvider
    {
        public PerCellTablePolicy? GetPolicy(TableIdentity asked) => asked == table ? policy : null;
    }

    private static PolicyPredicate Region(string parameter, string value) => PolicyPredicate.Create(
        new BinaryExpression(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("region", true) })), BinaryOperator.Equal, new PolicyParameterExpression(parameter, SqlParameterType.String)),
        new Dictionary<string, PolicyValue> { [parameter] = new(value, SqlParameterType.String) });

    [Fact]
    public void ARowDependentColumn_IsNullForAllRows_NeverAPartialSum() => ForEachDialect(dialect =>
    {
        _harness.RowFilters.NoPolicy.Remove(Sales);
        _harness.RowFilters.Predicates[Sales] = Region("p_union", "EU").Or(Region("p_union2", "US"));
        var policy = new PerCellTablePolicy([new PerCellSignatureSpec(Region("p_eu", "EU")), new PerCellSignatureSpec(Region("p_us", "US"))],
            new Dictionary<string, PerCellColumnRule>(StringComparer.OrdinalIgnoreCase) { ["amount"] = new(ImmutableArray.Create(0), ImmutableArray.Create(1)) });
        CompileRequest WithCells(CompileRequest r) => r with { Policy = r.Policy with { PerCellColumns = new PerCell(Sales, policy) } };
        const string sql = "SELECT region, MAX(amount) AS s FROM sales GROUP BY region";

        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse, WithCells));
        var compiled = _harness.Compile(dialect, sql, configure: WithCells);

        Assert.DoesNotContain("MAX(", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains("CAST(NULL AS ", compiled.Sql[..compiled.Sql.IndexOf(" FROM (", StringComparison.Ordinal)], StringComparison.Ordinal);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
        Assert.Equal(2, compiled.Parameters.Select(p => p.Value).Distinct().Count());   // the row rules are still bound
    });

    [Fact]
    public void ARowPolicy_StaysInPlace_AndTheExpressionAllowlistStillJudgesTheOriginalItem()
    {
        _harness.RowFilters.NoPolicy.Remove(Sales);
        _harness.RowFilters.Predicates[Sales] = Region("p_region", "EU");
        ForEachDialect(dialect =>
        {
            var compiled = _harness.Compile(dialect, "SELECT region, MAX(amount) AS s FROM sales GROUP BY region");
            Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy && Equals(p.Value, "EU"));
            Assert.Single(compiled.AppliedPredicates);
        });
        Assert.Throws<TrinoSqlEngine.Ast.Security.RowPolicyExpressionRejectedException>(() =>
            _harness.Compile(TargetSqlDialect.DuckDb, "SELECT region, SUM(amount) / SUM(price) AS s FROM sales GROUP BY region"));
    }

    // ---- structured view (the wrapper the application builds) ----

    [Fact]
    public void AStructuredView_FollowsTheRuleOfItsStatement() => ForEachDialect(dialect =>
    {
        const string view = "SELECT * FROM (SELECT region, SUM(amount) AS total FROM sales GROUP BY region) AS v";
        Assert.Equal(new[] { false, true }, _harness.Compile(dialect, view + " WHERE v.region = 'x' ORDER BY v.region").OutputColumnMasks);
        Assert.Equal(new[] { false }, _harness.Compile(dialect, "SELECT COUNT(*) AS n FROM (SELECT region, SUM(amount) AS total FROM sales GROUP BY region) AS v").OutputColumnMasks);
        Assert.Throws<MaskedColumnPredicateException>(() => _harness.Compile(dialect, view + " WHERE v.total > 1"));
        Assert.Throws<MaskedColumnPredicateException>(() => _harness.Compile(dialect, view + " ORDER BY v.total"));
    });

    // ---- the alias is not used elsewhere in the block ----

    [Theory]
    [InlineData("SELECT SUM(amount) AS x, x + 1 AS y FROM sales")]
    [InlineData("SELECT SUM(amount) AS x, COUNT(*) AS n FROM sales HAVING x > 1")]
    [InlineData("SELECT id, SUM(amount) OVER () AS x FROM sales WHERE x > 1")]
    [InlineData("SELECT id, SUM(amount) OVER () AS x, (SELECT MAX(weight) FROM regions r WHERE r.weight > x) AS y FROM sales")]
    [InlineData("SELECT id, SUM(amount) OVER () AS x, x.field AS y FROM sales")]
    [InlineData("SELECT s.id, SUM(s.amount) OVER () AS x FROM sales s JOIN regions r ON r.weight = x")]
    [InlineData("SELECT region, SUM(amount) AS x FROM sales GROUP BY region ORDER BY (SELECT MAX(weight) FROM regions r WHERE r.weight > x)")]
    [InlineData("SELECT id, SUM(amount) OVER (), _col1 AS y FROM sales")]
    [InlineData("SELECT SUM(amount) AS amount, amount + 1 AS y FROM sales")]
    public void AnItemWhoseAliasIsUsedInTheBlock_StaysRefused(string sql) => ForEachDialect(dialect =>
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql)));

    [Theory]
    [InlineData("SELECT SUM(amount) AS amount, AVG(amount) AS avg_amount FROM sales", 2)]
    [InlineData("SELECT AVG(amount) AS avg_amount, SUM(amount) AS amount FROM sales", 2)]
    [InlineData("SELECT SUM(qty) AS amount, MAX(amount) AS ratio, MIN(ratio) AS qty FROM sales", 3)]
    [InlineData("SELECT region, SUM(amount) AS amount, COUNT(*) AS n, SUM(amount) / NULLIF(SUM(price), 0) AS share FROM sales GROUP BY region", 2)]
    public void TheNameOfAReplacedItem_MayAppearInOtherReplacedItems(string sql, int replaced) => ForEachDialect(dialect =>
    {
        var compiled = _harness.Compile(dialect, sql);
        Assert.Equal(replaced, compiled.OutputColumnMasks.Count(static m => m));
        Assert.DoesNotMatch("\\b(SUM|AVG|MIN|MAX)\\(", compiled.Sql);
    });

    [Theory]
    // one of the items cannot be replaced: the whole statement is refused
    [InlineData("SELECT SUM(amount) AS amount, MAX(doc) AS d FROM sales")]
    [InlineData("SELECT MAX(doc) AS d, SUM(amount) AS amount FROM sales")]
    [InlineData("SELECT SUM(amount) AS amount, SUM(price) FILTER (WHERE amount > 0) AS f FROM sales")]
    // a third item stays and uses the name
    [InlineData("SELECT SUM(amount) AS amount, AVG(amount) AS avg_amount, MAX(cnt) + amount AS y FROM sales")]
    [InlineData("SELECT MAX(cnt) + amount AS y, AVG(amount) AS avg_amount, SUM(amount) AS amount FROM sales")]
    [InlineData("SELECT SUM(amount) AS amount, AVG(amount) AS avg_amount, (SELECT MAX(weight) FROM regions r WHERE r.weight > avg_amount) AS y FROM sales")]
    public void TheNameOfAReplacedItem_InAnythingThatStays_KeepsTheRefusal(string sql) => Refused<MaskedAggregationException>(sql);

    [Theory]
    [InlineData("SELECT id, SUM(amount) OVER () AS price FROM sales WHERE price > 1")]
    [InlineData("SELECT SUM(amount) AS price, MAX(price) AS y FROM sales")]
    [InlineData("SELECT s.id, SUM(s.amount) OVER () AS s FROM sales s WHERE s.id > 1")]
    [InlineData("SELECT SUM(amount) AS region FROM sales JOIN targets USING (region)", TargetSqlDialect.SqlServer)]
    public void AnAliasThatIsAClearColumn_DoesNotMatter(string sql, params TargetSqlDialect[] except) => ForEachDialect(dialect =>
    {
        if (!except.Contains(dialect)) Assert.Contains("CAST(NULL AS ", _harness.Compile(dialect, sql).Sql, StringComparison.Ordinal);
    });

    // ---- recursive definitions and metric views ----

    [Fact]
    public void InsideARecursiveDefinition_TheRefusalStays_OutsideTheItemIsReplaced()
    {
        const string anchor = "WITH RECURSIVE r (n, a) AS (SELECT 1, {0} FROM sales UNION ALL SELECT n + 1, a FROM r WHERE n < 3) ";
        ForEachDialect(dialect =>
        {
            Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, anchor.Replace("{0}", "MAX(amount)", StringComparison.Ordinal) + "SELECT n FROM r"));
            Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, "WITH RECURSIVE o AS (SELECT MAX(amount) AS m FROM sales) SELECT m FROM o"));
            var compiled = _harness.Compile(dialect, anchor.Replace("{0}", "amount", StringComparison.Ordinal) + "SELECT MAX(a) AS m, MAX(n) AS k FROM r");
            Assert.Equal(new[] { true, false }, compiled.OutputColumnMasks);
        });
    }

    [Fact]
    public void AMetricView_StaysRefused()
    {
        var view = new TableIdentity("main", "kpi");
        _harness.RowFilters.NoPolicy.Add(view);
        _harness.Mask(view, "revenue");
        var catalog = new InMemoryTableCatalog(
            [new TableCatalogEntry(view, ImmutableArray.Create(new CatalogColumn("region", "string"), new CatalogColumn("revenue", "decimal(18,2)")), ImmutableArray<string>.Empty, 1, default, IsMetricView: true)], "main");
        CompileRequest OnView(CompileRequest r) => r with { Policy = r.Policy with { Catalog = catalog } };
        foreach (var sql in new[] { "SELECT region, MEASURE(revenue) AS x FROM kpi GROUP BY region", "SELECT region, SUM(revenue) AS x FROM kpi GROUP BY region" })
        {
            var byDefault = Assert.ThrowsAny<Exception>(() => _harness.Compile(TargetSqlDialect.Databricks, sql, MaskedAggregateMode.Refuse, OnView));
            var asNull = Assert.ThrowsAny<Exception>(() => _harness.Compile(TargetSqlDialect.Databricks, sql, configure: OnView));
            Assert.Equal((byDefault.GetType(), byDefault.Message), (asNull.GetType(), asNull.Message));
        }
    }

    // ---- type and hint ----

    [Theory]
    [InlineData("SELECT region, MAX(doc) AS x FROM sales GROUP BY region")]
    [InlineData("SELECT region, UPPER(MAX(note)) AS x FROM sales GROUP BY region")]
    [InlineData("SELECT region, SUM(amount) > 5 AS x FROM sales GROUP BY region")]
    public void AnItemWithoutAType_IsRefusedWithTheFixedHint(string sql) => ForEachDialect(dialect =>
    {
        var ex = Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql));
        Assert.Equal("Wrap the item in CAST(... AS type) or leave it out.", ex.Hint);
        Assert.Equal(new MaskedAggregationException().Message, ex.Message);
        Assert.Null(Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, sql, MaskedAggregateMode.Refuse)).Hint);
    });

    [Fact]
    public void TheHint_IsNotGiven_WhenACastWouldNotHelp() => ForEachDialect(dialect =>
        Assert.Null(Assert.Throws<MaskedAggregationException>(() => _harness.Compile(dialect, "SELECT MAX(doc) OVER (ORDER BY amount) AS x FROM sales")).Hint));

    [Fact]
    public void ACast_MakesAnItemWithoutATypeReplaceable() => ForEachDialect(dialect =>
        Assert.Contains("CAST(NULL AS " + Spelled(dialect, "varchar") + ")", _harness.Compile(dialect, "SELECT region, CAST(UPPER(MAX(note)) AS varchar) AS x FROM sales GROUP BY region").Sql, StringComparison.Ordinal));

    [Fact]
    public void AnInvalidAggregateForTheType_FailsAsForEverybody()
    {
        // The type check judges the original item: a CAST around it does not make SUM over text valid.
        ForEachDialect(dialect => Assert.Throws<TrinoSqlEngine.Ast.Visitors.AggregateTypeInvalidException>(() =>
            _harness.Compile(dialect, "SELECT CAST(SUM(note) AS bigint) AS x FROM sales")));
    }

    // ---- caching: a template of one mode is never served to the other ----

    [Fact]
    public void TheCompileCache_KeepsTheModesApart_AndTheVerdictDependsOnTextCatalogAndPolicyOnly()
    {
        const string sql = "SELECT region, SUM(amount) AS s FROM sales GROUP BY region";
        var first = _harness.Compile(TargetSqlDialect.PostgreSql, sql);
        var second = _harness.Compile(TargetSqlDialect.PostgreSql, sql);
        Assert.Equal(1, _harness.Engine.CompileCache.Stats.Hits);
        Assert.Equal(first.Sql, second.Sql);
        Assert.Equal(first.OutputColumnMasks.AsEnumerable(), second.OutputColumnMasks.AsEnumerable());
        Assert.Throws<MaskedAggregationException>(() => _harness.Compile(TargetSqlDialect.PostgreSql, sql, MaskedAggregateMode.Refuse));

        // The person for whom the column is clear gets the values for the same text and mode.
        var clear = new MaskedAggregateHarness();
        clear.Masks.Masks.Clear();
        Assert.Contains("SUM(", clear.Compile(TargetSqlDialect.PostgreSql, sql, configure: r => r with { Policy = r.Policy with { TablesWithMaskedColumns = new HashSet<string>() } }).Sql, StringComparison.Ordinal);
    }
}
