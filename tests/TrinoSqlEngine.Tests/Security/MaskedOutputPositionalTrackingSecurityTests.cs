using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;
using Xunit;

namespace TrinoSqlEngine.Tests.Security;

/// <summary>
/// Regression tests verifying positional masked-output tracking across CTEs, derived tables,
/// unaliased expressions, set operations, LATERAL / FROM-less scalar subqueries, and NATURAL JOINs.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed class MaskedOutputPositionalTrackingSecurityTests
{
    private static readonly TableIdentity Customers = new("dbo", "Customers");
    private static readonly TableIdentity Accounts = new("dbo", "Accounts");
    private static readonly TableIdentity Orders = new("dbo", "Orders");

    private static void VisitWithUnknownTableColumns(string sql)
    {
        var catalog = new InMemoryTableCatalog(
            new[]
            {
                new TableCatalogEntry(Customers, ImmutableArray<CatalogColumn>.Empty, 1),
                new TableCatalogEntry(Accounts, ImmutableArray<CatalogColumn>.Empty, 1)
            },
            "dbo");
        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Customers);
        rowFilters.NoPolicy.Add(Accounts);
        var typed = new TypedPolicyContext(
            catalog,
            rowFilters,
            new DictMaskProvider(),
            DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql));
        var visitor = new AstSecurityVisitor(
            new AstSecurityVisitorOptions
            {
                MaskedColumns = new CustomerMaskLookup(),
                TableColumns = _ => null,
                TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "customers", "dbo.customers" }
            },
            typed);
        visitor.Visit(CompilerTestHelpers.Build(sql));
    }

    private static CompiledSql Compile(
        string sql,
        TargetSqlDialect dialect = TargetSqlDialect.PostgreSql)
    {
        var customerCols = ImmutableArray.Create(
            new CatalogColumn("Id", "int"),
            new CatalogColumn("Email", "varchar(128)"),
            new CatalogColumn("TenantId", "varchar(64)"),
            new CatalogColumn("Name", "varchar(64)"));

        var accountCols = ImmutableArray.Create(
            new CatalogColumn("Id", "int"),
            new CatalogColumn("TenantId", "varchar(64)"),
            new CatalogColumn("Name", "varchar(64)"));

        var orderCols = ImmutableArray.Create(
            new CatalogColumn("Id", "int"),
            new CatalogColumn("TenantId", "varchar(64)"),
            new CatalogColumn("Region", "varchar(64)"),
            new CatalogColumn("Amount", "decimal(10,2)"));

        var catalog = new InMemoryTableCatalog(
            new[]
            {
                new TableCatalogEntry(Customers, customerCols, 1),
                new TableCatalogEntry(Accounts, accountCols, 1),
                new TableCatalogEntry(Orders, orderCols, 1)
            },
            "dbo");

        var masks = new DictMaskProvider();
        masks.Masks[(Customers, "email")] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);

        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Customers);
        rowFilters.NoPolicy.Add(Accounts);
        rowFilters.NoPolicy.Add(Orders);

        return new FastSqlEngine().Compile(
            sql.AsMemory(),
            new CompileRequest
            {
                TargetDialect = dialect,
                TokenGuards = SqlTokenSecurityOptions.Strict,
                Policy = new GovernancePolicy
                {
                    RowFilters = rowFilters,
                    Masks = masks,
                    Catalog = catalog                }
            },
            CancellationToken.None);
    }

    // ── Shape (a): CTE and derived-table column alias lists combined with wildcards ──

    [Theory]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT * FROM customers) SELECT a FROM c WHERE b = 'x'")]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT * FROM customers) SELECT a FROM c WHERE a = 1 ORDER BY b")]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT email, id, tenantid, name FROM customers) SELECT a FROM c WHERE a = 'x'")]
    [InlineData("WITH c(a, b, c2, d2) AS (TABLE customers) SELECT a FROM c WHERE b = 'x'")]
    [InlineData("WITH c1 AS (SELECT * FROM customers), c2(a, b, c3, d3) AS (SELECT * FROM c1) SELECT a FROM c2 WHERE b = 'x'")]
    [InlineData("SELECT d.a FROM (SELECT * FROM customers) d(a, b, c2, d2) WHERE d.b = 'x'")]
    [InlineData("SELECT d.a FROM (SELECT t.* FROM customers t) d(a, b, c2, d2) WHERE d.b = 'x'")]
    [InlineData("SELECT d.a FROM (SELECT * FROM customers) d(a, b) WHERE d.a = 'x'")]
    [InlineData("SELECT d.a FROM (SELECT id, email FROM customers) d(a, b, extra) WHERE d.a = 'x'")]
    public void ShapeA_ColumnAliasListWithWildcard_PredicateOnMaskedOrdinal_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql));
    }

    [Theory]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT * FROM customers) SELECT count(*) FROM c GROUP BY b")]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT * FROM customers) SELECT max(b) FROM c")]
    [InlineData("SELECT count(*) FROM (SELECT * FROM customers) d(a, b, c2, d2) GROUP BY d.b")]
    [InlineData("SELECT count(*) FROM (SELECT t.* FROM customers t) d(a, b, c2, d2) GROUP BY d.b")]
    public void ShapeA_ColumnAliasListWithWildcard_AggregationOnMaskedOrdinal_IsRejected(string sql)
    {
        Assert.Throws<MaskedAggregationException>(() => Compile(sql));
    }

    [Theory]
    [InlineData("WITH c(a, b, c2, d2) AS (SELECT * FROM customers) SELECT a, b FROM c WHERE a = 1")]
    [InlineData("SELECT d.a, d.b FROM (SELECT * FROM customers) d(a, b, c2, d2) WHERE d.a = 1")]
    public void ShapeA_ColumnAliasListWithWildcard_PredicateOnUnmaskedOrdinal_Succeeds(string sql)
    {
        var compiled = Compile(sql);
        Assert.Contains("CAST(NULL AS", compiled.Sql);
    }

    [Fact]
    public void ShapeA_UnknownTableColumnsWithCteColumnAliasListAndWildcard_FailsClosed()
    {
        Assert.Throws<MaskedColumnPredicateException>(() =>
            VisitWithUnknownTableColumns("WITH c(a, b) AS (SELECT * FROM customers) SELECT a FROM c WHERE a = 'x'"));
    }

    // ── Shape (b): Unaliased masked expressions in CTEs and derived tables ──

    [Theory]
    [InlineData("SELECT x, count(*) FROM (SELECT upper(email) FROM customers) d(x) GROUP BY x")]
    [InlineData("SELECT count(*) FROM (SELECT upper(email) FROM customers) d GROUP BY d.upper")]
    [InlineData("SELECT count(*) FROM (SELECT upper(email) FROM customers) d GROUP BY upper")]
    [InlineData("WITH c AS (SELECT upper(email) FROM customers) SELECT count(*) FROM c GROUP BY upper")]
    [InlineData("WITH c(x) AS (SELECT upper(email) FROM customers) SELECT count(*) FROM c GROUP BY x")]
    public void ShapeB_UnaliasedMaskedExpression_Aggregation_IsRejected(string sql)
    {
        Assert.Throws<MaskedAggregationException>(() => Compile(sql));
    }

    [Theory]
    [InlineData("SELECT 1 FROM (SELECT upper(email) FROM customers) d WHERE d.upper = 'x'")]
    [InlineData("SELECT 1 FROM (SELECT upper(email) FROM customers) d WHERE d.\"upper(email)\" = 'x'")]
    [InlineData("SELECT 1 FROM (SELECT upper(email) FROM customers) d WHERE d._col0 = 'x'")]
    [InlineData("SELECT 1 FROM (SELECT upper(email) FROM customers) d WHERE _col0 = 'x'")]
    [InlineData("SELECT 1 FROM (SELECT email || '_suffix' FROM customers) d WHERE d._col0 = 'x'")]
    [InlineData("SELECT 1 FROM (SELECT upper(email) FROM customers) d(x) WHERE d.x = 'x'")]
    [InlineData("WITH c AS (SELECT upper(email) FROM customers) SELECT 1 FROM c WHERE upper = 'x'")]
    [InlineData("WITH c AS (SELECT upper(email) FROM customers) SELECT 1 FROM c WHERE _col0 = 'x'")]
    [InlineData("WITH c AS (SELECT upper(email) FROM customers) SELECT 1 FROM c ORDER BY upper")]
    public void ShapeB_UnaliasedMaskedExpression_PredicateOrOrderBy_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql));
    }

    [Fact]
    public void ShapeB_MixedDerivedProjection_KnownUnmaskedSiblingRemainsAllowed()
    {
        var compiled = Compile("SELECT d.id FROM (SELECT id, upper(email) FROM customers) d WHERE d.id = 1");
        Assert.Contains("WHERE", compiled.Sql);
    }

    // ── Shape (c): Set operations mapping branch masks onto left-branch column names ──

    [Theory]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) SELECT n FROM c ORDER BY n")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION SELECT email FROM customers) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts INTERSECT SELECT email FROM customers) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts EXCEPT SELECT email FROM customers) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("WITH c AS (SELECT email AS n FROM customers UNION ALL SELECT name FROM accounts) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION ALL SELECT region AS r FROM orders UNION ALL SELECT email FROM customers) SELECT n FROM c WHERE n = 'x'")]
    [InlineData("SELECT d.n FROM (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) d WHERE d.n = 'x'")]
    [InlineData("SELECT d.b FROM (SELECT id, name FROM accounts UNION ALL SELECT id, email FROM customers) d(a, b) WHERE d.b = 'x'")]
    public void ShapeC_SetOperation_MaskedInAnyBranch_PredicateOrOrderBy_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql));
    }

    [Theory]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) SELECT count(*) FROM c GROUP BY n")]
    [InlineData("WITH c AS (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) SELECT max(n) FROM c")]
    [InlineData("SELECT count(*) FROM (SELECT name AS n FROM accounts UNION ALL SELECT email FROM customers) d GROUP BY d.n")]
    public void ShapeC_SetOperation_MaskedInAnyBranch_Aggregation_IsRejected(string sql)
    {
        Assert.Throws<MaskedAggregationException>(() => Compile(sql));
    }

    [Fact]
    public void ShapeC_SetOperation_UnmaskedPositionRemainsAllowed()
    {
        var compiled = Compile("SELECT d.a FROM (SELECT id, name FROM accounts UNION ALL SELECT id, email FROM customers) d(a, b) WHERE d.a = 1");
        Assert.Contains("WHERE", compiled.Sql);
    }

    // ── Shape (d): FROM-less specifications (LATERAL and projection scalar subqueries) ──

    [Theory]
    [InlineData("SELECT c.id FROM customers c, LATERAL (SELECT 1 WHERE c.email = 'x') l", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT 1 WHERE c.email = 'x') l", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT 1 WHERE c.email = 'x') l", TargetSqlDialect.SqlServer)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT c.email AS e) l WHERE l.e = 'x'", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT c.email AS e) l WHERE l.e = 'x'", TargetSqlDialect.SqlServer)]
    [InlineData("SELECT c.id, (SELECT 1 WHERE c.email = 'x') AS hit FROM customers c", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id, (SELECT 1 WHERE c.email = 'x') AS hit FROM customers c", TargetSqlDialect.SqlServer)]
    [InlineData("SELECT a.id FROM accounts a WHERE 'x' = (SELECT d.e FROM (SELECT email AS e FROM customers) d LIMIT 1)", TargetSqlDialect.PostgreSql)]
    public void ShapeD_LateralAndScalarSubqueries_PredicateOnMaskedColumn_IsRejected(string sql, TargetSqlDialect dialect)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql, dialect));
    }

    [Theory]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT count(*) WHERE c.email = 'x') l", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT 1 GROUP BY c.email) l", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id, (SELECT max(c.email)) AS hit FROM customers c", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id, (SELECT max(c.email)) AS hit FROM customers c", TargetSqlDialect.SqlServer)]
    [InlineData("SELECT max((SELECT d.e FROM (SELECT email AS e FROM customers) d LIMIT 1)) FROM accounts", TargetSqlDialect.PostgreSql)]
    public void ShapeD_LateralAndScalarSubqueries_AggregationOrGroupingOnMaskedColumn_IsRejected(string sql, TargetSqlDialect dialect)
    {
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, dialect));
    }

    [Theory]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT 1 WHERE c.id = 1) l", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT c.id FROM customers c CROSS JOIN LATERAL (SELECT 1 WHERE c.id = 1) l", TargetSqlDialect.SqlServer)]
    [InlineData("SELECT c.id, (SELECT 1 WHERE c.id = 1) AS hit FROM customers c", TargetSqlDialect.PostgreSql)]
    public void ShapeD_LateralAndScalarSubqueries_UnmaskedColumn_Succeeds(string sql, TargetSqlDialect dialect)
    {
        var compiled = Compile(sql, dialect);
        Assert.NotEmpty(compiled.Sql);
    }

    // ── Shape (e): NATURAL JOIN ──

    [Theory]
    [InlineData("SELECT c.id FROM customers c NATURAL JOIN accounts a")]
    [InlineData("SELECT a.id FROM accounts a NATURAL JOIN customers c")]
    [InlineData("SELECT d.id FROM (SELECT id, email FROM customers) d NATURAL JOIN accounts a")]
    [InlineData("WITH c AS (SELECT id, email FROM customers) SELECT c.id FROM c NATURAL JOIN accounts a")]
    [InlineData("SELECT d.x FROM (SELECT id, name FROM accounts UNION ALL SELECT id, email FROM customers) d(id, x) NATURAL JOIN accounts a")]
    public void ShapeE_NaturalJoin_WhenEitherSideExposesMaskedColumn_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql));
    }

    [Fact]
    public void ShapeE_NaturalJoin_WhenUnknownTableColumnsAndTableHasMask_IsRejected()
    {
        Assert.Throws<MaskedColumnPredicateException>(() =>
            VisitWithUnknownTableColumns("SELECT a.id FROM accounts a NATURAL JOIN customers c"));
    }

    [Fact]
    public void ShapeE_NaturalJoin_WhenBothSidesExposeOnlyKnownUnmaskedColumns_Succeeds()
    {
        var compiled = Compile(
            "SELECT d.id FROM (SELECT id, name FROM customers) d NATURAL JOIN (SELECT id, name FROM accounts) a",
            TargetSqlDialect.PostgreSql);
        Assert.Contains("NATURAL JOIN", compiled.Sql);
    }

    // ── CR-SQL-01: Positional ordinals, SELECT aliases, and GROUP BY ALL on masked columns ──

    [Theory]
    [InlineData("SELECT email, count(*) FROM customers GROUP BY 1", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT id, email, count(*) FROM customers GROUP BY 2", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT email AS alias_col, count(*) FROM customers GROUP BY alias_col", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT email, count(*) FROM customers GROUP BY ALL", TargetSqlDialect.DuckDb)]
    [InlineData("SELECT *, count(*) FROM customers GROUP BY ALL", TargetSqlDialect.DuckDb)]
    [InlineData("SELECT email, count(*) FROM customers GROUP BY ALL", TargetSqlDialect.Databricks)]
    [InlineData("SELECT email, count(*) FROM customers GROUP BY ROLLUP (1)", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT email, count(*) FROM customers GROUP BY GROUPING SETS ((1), ())", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT email AS alias_col, count(*) FROM customers GROUP BY ROLLUP (alias_col)", TargetSqlDialect.PostgreSql)]
    public void GroupBy_PositionalOrdinalOrAliasOrAll_OnMaskedColumn_IsRejected(string sql, TargetSqlDialect dialect)
    {
        Assert.Throws<MaskedAggregationException>(() => Compile(sql, dialect));
    }

    [Theory]
    [InlineData("SELECT email FROM customers ORDER BY 1")]
    [InlineData("SELECT id, email FROM customers ORDER BY 2")]
    [InlineData("SELECT email FROM customers ORDER BY (1)")]
    public void OrderBy_PositionalOrdinal_OnMaskedColumn_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(sql));
    }

    [Theory]
    [InlineData("SELECT id, count(*) FROM customers GROUP BY 1", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT id, count(*) FROM customers GROUP BY ALL", TargetSqlDialect.DuckDb)]
    [InlineData("SELECT id AS alias_col, count(*) FROM customers GROUP BY alias_col", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT id, email FROM customers ORDER BY 1", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT id FROM customers ORDER BY 1", TargetSqlDialect.PostgreSql)]
    [InlineData("SELECT *, count(*) FROM accounts GROUP BY ALL", TargetSqlDialect.DuckDb)]
    public void GroupByAndOrderBy_PositionalOrdinalOrAliasOrAll_OnUnmaskedColumn_Succeeds(string sql, TargetSqlDialect dialect)
    {
        var compiled = Compile(sql, dialect);
        Assert.NotEmpty(compiled.Sql);
    }

    private sealed class CustomerMaskLookup : IMaskedColumnLookup
    {
        public bool HasMask(string normalizedTableName, string columnName) =>
            (string.Equals(normalizedTableName, "customers", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(normalizedTableName, "dbo.customers", StringComparison.OrdinalIgnoreCase)) &&
            string.Equals(columnName, "email", StringComparison.OrdinalIgnoreCase);
    }
}
