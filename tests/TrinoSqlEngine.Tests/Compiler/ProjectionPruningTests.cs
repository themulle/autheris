using System.Collections.Frozen;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Issue #1681: a governed derived table projects only the catalog columns the statement can reach, and keeps every column whenever that
/// cannot be determined from the statement's identifiers (wildcards, whole-row references, NATURAL joins, TABLE, DML).
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class ProjectionPruningTests
{
    private static readonly TableIdentity Orders = new("dbo", "orders");
    private static readonly TableIdentity Customers = new("dbo", "customers");
    private static readonly TableIdentity Vault = new("dbo", "vault");

    private static readonly string[] OrderColumns =
        ["o_secret", "o_id", "o_tenant", "o_region", "o_status", "o_amount", "o_email", "o_cust", "o_created", "o_qty", "o_unused", "shared_key"];

    public static TheoryData<TargetSqlDialect> Dialects => new()
    {
        TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.DuckDb, TargetSqlDialect.Databricks
    };

    private static ImmutableArray<CatalogColumn> Cols(params string[] names) =>
        [.. names.Select(n => new CatalogColumn(n, n is "o_id" or "o_amount" or "o_cust" or "o_created" or "o_qty" or "cust_id" or "cust_limit" or "shared_key" ? "int" : "varchar(64)"))];

    private static MaskSpec Redact() => new(
        MaskKind.Redact,
        new MaskArguments(Constant: new PolicyParameterExpression("__mask_c", SqlParameterType.String, ParameterOrigin.Mask)),
        new Dictionary<string, PolicyValue> { ["__mask_c"] = new("***", SqlParameterType.String) }.ToFrozenDictionary());

    private static PolicyPredicate RegionIs(string parameter, string value) =>
        PolicyPredicate.Create(
            new BinaryExpression(new ColumnReference(new SqlQualifiedName([new SqlIdentifier("o_region", true)])), BinaryOperator.Equal,
                new PolicyParameterExpression(parameter, SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { [parameter] = new(value, SqlParameterType.String) });

    private static CompileRequest Request(TargetSqlDialect dialect, IPerCellColumnProvider? perCell = null)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Orders] = RegionIs("p_region", "EU");
        rowFilters.NoPolicy.Add(Customers);
        rowFilters.NoPolicy.Add(Vault);

        var masks = new DictMaskProvider();
        masks.Masks[(Orders, "o_secret")] = Redact();
        masks.Masks[(Orders, "o_email")] = Redact();
        masks.Masks[(Customers, "cust_phone")] = Redact();
        masks.Masks[(Vault, "v_a")] = Redact();
        masks.Masks[(Vault, "v_b")] = Redact();

        var catalog = new InMemoryTableCatalog(
        [
            new TableCatalogEntry(Orders, Cols(OrderColumns), "o_tenant", 1),
            new TableCatalogEntry(Customers, Cols("cust_id", "cust_name", "cust_limit", "cust_phone", "cust_unused", "shared_key"), null, 1),
            new TableCatalogEntry(Vault, Cols("v_a", "v_b"), null, 1)
        ], "dbo");

        var policy = new GovernancePolicy
        {
            RowFilters = rowFilters,
            Masks = masks,
            Catalog = catalog,
            Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String)
        };

        return new CompileRequest
        {
            TargetDialect = dialect,
            AllowExperimentalDialect = true,
            SqlServerVersion = dialect == TargetSqlDialect.SqlServer ? SqlServerVersion.Sql2019 : SqlServerVersion.Sql2017,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            Policy = perCell is null ? policy : policy with { PerCellColumns = perCell }
        };
    }

    private static CompiledSql Compile(TargetSqlDialect dialect, string sql, IPerCellColumnProvider? perCell = null) =>
        new FastSqlEngine().Compile(sql.AsMemory(), Request(dialect, perCell), CancellationToken.None);

    private static string Quote(TargetSqlDialect dialect, string name) => dialect switch
    {
        TargetSqlDialect.SqlServer => "[" + name + "]",
        TargetSqlDialect.Databricks => "`" + name + "`",
        _ => "\"" + name + "\""
    };

    // A governed derived table projects a column as "<expr> AS <quoted name>"; the plain form is "<quoted> AS <quoted>".
    private static bool Projects(TargetSqlDialect dialect, string sql, string column) =>
        sql.Contains(" AS " + Quote(dialect, column), StringComparison.Ordinal);

    private static bool ProjectsUnmasked(TargetSqlDialect dialect, string sql, string column) =>
        sql.Contains(Quote(dialect, column) + " AS " + Quote(dialect, column), StringComparison.Ordinal);

    private static void AssertMasked(TargetSqlDialect dialect, string sql, string column)
    {
        Assert.True(Projects(dialect, sql, column), $"{column} is not projected: {sql}");
        Assert.False(ProjectsUnmasked(dialect, sql, column), $"{column} is projected without its mask: {sql}");
    }

    private static void AssertEveryOrderColumn(TargetSqlDialect dialect, string sql)
    {
        foreach (var column in OrderColumns)
        {
            Assert.True(Projects(dialect, sql, column), $"{column} is not projected: {sql}");
        }

        AssertMasked(dialect, sql, "o_secret");
        AssertMasked(dialect, sql, "o_email");
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void UnreferencedMaskedColumn_IsNotEmitted(TargetSqlDialect dialect)
    {
        var sql = Compile(dialect, "SELECT o_id, o_status FROM dbo.orders").Sql;

        Assert.True(ProjectsUnmasked(dialect, sql, "o_id"), sql);
        Assert.True(ProjectsUnmasked(dialect, sql, "o_status"), sql);
        foreach (var absent in new[] { "o_secret", "o_email", "o_amount", "o_unused", "o_cust" })
        {
            Assert.DoesNotContain(absent, sql, StringComparison.Ordinal);
        }
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void MaskedColumnReferencedOnlyInWhere_IsStillRejectedByTheMaskGuard(TargetSqlDialect dialect)
    {
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(dialect, "SELECT o_id FROM dbo.orders WHERE o_email = 'a@b.c'"));
        Assert.Throws<MaskedColumnPredicateException>(() => Compile(dialect, "SELECT o_id FROM dbo.orders o WHERE EXISTS (SELECT 1 FROM dbo.customers c WHERE c.cust_name = o.o_email)"));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void MaskedColumnSelected_IsProjectedWithItsMask(TargetSqlDialect dialect)
    {
        var sql = Compile(dialect, "SELECT o_id, o_email FROM dbo.orders").Sql;

        AssertMasked(dialect, sql, "o_email");
        Assert.DoesNotContain("o_secret", sql, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void RowPolicyColumnNotSelected_PolicyStillApplied(TargetSqlDialect dialect)
    {
        var compiled = Compile(dialect, "SELECT o_id FROM dbo.orders");

        // The tenant and row-policy predicates read the physical table inside the derived table; their columns need no projection.
        Assert.False(Projects(dialect, compiled.Sql, "o_region"), compiled.Sql);
        Assert.False(Projects(dialect, compiled.Sql, "o_tenant"), compiled.Sql);
        Assert.Contains(Quote(dialect, "o_region") + " = ", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(Quote(dialect, "o_tenant"), compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(new SecurityPredicateId(Orders.ToString(), 0), compiled.AppliedPredicates);
        Assert.Contains(new SecurityPredicateId(Orders.ToString(), 1), compiled.AppliedPredicates);
    }

    public static TheoryData<TargetSqlDialect, string> Wildcards()
    {
        var data = new TheoryData<TargetSqlDialect, string>();
        foreach (var dialect in Dialects)
        {
            data.Add(dialect, "SELECT * FROM dbo.orders");
            data.Add(dialect, "SELECT o.* FROM dbo.orders o");
            data.Add(dialect, "SELECT x.o_id FROM (SELECT * FROM dbo.orders) x");
            data.Add(dialect, "SELECT c.cust_name, o.* FROM dbo.customers c JOIN dbo.orders o ON o.o_cust = c.cust_id");
            data.Add(dialect, "WITH w AS (SELECT * FROM dbo.orders) SELECT o_id FROM w");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Wildcards))]
    [Trait("Category", "Security")]
    public void SelectStar_AndQualifiedStar_KeepEveryColumn(TargetSqlDialect dialect, string statement)
    {
        AssertEveryOrderColumn(dialect, Compile(dialect, statement).Sql);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void JoinKeysAndUsingColumns_AreProjected(TargetSqlDialect dialect)
    {
        var sql = Compile(dialect, "SELECT c.cust_name FROM dbo.customers c JOIN dbo.orders o ON o.o_cust = c.cust_id AND o.o_qty > 1").Sql;
        Assert.True(ProjectsUnmasked(dialect, sql, "o_cust"), sql);
        Assert.True(ProjectsUnmasked(dialect, sql, "o_qty"), sql);
        Assert.True(ProjectsUnmasked(dialect, sql, "cust_id"), sql);
        Assert.DoesNotContain("o_amount", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("cust_phone", sql, StringComparison.Ordinal);

        if (dialect != TargetSqlDialect.SqlServer)
        {
            var usingSql = Compile(dialect, "SELECT cust_name FROM dbo.customers JOIN dbo.orders USING (shared_key)").Sql;
            Assert.True(ProjectsUnmasked(dialect, usingSql, "shared_key"), usingSql);
            Assert.DoesNotContain("o_amount", usingSql, StringComparison.Ordinal);
        }
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void CorrelatedSubqueryColumn_IsProjected(TargetSqlDialect dialect)
    {
        var sql = Compile(dialect,
            "SELECT c.cust_name FROM dbo.customers c WHERE EXISTS (SELECT 1 FROM dbo.orders o WHERE o.o_cust = c.cust_id AND o.o_amount > c.cust_limit)").Sql;

        foreach (var column in new[] { "cust_name", "cust_id", "cust_limit", "o_cust", "o_amount" })
        {
            Assert.True(ProjectsUnmasked(dialect, sql, column), $"{column}: {sql}");
        }

        Assert.DoesNotContain("o_status", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("cust_unused", sql, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void CteAndSetOperationColumns_AreProjected(TargetSqlDialect dialect)
    {
        var sql = Compile(dialect,
            "WITH x AS (SELECT o_status AS s FROM dbo.orders) SELECT s FROM x UNION SELECT cust_name FROM dbo.customers").Sql;

        Assert.True(ProjectsUnmasked(dialect, sql, "o_status"), sql);
        Assert.True(ProjectsUnmasked(dialect, sql, "cust_name"), sql);
        Assert.DoesNotContain("o_amount", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("cust_id", sql, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void OrderByGroupByHavingWindowColumns_AreProjected(TargetSqlDialect dialect)
    {
        var grouped = Compile(dialect,
            "SELECT o_status, COUNT(*) AS n FROM dbo.orders GROUP BY o_status HAVING MAX(o_qty) > 1 ORDER BY o_status").Sql;
        Assert.True(ProjectsUnmasked(dialect, grouped, "o_status"), grouped);
        Assert.True(ProjectsUnmasked(dialect, grouped, "o_qty"), grouped);
        Assert.DoesNotContain("o_amount", grouped, StringComparison.Ordinal);

        // Window functions are not permitted on a table with a row policy on every dialect; customers has none.
        var windowed = Compile(dialect,
            "SELECT cust_id, ROW_NUMBER() OVER (PARTITION BY cust_name ORDER BY cust_limit) AS rn FROM dbo.customers ORDER BY shared_key").Sql;
        foreach (var column in new[] { "cust_id", "cust_name", "cust_limit", "shared_key" })
        {
            Assert.True(ProjectsUnmasked(dialect, windowed, column), $"{column}: {windowed}");
        }

        Assert.DoesNotContain("cust_unused", windowed, StringComparison.Ordinal);

        // ORDER BY an alias or an ordinal reaches the column through the select item.
        var aliased = Compile(dialect, "SELECT o_amount AS a, o_qty FROM dbo.orders ORDER BY a, 2").Sql;
        Assert.True(ProjectsUnmasked(dialect, aliased, "o_amount"), aliased);
        Assert.True(ProjectsUnmasked(dialect, aliased, "o_qty"), aliased);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void CountStar_ProjectsOneUnmaskedColumn(TargetSqlDialect dialect)
    {
        // The first catalog column (o_secret) is masked: the first unmasked column stands in, no mask is emitted.
        var sql = Compile(dialect, "SELECT COUNT(*) AS n FROM dbo.orders").Sql;
        Assert.True(ProjectsUnmasked(dialect, sql, "o_id"), sql);
        Assert.DoesNotContain("o_secret", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("o_email", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("o_status", sql, StringComparison.Ordinal);

        // Every column is masked: one column is needed for a valid derived table and it keeps its mask.
        var vault = Compile(dialect, "SELECT COUNT(*) AS n FROM dbo.vault").Sql;
        AssertMasked(dialect, vault, "v_a");
        Assert.DoesNotContain("v_b", vault, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void PerCellColumnNotReferenced_IsNotEmitted_PredicatesUnchanged(TargetSqlDialect dialect)
    {
        var perCell = new SinglePerCell(Orders, new PerCellTablePolicy(
            [new PerCellSignatureSpec(RegionIs("p_eu", "EU")), new PerCellSignatureSpec(RegionIs("p_us", "US"))],
            new Dictionary<string, PerCellColumnRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["o_email"] = new(ImmutableArray.Create(0), ImmutableArray.Create(1))
            }));

        var pruned = Compile(dialect, "SELECT o_id FROM dbo.orders", perCell);
        Assert.DoesNotContain("o_email", pruned.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain("CASE", pruned.Sql, StringComparison.OrdinalIgnoreCase);

        var selected = Compile(dialect, "SELECT o_id, o_email FROM dbo.orders", perCell);
        Assert.Contains("CASE WHEN", selected.Sql, StringComparison.OrdinalIgnoreCase);
        AssertMasked(dialect, selected.Sql, "o_email");

        // The derived-table WHERE (tenant and signature union) is the same with and without the per-cell column (bind numbering aside).
        Assert.Equal(WhereOfDerivedTable(selected.Sql), WhereOfDerivedTable(pruned.Sql));
        Assert.Equal(selected.AppliedPredicates.ToArray(), pruned.AppliedPredicates.ToArray());
        Assert.Contains(new SecurityPredicateId(Orders.ToString(), 1), pruned.AppliedPredicates);
    }

    private static string WhereOfDerivedTable(string sql)
    {
        int where = sql.IndexOf(" WHERE ", StringComparison.Ordinal);
        Assert.True(where > 0, sql);
        return System.Text.RegularExpressions.Regex.Replace(sql[where..], @"(@p|\$|:p)[0-9]+", "?");
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [Trait("Category", "Security")]
    public void Dml_KeepsEveryColumn(TargetSqlDialect dialect)
    {
        var harness = new ClientListHarness();
        var compiled = harness.Compile(dialect,
            "DELETE FROM orders WHERE id = 1 AND id IN (SELECT id FROM orders WHERE status = 'x')",
            statements: StatementPermissions.Delete);

        // The source subquery of the DML statement keeps the whole governed projection.
        Assert.Contains("Amount", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Region", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    public static TheoryData<string> UndeterminedStatements => new()
    {
        "SELECT * FROM dbo.orders",
        "SELECT o.* FROM dbo.orders o",
        "SELECT o FROM dbo.orders o",
        "SELECT o.o_id FROM dbo.orders o WHERE o IS NOT NULL",
        "SELECT o_id FROM dbo.orders WHERE orders IS NOT NULL",
        "SELECT o_id FROM dbo.orders NATURAL JOIN dbo.customers",
        "TABLE dbo.orders",
        "SELECT columns('o_.*') FROM dbo.orders",
        "SELECT o_id FROM dbo.orders WHERE o_id IN (SELECT * FROM dbo.customers)"
    };

    [Theory]
    [MemberData(nameof(UndeterminedStatements))]
    [Trait("Category", "Security")]
    public void UndeterminedColumnUse_HasNoDemand(string sql)
    {
        Assert.Null(ProjectionDemand.Analyze(Build(sql), default));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void NonSelectStatement_HasNoDemand()
    {
        Assert.Null(ProjectionDemand.Analyze(Build("DELETE FROM dbo.orders WHERE o_id = 1"), default));
        Assert.Null(ProjectionDemand.Analyze(Build("UPDATE dbo.orders SET o_status = 'x' WHERE o_id = 1"), default));
    }

    [Fact]
    public void Demand_CoversOnlyTheAnalyzedTableReferences_AndAddsKeysetColumns()
    {
        var statement = (SelectStatement)Build("SELECT O_ID FROM dbo.orders");
        var demand = ProjectionDemand.Analyze(statement, ["o_created"]);

        Assert.NotNull(demand);
        var table = Assert.IsType<NamedTableSource>(((QuerySpecification)statement.Body).From);
        Assert.True(demand.Covers(table));
        Assert.False(demand.Covers(table with { }));   // an equal but different instance (a visitor-built source) is not pruned
        Assert.True(demand.Needs("o_id"));
        Assert.True(demand.Needs("o_created"));
        Assert.False(demand.Needs("o_amount"));
        Assert.True(demand.Needs("caf\u00e9"));   // a non-ASCII catalog name is never pruned (accent-insensitive collations)
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IdentifierWithTrailingBlanks_KeepsTheColumnItNamesOnSqlServer()
    {
        // SQL Server resolves [o_qty ] to the column o_qty (blank-padded comparison); pruning must not drop it.
        var sql = Compile(TargetSqlDialect.SqlServer, "SELECT \"o_qty \" FROM dbo.orders").Sql;
        Assert.True(ProjectsUnmasked(TargetSqlDialect.SqlServer, sql, "o_qty"), sql);

        var demand = ProjectionDemand.Analyze(Build("SELECT \"o_qty  \" FROM dbo.orders o"), default);
        Assert.NotNull(demand);
        Assert.True(demand.Needs("o_qty"));
        Assert.True(demand.Needs("o_qty "));   // a catalog name with a trailing blank is the same name
        Assert.False(demand.Needs("o_amount"));

        // A trailing-blank spelling of a table source name is still a possible whole-row reference.
        Assert.Null(ProjectionDemand.Analyze(Build("SELECT \"o \" FROM dbo.orders o"), default));
    }

    private static SqlStatement Build(string sql)
    {
        var (tree, _) = new FastSqlEngine().Parse(sql.AsMemory(), SqlTokenSecurityOptions.None);
        return new SqlAstBuilder(new AstBuilderOptions { EnforceReadOnlyQueries = false, EnforceFunctionPolicy = false }).BuildStatement(tree);
    }

    private sealed class SinglePerCell(TableIdentity target, PerCellTablePolicy policy) : IPerCellColumnProvider
    {
        public PerCellTablePolicy? GetPolicy(TableIdentity table) => table == target ? policy : null;
    }
}
