using System.Collections.Frozen;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// The structured WebSQL view is compiled to a wrapper around the stored statement (<c>SELECT * FROM (stored) AS v WHERE ... ORDER BY ...</c>).
/// These tests pin that the wrapper is governed like any statement: the inner row rule and masks still apply, a masked output column
/// is refused in the outer filter and sort, and the SQL Server LIKE pattern is admitted only for a gateway-owned parameter.
/// </summary>
[Trait("Category", "SqlGate")]
public class StructuredViewWrapperTests
{
    private const string Inner = "SELECT id, region, email FROM orders WHERE amount > __param_min";

    private static ClientListHarness Harness()
    {
        var h = new ClientListHarness();
        h.RowFilters.NoPolicy.Remove(Orders);
        h.RowFilters.Predicates[Orders] = PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("Region", true)])),
                BinaryOperator.Equal, new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });
        h.Masks.Masks[(Orders, "email")] = new MaskSpec(
            MaskKind.Redact,
            new MaskArguments(Constant: new PolicyParameterExpression("m_redact", SqlParameterType.String, ParameterOrigin.Mask)),
            new Dictionary<string, PolicyValue> { ["m_redact"] = new("[REDACTED]", SqlParameterType.String) }.ToFrozenDictionary());
        return h;
    }

    private static string Wrap(string where, string? orderBy = null) =>
        $"SELECT * FROM (\n{Inner}\n) AS v WHERE {where}" + (orderBy is null ? string.Empty : $" ORDER BY {orderBy}");

    public static IEnumerable<object[]> Dialects() => ClientListHarness.DialectData();

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void Inner_row_rule_and_mask_still_apply_under_a_view_filter(TargetSqlDialect dialect)
    {
        var h = Harness();

        var compiled = h.Compile(dialect, Wrap("v.region = __param_gw_tf_0"));

        // the row rule value is a policy bind, the filter value is the gateway slot; neither is inlined
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_0");
        Assert.DoesNotContain("EU", compiled.Sql, StringComparison.Ordinal);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Mask);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void A_masked_output_column_is_refused_in_the_view_filter(TargetSqlDialect dialect)
    {
        var h = Harness();

        // counter-check: the unmasked column compiles
        h.Compile(dialect, Wrap("v.id = __param_gw_tf_0"));

        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(dialect, Wrap("v.email = __param_gw_tf_0")));
        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(dialect, Wrap("v.email IS NULL")));
        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(dialect, Wrap("NOT (v.id = __param_gw_tf_0 OR v.email = __param_gw_tf_1)")));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void A_masked_output_column_is_refused_in_the_view_sort(TargetSqlDialect dialect)
    {
        var h = Harness();

        h.Compile(dialect, Wrap("v.id = __param_gw_tf_0", "v.id DESC"));

        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(dialect, Wrap("v.id = __param_gw_tf_0", "v.email DESC")));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    [Trait("Category", "Security")]
    public void The_view_cannot_read_a_table_the_inner_statement_does_not_read(TargetSqlDialect dialect)
    {
        var h = Harness();

        // the outer query is reduced to the derived table: a second table in the view text is governed (and here unknown) like any statement
        Assert.ThrowsAny<Exception>(() => h.Compile(dialect, "SELECT * FROM (" + Inner + ") AS v WHERE v.id IN (SELECT secret FROM not_in_catalog)"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Sql_server_like_pattern_is_admitted_only_for_a_gateway_owned_parameter()
    {
        var h = Harness();
        const string sql = "SELECT * FROM (SELECT id, region FROM orders) AS v WHERE v.region LIKE __param_gw_tf_0 ESCAPE '!'";

        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(TargetSqlDialect.SqlServer, sql));

        var request = h.Request(TargetSqlDialect.SqlServer) with { GatewayLikePatternParameters = new HashSet<string> { "gw_tf_0" }.ToFrozenSet() };
        var compiled = h.Engine.Compile(sql.AsMemory(), request, CancellationToken.None);

        Assert.Contains("LIKE", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> AllDialects() =>
    [
        [TargetSqlDialect.PostgreSql],
        [TargetSqlDialect.SqlServer],
        [TargetSqlDialect.Oracle],
        [TargetSqlDialect.DuckDb],
        [TargetSqlDialect.Databricks]
    ];

    [Theory]
    [MemberData(nameof(AllDialects))]
    [Trait("Category", "Security")]
    public void Temporal_comparison_through_derived_table_propagates_bind_family_across_all_dialects(TargetSqlDialect dialect)
    {
        var h = Harness();
        var (idType, tenantType, regionType, amountType, dateType, tsType) = dialect switch
        {
            TargetSqlDialect.SqlServer => ("int", "nvarchar(64)", "nvarchar(20)", "decimal(18,2)", "date", "datetime2"),
            TargetSqlDialect.Oracle => ("NUMBER(10)", "VARCHAR2(64)", "VARCHAR2(20)", "NUMBER(18,2)", "DATE", "TIMESTAMP"),
            _ => ("integer", "varchar", "varchar", "decimal(18,2)", "date", "timestamp")
        };
        var catalog = new InMemoryTableCatalog(
        [
            new TableCatalogEntry(Orders, System.Collections.Immutable.ImmutableArray.Create(
                new CatalogColumn("Id", idType),
                new CatalogColumn("TenantId", tenantType),
                new CatalogColumn("Region", regionType),
                new CatalogColumn("Amount", amountType),
                new CatalogColumn("order_date", dateType),
                new CatalogColumn("created_at", tsType)),
                "TenantId", 1)
        ], "dbo");

        const string sql =
            "SELECT * FROM (\nSELECT id, order_date, created_at FROM orders WHERE amount > __param_min\n) AS v " +
            "WHERE v.order_date >= __param_gw_tf_0 AND v.created_at BETWEEN __param_gw_tf_1 AND __param_gw_tf_2 " +
            "ORDER BY v.created_at DESC";

        var compiled = h.Compile(dialect, sql, catalog: catalog);

        // Row policy still enforced inside the derived table and temporal bind families propagate through AS v.
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        var dateSlot = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_0");
        var tsFromSlot = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_1");
        var tsToSlot = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_2");

        Assert.Equal(BindFamily.Temporal, dateSlot.RequiredFamily);
        Assert.Equal(BindFamily.Temporal, tsFromSlot.RequiredFamily);
        Assert.Equal(BindFamily.Temporal, tsToSlot.RequiredFamily);

        var dateKind = ColumnBindAdapter.TemporalKind(dialect, dateSlot.ColumnType);
        var tsKind = ColumnBindAdapter.TemporalKind(dialect, tsFromSlot.ColumnType);

        Assert.True(ClientBindFamilyCheck.TryConform(dateSlot.RequiredFamily!.Value, "2026-03-15", dateKind, out var conformedDate));
        Assert.True(conformedDate is DateOnly or DateTime);
        Assert.False(ClientBindFamilyCheck.TryConform(dateSlot.RequiredFamily!.Value, "not-a-date", dateKind, out _));

        Assert.True(ClientBindFamilyCheck.TryConform(tsFromSlot.RequiredFamily!.Value, "2026-03-15T12:30:00Z", tsKind, out var conformedTs));
        Assert.True(conformedTs is DateTime or DateTimeOffset);
        Assert.False(ClientBindFamilyCheck.TryConform(tsFromSlot.RequiredFamily!.Value, "not-a-timestamp", tsKind, out _));
    }

    [Theory]
    [MemberData(nameof(AllDialects))]
    [Trait("Category", "Security")]
    public void Grouped_and_aggregated_view_enforces_row_rules_and_refuses_masked_columns_across_all_dialects(TargetSqlDialect dialect)
    {
        var h = Harness();
        const string innerWithAmount = "SELECT id, region, amount, email FROM orders WHERE amount > __param_min";

        // Valid groupBy + aggregates + orderBy alias compiles and keeps the inner row policy bound.
        // On fenced dialects (PostgreSQL, SQL Server, Oracle), SUM is permitted under a row policy; on unfenced dialects (DuckDB, Databricks),
        // RowPolicyErrorGuard intentionally allows MIN/MAX/COUNT while refusing overflow-prone SUM under a row policy.
        bool fenced = dialect is TargetSqlDialect.PostgreSql or TargetSqlDialect.SqlServer or TargetSqlDialect.Oracle;
        var aggList = fenced
            ? "SUM(v.amount) AS total_amount, COUNT(*) AS row_count"
            : "MIN(v.amount) AS total_amount, COUNT(*) AS row_count";
        var groupedSql = $"SELECT v.region, {aggList} FROM (\n{innerWithAmount}\n) AS v WHERE v.region = __param_gw_tf_0 GROUP BY v.region ORDER BY total_amount DESC";
        var compiled = h.Compile(dialect, groupedSql);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_0");
        Assert.DoesNotContain("EU", compiled.Sql, StringComparison.Ordinal);

        // Group totalCount wrapper compiles cleanly on every dialect.
        var countSql = $"SELECT COUNT(*) AS total_count FROM (\nSELECT v.region FROM (\n{innerWithAmount}\n) AS v WHERE v.region = __param_gw_tf_0 GROUP BY v.region\n) AS g";
        var compiledCount = h.Compile(dialect, countSql);
        Assert.Contains(compiledCount.Parameters, p => p.Origin == ParameterOrigin.Policy);

        // Masked output column in GROUP BY or aggregate is refused (AGGREGATION_ON_MASKED_COLUMN).
        Assert.ThrowsAny<System.Security.SecurityException>(() =>
            h.Compile(dialect, $"SELECT v.email, COUNT(*) AS row_count FROM (\n{innerWithAmount}\n) AS v GROUP BY v.email"));
        Assert.ThrowsAny<System.Security.SecurityException>(() =>
            h.Compile(dialect, $"SELECT v.region, COUNT(v.email) AS email_count FROM (\n{innerWithAmount}\n) AS v GROUP BY v.region"));
        Assert.ThrowsAny<System.Security.SecurityException>(() =>
            h.Compile(dialect, $"SELECT MAX(v.email) AS max_email FROM (\n{innerWithAmount}\n) AS v"));
    }

    [Theory]
    [MemberData(nameof(AllDialects))]
    [Trait("Category", "Security")]
    public void Case_insensitive_view_like_enforces_row_rules_and_refuses_masked_columns_across_all_dialects(TargetSqlDialect dialect)
    {
        var h = Harness();
        var sql = Wrap("LOWER(v.region) LIKE __param_gw_tf_0 ESCAPE '!'");

        // On SQL Server, the LIKE pattern parameter must be gateway-owned; without it compilation fails closed.
        if (dialect == TargetSqlDialect.SqlServer)
        {
            Assert.ThrowsAny<System.Security.SecurityException>(() => h.Compile(dialect, sql));
        }

        var request = h.Request(dialect) with { GatewayLikePatternParameters = new HashSet<string> { "gw_tf_0" }.ToFrozenSet() };
        var compiled = h.Engine.Compile(sql.AsMemory(), request, CancellationToken.None);

        Assert.Contains("LOWER", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LIKE", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.ClientNamed && p.SourceName == "gw_tf_0");
        Assert.DoesNotContain("EU", compiled.Sql, StringComparison.Ordinal);

        // Masked output column wrapped in LOWER(...) is still refused across all dialects.
        var maskedSql = Wrap("LOWER(v.email) LIKE __param_gw_tf_0 ESCAPE '!'");
        Assert.ThrowsAny<System.Security.SecurityException>(() => h.Engine.Compile(maskedSql.AsMemory(), request, CancellationToken.None));
    }
}
