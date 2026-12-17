namespace Autheris.Tests.Integration;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #1929: the LATERAL shapes that SQL Server compiles to <c>CROSS APPLY</c> / <c>OUTER APPLY</c> (#1334) executed on a real SQL
/// Server, with asserted result sets. Fixture rows (see <see cref="AstCompilerSqlServerFixture"/>): Entitlements (id, tenant, order) are
/// (1, acme, 1), (2, other, 2), (3, acme, 6), (4, ACME, 3); TenantId compares case-insensitively, so the acme group of Orders is
/// {1, 2, 3, 4, 6} (amounts 10.50, 20.00, 30.00, 40.00, 60.00) and the other group is {5} (50.00). Only order 4 and order 6 are closed.
/// </summary>
public sealed partial class AstCompilerSqlServerExecutionTests
{
    private const string ClosedOrderOfEntitlement =
        "(SELECT o.id, o.status FROM orders o WHERE o.id = e.orderid AND o.status = 'closed') l";

    /// <summary>(entitlement id, order id or null) in the order the database returned them.</summary>
    private static List<(int Entitlement, int? Order)> Pairs(List<object?[]> rows) =>
        rows.Select(r => (Convert.ToInt32(r[0]), r[1] is null ? (int?)null : Convert.ToInt32(r[1]))).ToList();

    private static List<(int Entitlement, int? Order)> SortedPairs(List<object?[]> rows) =>
        Pairs(rows).OrderBy(p => p.Entitlement).ThenBy(p => p.Order).ToList();

    // ---- OUTER APPLY: LEFT JOIN LATERAL ... ON true keeps the outer rows without a match ----

    [Theory]
    [InlineData("LEFT JOIN LATERAL " + ClosedOrderOfEntitlement + " ON true")]
    [InlineData("LEFT OUTER JOIN LATERAL " + ClosedOrderOfEntitlement + " ON (true)")]
    [InlineData("LEFT JOIN LATERAL " + ClosedOrderOfEntitlement + " ON 1 = 1")]
    public async Task LeftJoinLateral_OnTrue_KeepsOuterRowsWithoutAMatch_WithNulls(string join)
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync($"SELECT e.id, l.id, l.status FROM entitlements e {join} ORDER BY e.id");

        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, null), (2, null), (3, 6), (4, null) });
        rows.Select(r => (string?)r[2]).ShouldBe(new[] { null, null, "closed", null });
    }

    // ---- CROSS APPLY: INNER JOIN LATERAL ... ON true and CROSS JOIN LATERAL drop the outer rows without a match ----

    [Theory]
    [InlineData("INNER JOIN LATERAL " + ClosedOrderOfEntitlement + " ON true")]
    [InlineData("JOIN LATERAL " + ClosedOrderOfEntitlement + " ON (true)")]
    [InlineData("CROSS JOIN LATERAL " + ClosedOrderOfEntitlement)]
    [InlineData(", LATERAL " + ClosedOrderOfEntitlement)]
    public async Task InnerAndCrossJoinLateral_DropOuterRowsWithoutAMatch(string join)
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync($"SELECT e.id, l.id, l.status FROM entitlements e {join} ORDER BY e.id");

        Pairs(rows).ShouldBe(new List<(int, int?)> { (3, 6) });
        rows.Single()[2].ShouldBe("closed");
    }

    // ---- TOP (n): the latest row per key ----

    [Fact]
    public async Task LeftJoinLateral_OrderByLimitOne_ReturnsTheLatestRowPerKey()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.id, l.amount FROM entitlements e " +
            "LEFT JOIN LATERAL (SELECT o.id, o.amount FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount DESC LIMIT 1) l ON true " +
            "ORDER BY e.id");

        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, 6), (2, 5), (3, 6), (4, 6) });
        rows.Select(r => Convert.ToDecimal(r[2])).ShouldBe(new[] { 60.00m, 50.00m, 60.00m, 60.00m });
    }

    [Fact]
    public async Task CrossJoinLateral_LimitWithTies_ReturnsEveryTiedRowPerKey()
    {
        if (!_db.IsAvailable) return;

        // TOP (1) WITH TIES on Status: the acme group has two closed orders (4 and 6), the other group one open order (5).
        var rows = await RunAsync(
            "SELECT e.id, l.id FROM entitlements e " +
            "CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.status FETCH FIRST 1 ROWS WITH TIES) l");

        SortedPairs(rows).ShouldBe(new List<(int, int?)> { (1, 4), (1, 6), (2, 5), (3, 4), (3, 6), (4, 4), (4, 6) });
    }

    [Fact]
    public async Task CrossJoinLateral_LimitWithoutOrderBy_ReturnsOneRowPerKey()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.id FROM entitlements e CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.orderid LIMIT 1) l");

        SortedPairs(rows).ShouldBe(new List<(int, int?)> { (1, 1), (2, 2), (3, 6), (4, 3) });
    }

    // ---- OFFSET ... FETCH: LIMIT with OFFSET, and OFFSET alone ----

    [Fact]
    public async Task LeftJoinLateral_OffsetAndLimit_ReturnsTheSecondLatestRowPerKey()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.id FROM entitlements e " +
            "LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount DESC OFFSET 1 LIMIT 1) l ON true " +
            "ORDER BY e.id");

        // the other group has a single order, so its second-latest row does not exist and the outer row is kept with NULL
        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, 4), (2, null), (3, 4), (4, 4) });
    }

    [Fact]
    public async Task CrossJoinLateral_OffsetWithoutLimit_SkipsTheLatestRowsPerKey()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.id FROM entitlements e " +
            "CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount DESC OFFSET 3) l");

        SortedPairs(rows).ShouldBe(new List<(int, int?)> { (1, 1), (1, 2), (3, 1), (3, 2), (4, 1), (4, 2) });
    }

    // ---- OFFSET 0 ROWS: ORDER BY without LIMIT inside the lateral subquery ----

    [Fact]
    public async Task CrossJoinLateral_OrderByWithoutLimit_ReturnsEveryRowPerKey()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.id FROM entitlements e " +
            "CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount DESC) l");

        var acme = new[] { 1, 2, 3, 4, 6 };
        var expected = new[] { 1, 3, 4 }.SelectMany(e => acme.Select(o => (e, (int?)o))).Append((2, 5)).OrderBy(p => p.Item1).ThenBy(p => p.Item2).ToList();
        SortedPairs(rows).ShouldBe(expected);
    }

    [Fact]
    public async Task LeftJoinLateral_ColumnAliases_ReachTheOuterQuery()
    {
        if (!_db.IsAvailable) return;

        var rows = await RunAsync(
            "SELECT e.id, l.latest_id, l.latest_amount FROM entitlements e " +
            "LEFT JOIN LATERAL (SELECT o.id, o.amount FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount LIMIT 1) l (latest_id, latest_amount) ON true " +
            "ORDER BY e.id");

        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, 1), (2, 5), (3, 1), (4, 1) });
        rows.Select(r => Convert.ToDecimal(r[2])).ShouldBe(new[] { 10.50m, 50.00m, 10.50m, 10.50m });
    }

    // ---- governed execution: row policy and mask on the table inside the lateral subquery ----

    private void OrdersEmailRedacted() =>
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Redact,
            new MaskArguments(Constant: MaskParam("__mask_email", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__mask_email"] = new("[REDACTED]", SqlParameterType.String) }.ToFrozenDictionary());

    private const string LatestEmailPerTenant =
        "SELECT e.id, l.id, l.email FROM entitlements e " +
        "LEFT JOIN LATERAL (SELECT o.id, o.email FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.amount LIMIT 1) l ON true " +
        "ORDER BY e.id";

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernedLateral_RowPolicyAndMaskInsideTheSubquery_AreEnforcedOnRealRows()
    {
        if (!_db.IsAvailable) return;
        // Ungoverned control: the first acme order is 1 (EU), the other tenant's only order is 5 (EU).
        Pairs(await RunAsync(LatestEmailPerTenant)).ShouldBe(new List<(int, int?)> { (1, 1), (2, 5), (3, 1), (4, 1) });

        // Region US hides orders 1, 3, 5 and 6: the latest visible acme order is 2, the other tenant has no visible order (outer row kept).
        _policies.Predicates[Orders] = RegionPolicy("US");
        OrdersEmailRedacted();

        var rows = await RunAsync(LatestEmailPerTenant);

        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, 2), (2, null), (3, 2), (4, 2) });
        rows.Select(r => (string?)r[2]).ShouldBe(new[] { "[REDACTED]", null, "[REDACTED]", "[REDACTED]" });
        rows.SelectMany(r => r).Select(v => v?.ToString()).ShouldNotContain(v => v != null && v.Contains('@', StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernedLateral_RowPoliciesOnOuterAndInnerTables_AreBothEnforced()
    {
        if (!_db.IsAvailable) return;
        _policies.Predicates[Entitlements] = TenantColumnPolicy("ACME");   // case-insensitive: entitlements 1, 3 and 4
        _policies.Predicates[Orders] = RegionPolicy("US");                 // orders 2 and 4
        OrdersEmailRedacted();

        var rows = await RunAsync(LatestEmailPerTenant);

        Pairs(rows).ShouldBe(new List<(int, int?)> { (1, 2), (3, 2), (4, 2) });
        rows.Select(r => (string?)r[2]).ShouldAllBe(v => v == "[REDACTED]");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernedLateral_MaskPropagatesToTheLateralOutputColumn_ThroughAColumnAlias()
    {
        if (!_db.IsAvailable) return;
        OrdersEmailRedacted();
        const string sql =
            "SELECT e.id, l.oid, l.em FROM entitlements e " +
            "CROSS JOIN LATERAL (SELECT o.id, o.email FROM orders o WHERE o.id = e.orderid ORDER BY o.id DESC LIMIT 1) l (oid, em)";

        var compiled = _engine.Compile(sql.AsMemory(), Request(), CancellationToken.None);
        compiled.OutputColumnMasks.ShouldBe(new[] { false, false, true });

        var rows = await RunAsync(sql);

        SortedPairs(rows).ShouldBe(new List<(int, int?)> { (1, 1), (2, 2), (3, 6), (4, 3) });
        // order 6 has no e-mail: a constant redaction never shows the raw value, whatever it renders for NULL
        rows.Select(r => (string?)r[2]).ShouldAllBe(v => v == null || v == "[REDACTED]");
        rows.SelectMany(r => r).Select(v => v?.ToString()).ShouldNotContain(v => v != null && v.Contains('@', StringComparison.Ordinal));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT e.id, l.id FROM entitlements e LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.orderid AND o.email = 'bob.jones@acme.example' LIMIT 1) l ON true")]
    [InlineData("SELECT e.id, l.id FROM entitlements e LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.tenantid = e.tenantid ORDER BY o.email LIMIT 1) l ON true")]
    [InlineData("SELECT e.id, l.em FROM entitlements e LEFT JOIN LATERAL (SELECT o.email FROM orders o WHERE o.id = e.orderid LIMIT 1) l (em) ON true WHERE l.em = 'x'")]
    public async Task GovernedLateral_MaskedColumnInAPredicateOrSort_IsRejectedBeforeExecution(string sql)
    {
        if (!_db.IsAvailable) return;
        OrdersEmailRedacted();

        await Should.ThrowAsync<MaskedColumnPredicateException>(() => RunAsync(sql));
    }

    // ---- fail closed: the lateral forms T-SQL cannot express never reach the database ----

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT e.id FROM entitlements e LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.orderid) l ON l.id > 0")]
    [InlineData("SELECT e.id FROM entitlements e LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.orderid) l ON false")]
    [InlineData("SELECT e.id FROM entitlements e INNER JOIN LATERAL (SELECT o.id FROM orders o) l ON l.id = e.orderid")]
    [InlineData("SELECT e.id FROM entitlements e RIGHT JOIN LATERAL (SELECT o.id FROM orders o LIMIT 1) l ON true")]
    [InlineData("SELECT e.id FROM entitlements e FULL JOIN LATERAL (SELECT o.id FROM orders o LIMIT 1) l ON true")]
    [InlineData("SELECT l.x FROM LATERAL (SELECT 1 AS x) l")]
    [InlineData("SELECT e.id FROM entitlements e CROSS JOIN LATERAL (WITH w AS (SELECT o.id FROM orders o WHERE o.id = e.orderid) SELECT id FROM w) l")]
    public async Task UnsupportedLateralShapes_FailClosed_BeforeExecution(string sql)
    {
        if (!_db.IsAvailable) return;
        _policies.Predicates[Orders] = RegionPolicy("EU");

        var ex = await Should.ThrowAsync<SqlCompileNotSupportedException>(() => RunAsync(sql));
        ex.PublicConstruct.ShouldBe(SqlConstructCatalog.Lateral);
    }
}
