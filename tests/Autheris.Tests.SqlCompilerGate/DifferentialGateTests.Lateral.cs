namespace Autheris.Tests.SqlCompilerGate;

using System.Globalization;
using Autheris.Tests.SqlCompilerGate.Classification;
using Autheris.Tests.SqlCompilerGate.Databases;
using Autheris.Tests.SqlCompilerGate.Harness;
using Autheris.Tests.SqlCompilerGate.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Issue #1929: the LATERAL shapes executed on every gate database (PostgreSQL, SQL Server via CROSS/OUTER APPLY, Oracle) through the
/// governed AST path in both policy scenarios. The seed corpus is closed (every corpus statement needs a frozen legacy outcome, and the
/// legacy engine is gone), so these shapes are not corpus entries: each result is compared with an independent reference computed from
/// <see cref="GateModel"/> and checked by the <see cref="PolicyOracle"/>. They run on the database of the differential fixture.
/// </summary>
public abstract partial class DifferentialGateBase<TDatabase>
{
    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(LateralGateShapes.Cases), MemberType = typeof(LateralGateShapes))]
    public async Task LateralShape_ExecutesGoverned_AndMatchesTheIndependentReference(string name, PolicyScenario scenario)
    {
        if (!DatabaseReady()) return;
        var shape = LateralGateShapes.All.Single(s => s.Name == name);
        var statement = new CorpusStatement("lateral-1929", "select", "accept", "issue-1929:" + shape.Name, shape.Sql);

        var outcome = await new GateRunner(Fixture.Database, scenario).RunAsync(EngineKind.Ast, statement);

        var rows = outcome.ShouldBeOfType<EngineOutcome.Rows>($"{shape.Name} on {Fixture.Database.Dialect}/{scenario}: {GateProfile.Describe(outcome)}");
        new PolicyOracle(scenario).CheckRows(rows.Data).ShouldBeEmpty($"{shape.Name} on {Fixture.Database.Dialect}/{scenario} violates the policy oracle");
        var actual = rows.Data.Select(r => LateralGateShapes.Key(r[0], r[1])).Order(StringComparer.Ordinal).ToList();
        actual.ShouldBe(LateralGateShapes.Reference(shape, scenario), $"{shape.Name} on {Fixture.Database.Dialect}/{scenario}");
    }
}

/// <summary>The lateral shapes of issue #1929 and their independent reference over <see cref="GateModel"/>.</summary>
public static class LateralGateShapes
{
    /// <summary>One lateral shape: the SQL and its reference (outer table, inner table, correlation, inner shaping, OUTER semantics).</summary>
    public sealed record LateralShape(
        string Name,
        string Sql,
        string Outer,
        string Inner,
        Func<RowDef, RowDef, bool> Correlate,
        Func<IEnumerable<RowDef>, IEnumerable<RowDef>> Pick,
        bool KeepOuterRows,
        string InnerColumn = "id");

    private static object? Value(RowDef row, string column) => row.Values[GateModel.Table(row.Table).IndexOf(column)];

    private static long Long(RowDef row, string column) => Convert.ToInt64(Value(row, column), CultureInfo.InvariantCulture);

    private static decimal Number(RowDef row, string column) => Convert.ToDecimal(Value(row, column), CultureInfo.InvariantCulture);

    private static readonly Func<RowDef, RowDef, bool> OrderOfEntitlement = (e, o) => o.Id == Long(e, "order_id");

    private static readonly Func<RowDef, RowDef, bool> OrderOfCustomer = (c, o) => Long(o, "customer_id") == c.Id;

    private static IEnumerable<RowDef> Latest(IEnumerable<RowDef> rows) => rows.OrderByDescending(r => Number(r, "amount")).ThenByDescending(r => r.Id);

    public const string WindowShape = "nulls-last-window-key-named-like-its-own-alias";

    // The gate rows hold no NULL, so the NULL placement shapes sort by the status without the value 'open'.
    private const string ScoredOrders = "(SELECT id, customer_id, NULLIF(status, 'open') AS score FROM orders)";

    private static IEnumerable<RowDef> ByScoreNullsLast(IEnumerable<RowDef> rows) => rows
        .OrderBy(r => (string?)Value(r, "status") == "open")
        .ThenBy(r => (string?)Value(r, "status"), StringComparer.Ordinal)
        .ThenBy(r => r.Id);

    public static IReadOnlyList<LateralShape> All { get; } =
    [
        new LateralShape("nulls-last-key-named-like-an-outer-alias",
            $"SELECT c.id AS score, l.id FROM customers c LEFT JOIN LATERAL (SELECT o.id FROM {ScoredOrders} o WHERE o.customer_id = c.id ORDER BY score ASC NULLS LAST, id LIMIT 1) l ON true",
            "customers", "orders", OrderOfCustomer, rows => ByScoreNullsLast(rows).Take(1), KeepOuterRows: true),
        new LateralShape(WindowShape,
            $"SELECT c.id, l.id FROM customers c LEFT JOIN LATERAL (SELECT x.id FROM (SELECT o.id, o.customer_id, ROW_NUMBER() OVER (PARTITION BY o.customer_id ORDER BY score ASC NULLS LAST, id) AS score FROM {ScoredOrders} o) x WHERE x.customer_id = c.id AND x.score = 1) l ON true",
            "customers", "orders", OrderOfCustomer, rows => ByScoreNullsLast(rows).Take(1), KeepOuterRows: true),
        new LateralShape("left-join-lateral-on-true",
            "SELECT e.id, l.id FROM entitlements e LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.order_id) l ON true",
            "entitlements", "orders", OrderOfEntitlement, rows => rows, KeepOuterRows: true),
        new LateralShape("inner-join-lateral-on-true",
            "SELECT e.id, l.id FROM entitlements e INNER JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.order_id) l ON true",
            "entitlements", "orders", OrderOfEntitlement, rows => rows, KeepOuterRows: false),
        new LateralShape("cross-join-lateral",
            "SELECT e.id, l.id FROM entitlements e CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.id = e.order_id) l",
            "entitlements", "orders", OrderOfEntitlement, rows => rows, KeepOuterRows: false),
        new LateralShape("latest-row-per-key-limit-1",
            "SELECT c.id, l.id FROM customers c LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.customer_id = c.id ORDER BY o.amount DESC, o.id DESC LIMIT 1) l ON true",
            "customers", "orders", OrderOfCustomer, rows => Latest(rows).Take(1), KeepOuterRows: true),
        new LateralShape("offset-and-limit",
            "SELECT c.id, l.id FROM customers c LEFT JOIN LATERAL (SELECT o.id FROM orders o WHERE o.customer_id = c.id ORDER BY o.amount DESC, o.id DESC OFFSET 1 LIMIT 1) l ON true",
            "customers", "orders", OrderOfCustomer, rows => Latest(rows).Skip(1).Take(1), KeepOuterRows: true),
        new LateralShape("order-by-without-limit",
            "SELECT c.id, l.id FROM customers c CROSS JOIN LATERAL (SELECT o.id FROM orders o WHERE o.customer_id = c.id ORDER BY o.id) l",
            "customers", "orders", OrderOfCustomer, rows => rows, KeepOuterRows: false),
        new LateralShape("masked-lateral-output",
            "SELECT c.id, l.email FROM customers c LEFT JOIN LATERAL (SELECT o.email FROM orders o WHERE o.customer_id = c.id ORDER BY o.id DESC LIMIT 1) l ON true",
            "customers", "orders", OrderOfCustomer, rows => rows.OrderByDescending(r => r.Id).Take(1), KeepOuterRows: true, InnerColumn: "email")
    ];

    public static IEnumerable<object[]> Cases() =>
        from shape in All
        from scenario in Enum.GetValues<PolicyScenario>()
        select new object[] { shape.Name, scenario };

    /// <summary>The independent reference: (outer id, inner value) of every row a tenant-A principal may see under the scenario.</summary>
    public static List<string> Reference(LateralShape shape, PolicyScenario scenario)
    {
        IEnumerable<RowDef> Visible(string table) => GateModel.Rows.Where(r => r.Table == table && r.VisibleTo(scenario));
        object? InnerValue(RowDef row) => shape.InnerColumn == "email" && scenario == PolicyScenario.TenantConsentMask
            ? GateModel.MaskValue
            : shape.InnerColumn == "id" ? row.Id : Value(row, shape.InnerColumn);

        var expected = new List<string>();
        foreach (var outer in Visible(shape.Outer))
        {
            var inner = shape.Pick(Visible(shape.Inner).Where(i => shape.Correlate(outer, i))).ToList();
            if (inner.Count == 0 && shape.KeepOuterRows) expected.Add(Key(outer.Id, null));
            expected.AddRange(inner.Select(i => Key(outer.Id, InnerValue(i))));
        }

        return [.. expected.Order(StringComparer.Ordinal)];
    }

    public static string Key(object? outer, object? inner) =>
        Convert.ToInt64(outer, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture) + "|" + inner switch
        {
            null => "<null>",
            string s => s,
            _ => Convert.ToInt64(inner, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture)
        };
}

/// <summary>Issue #1929: Databricks has no LATERAL support in the compiler (<c>SupportsLateral: false</c>); every gate lateral shape is refused at compile time.</summary>
[Trait("Category", "Security")]
public sealed class DatabricksLateralGateTests
{
    public static IEnumerable<object[]> Shapes() =>
        LateralGateShapes.All
            // The row policy guard of Databricks refuses the window over a policy table before the LATERAL is looked at.
            .Where(s => s.Name != LateralGateShapes.WindowShape)
            .Select(s => new object[] { s.Name, s.Sql });

    [Theory]
    [MemberData(nameof(Shapes))]
    public void LateralShape_IsRefusedOnDatabricks(string name, string sql)
    {
        var request = new GatePolicies(GateDialect.PostgreSql, "public", PolicyScenario.Tenant).AstRequest(StatementPermissions.ReadOnly) with
        {
            TargetDialect = TargetSqlDialect.Databricks,
            TokenGuards = SqlTokenSecurityOptions.ForDialect(TargetSqlDialect.Databricks),
            AllowedFunctions = SqlFunctionAllowlists.Build(TargetSqlDialect.Databricks, null)
        };

        var refused = Should.Throw<SqlCompileNotSupportedException>(() => new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None), name);
        refused.PublicConstruct.ShouldBe(SqlConstructCatalog.Lateral, name);
    }
}
