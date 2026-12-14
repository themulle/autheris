using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Compile helper for the client list tests (REQ-SQL-128): an engine and a permissive row filter; with <c>ordersRowPolicy</c> the Orders
/// table carries a region row policy, so the row-policy guards run on the statement.
/// </summary>
internal sealed class ClientListHarness
{
    public static readonly TargetSqlDialect[] Dialects =
    [
        TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.DuckDb
    ];

    public static IEnumerable<object[]> DialectData() => Dialects.Select(d => new object[] { d });

    public FastSqlEngine Engine { get; } = new();

    public DictPolicyProvider RowFilters { get; } = new();

    public DictMaskProvider Masks { get; } = new();

    public ClientListHarness(bool ordersRowPolicy = false)
    {
        if (ordersRowPolicy)
        {
            RowFilters.Predicates[Orders] = OrdersRegionPolicy();
        }
        else
        {
            RowFilters.NoPolicy.Add(Orders);
        }

        RowFilters.NoPolicy.Add(Entitlements);
        RowFilters.NoPolicy.Add(Lookup);
    }

    /// <summary>The Orders row policy of a harness built with <c>ordersRowPolicy</c>: <c>Region = 'EU'</c>.</summary>
    public static PolicyPredicate OrdersRegionPolicy() => PolicyPredicate.Create(
        new BinaryExpression(
            new ColumnReference(new SqlQualifiedName([new SqlIdentifier("Region", true)])),
            BinaryOperator.Equal, new PolicyParameterExpression("__pol_harness_region", SqlParameterType.String)),
        new Dictionary<string, PolicyValue> { ["__pol_harness_region"] = new("EU", SqlParameterType.String) });

    public static ClientListShapes Shapes(params (string Name, int Count)[] lists) =>
        ClientListShapes.Create(lists.ToDictionary(l => l.Name, l => l.Count));

    public CompileRequest Request(
        TargetSqlDialect dialect,
        ClientListShapes? shapes = null,
        StatementPermissions statements = StatementPermissions.ReadOnly,
        ClientNullShapes? nulls = null,
        TrinoSqlEngine.Governance.ITableCatalog? catalog = null) => new()
    {
        TargetDialect = dialect,
        AllowExperimentalDialect = true,
        TokenGuards = SqlTokenSecurityOptions.Strict,
        Statements = statements,
        ClientLists = shapes ?? ClientListShapes.Empty,
        ClientNulls = nulls ?? ClientNullShapes.Empty,
        Policy = new GovernancePolicy
        {
            RowFilters = RowFilters,
            Masks = Masks,
            Catalog = catalog ?? DmlCompileTests.CatalogFor(dialect)
        }
    };

    public CompiledSql Compile(TargetSqlDialect dialect, string sql, ClientListShapes? shapes = null, StatementPermissions statements = StatementPermissions.ReadOnly,
        ClientNullShapes? nulls = null, TrinoSqlEngine.Governance.ITableCatalog? catalog = null) =>
        Engine.Compile(sql.AsMemory(), Request(dialect, shapes, statements, nulls: nulls, catalog: catalog).WithTestWritePermit(sql), CancellationToken.None);

    public static List<BoundParameter> ListSlots(CompiledSql compiled, string name) =>
        compiled.Parameters.Where(p => p.Origin == ParameterOrigin.ClientNamed && p.ListIndex is not null
            && string.Equals(p.SourceName, name, StringComparison.OrdinalIgnoreCase)).OrderBy(p => p.ListIndex).ToList();
}
