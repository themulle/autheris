using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;

namespace TrinoSqlEngine.Tests.Security;

/// <summary>
/// Drives <see cref="AstSecurityVisitor"/> directly over several "worlds" (known / unknown catalog columns, with and without the
/// masked-table set, option switches) and reports the observable decision as a compact outcome string.
/// Customers.Email is the only masked column.
/// </summary>
internal static class MaskGuardMutationFixtures
{
    private static readonly TableIdentity Customers = new("dbo", "Customers");
    private static readonly TableIdentity Accounts = new("dbo", "Accounts");
    private static readonly TableIdentity Orders = new("dbo", "Orders");

    private static readonly Dictionary<string, string[]> KnownColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["customers"] = new[] { "id", "email", "tenantid", "name" },
        ["dbo.customers"] = new[] { "id", "email", "tenantid", "name" },
        ["accounts"] = new[] { "id", "tenantid", "name" },
        ["dbo.accounts"] = new[] { "id", "tenantid", "name" },
        ["orders"] = new[] { "id", "tenantid", "region", "amount" },
        ["dbo.orders"] = new[] { "id", "tenantid", "region", "amount" }
    };

    /// <summary>Runs <paramref name="sql"/> through the visitor in <paramref name="world"/>; returns OK or "Type: message".</summary>
    public static string Outcome(string world, string sql)
    {
        try
        {
            CreateVisitor(world).Visit(CompilerTestHelpers.Build(sql));
            return "OK";
        }
        catch (SecurityException ex)
        {
            return ex.GetType().Name + ": " + ex.Message;
        }
        catch (Exception ex)
        {
            return "ERR:" + ex.GetType().Name;
        }
    }

    /// <summary>One character per probe: R predicate rejection, G aggregation rejection, S other security rejection, - accepted, X other error.</summary>
    public static char Code(string world, string sql)
    {
        try
        {
            CreateVisitor(world).Visit(CompilerTestHelpers.Build(sql));
            return '-';
        }
        catch (MaskedColumnPredicateException) { return 'R'; }
        catch (MaskedAggregationException) { return 'G'; }
        catch (SecurityException) { return 'S'; }
        catch (Exception) { return 'X'; }
    }

    /// <summary>
    /// For a column alias list of width <paramref name="n"/> over <paramref name="body"/>, probes every alias in a WHERE predicate and
    /// in an aggregate; returns "PA|PA|..." with one pair per alias.
    /// </summary>
    public static string Matrix(string world, string form, string body, int n)
    {
        var names = Enumerable.Range(1, n).Select(i => "a" + i).ToArray();
        string list = string.Join(", ", names);
        var parts = new List<string>(n);
        foreach (string name in names)
        {
            string pred;
            string agg;
            if (form == "cte")
            {
                pred = $"WITH c({list}) AS ({body}) SELECT 1 FROM c WHERE {name} = 1";
                agg = $"WITH c({list}) AS ({body}) SELECT max({name}) FROM c";
            }
            else
            {
                pred = $"SELECT 1 FROM ({body}) d({list}) WHERE d.{name} = 1";
                agg = $"SELECT max(d.{name}) FROM ({body}) d({list})";
            }
            parts.Add(new string(new[] { Code(world, pred), Code(world, agg) }));
        }
        return string.Join("|", parts);
    }

    private static AstSecurityVisitor CreateVisitor(string world)
    {
        bool unknown = world is "U" or "V";
        bool maskedSet = world is not ("N" or "V");

        var catalog = new InMemoryTableCatalog(
            new[]
            {
                new TableCatalogEntry(Customers, unknown ? ImmutableArray<CatalogColumn>.Empty : Cols("id:int", "email:varchar(128)", "tenantid:varchar(64)", "name:varchar(64)"), null, 1),
                new TableCatalogEntry(Accounts, unknown ? ImmutableArray<CatalogColumn>.Empty : Cols("id:int", "tenantid:varchar(64)", "name:varchar(64)"), null, 1),
                new TableCatalogEntry(Orders, unknown ? ImmutableArray<CatalogColumn>.Empty : Cols("id:int", "tenantid:varchar(64)", "region:varchar(64)", "amount:decimal(10,2)"), null, 1)
            },
            "dbo");
        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Customers);
        rowFilters.NoPolicy.Add(Accounts);
        rowFilters.NoPolicy.Add(Orders);
        var dialect = world == "S" ? TargetSqlDialect.SqlServer : TargetSqlDialect.PostgreSql;
        var typed = new TypedPolicyContext(
            catalog,
            rowFilters,
            new DictMaskProvider(),
            new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String),
            DialectCapabilityTable.Default.Get(dialect));

        return new AstSecurityVisitor(
            new AstSecurityVisitorOptions
            {
                MaskedColumns = new EmailMaskLookup(),
                TableColumns = unknown ? (_ => null) : (name => KnownColumns.TryGetValue(name, out var c) ? c : null),
                TablesWithMaskedColumns = maskedSet
                    ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "customers", "dbo.customers" }
                    : new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                AllowRecursiveCte = true,
                TargetDialect = dialect,
                RejectMaskedColumnsInPredicates = world != "P",
                RejectMaskedColumnsInAggregates = world != "A",
                RejectWholeRowReferencesInSelect = world != "W"
            },
            typed);
    }

    private static ImmutableArray<CatalogColumn> Cols(params string[] specs) =>
        specs.Select(s => new CatalogColumn(s.Split(':')[0], s.Split(':')[1])).ToImmutableArray();

    private sealed class EmailMaskLookup : IMaskedColumnLookup
    {
        public bool HasMask(string normalizedTableName, string columnName) =>
            (string.Equals(normalizedTableName, "customers", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(normalizedTableName, "dbo.customers", StringComparison.OrdinalIgnoreCase)) &&
            string.Equals(columnName, "email", StringComparison.OrdinalIgnoreCase);
    }
}
