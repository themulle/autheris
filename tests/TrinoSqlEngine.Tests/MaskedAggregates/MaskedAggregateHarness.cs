using System.Collections.Frozen;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;

namespace TrinoSqlEngine.Tests.MaskedAggregates;

/// <summary>
/// Issue #2022: one small catalog with the native type names of each dialect. In <c>sales</c> the columns amount, qty, big, small, ratio,
/// rate, note, due, seen and doc are masked; id, region, day, cnt and price are clear. <c>targets.goal</c> is masked too; <c>regions</c> is clear.
/// </summary>
internal sealed class MaskedAggregateHarness
{
    public static readonly TableIdentity Sales = new("main", "sales");
    public static readonly TableIdentity Targets = new("main", "targets");
    public static readonly TableIdentity Regions = new("main", "regions");

    public static readonly string[] MaskedSalesColumns = ["amount", "qty", "big", "small", "ratio", "rate", "note", "due", "seen", "doc"];

    public static readonly TargetSqlDialect[] Dialects =
    [
        TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks, TargetSqlDialect.DuckDb
    ];

    public static IEnumerable<object[]> DialectCases() => Dialects.Select(d => new object[] { d });

    public FastSqlEngine Engine { get; } = new();
    public DictPolicyProvider RowFilters { get; } = new() { NoPolicy = { Sales, Targets, Regions } };
    public DictMaskProvider Masks { get; } = new();

    public MaskedAggregateHarness()
    {
        foreach (var column in MaskedSalesColumns) Mask(Sales, column);
        Mask(Targets, "goal");
    }

    public void Mask(TableIdentity table, string column) =>
        Masks.Masks[(table, column)] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);

    /// <summary>Native spellings: int, bigint, smallint, double, real, text, date, timestamp, decimal(18,2), an unlisted type.</summary>
    private static string[] Native(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.SqlServer => ["int", "bigint", "smallint", "float", "real", "nvarchar(200)", "date", "datetime2(3)", "decimal(18,2)", "uniqueidentifier"],
        TargetSqlDialect.PostgreSql => ["integer", "bigint", "smallint", "double precision", "real", "character varying(200)", "date", "timestamp without time zone", "numeric(18,2)", "uuid"],
        TargetSqlDialect.Oracle => ["NUMBER(10)", "NUMBER(19)", "NUMBER(5)", "BINARY_DOUBLE", "BINARY_FLOAT", "VARCHAR2(200)", "DATE", "TIMESTAMP(6)", "NUMBER(18,2)", "CLOB"],
        TargetSqlDialect.Databricks => ["int", "bigint", "smallint", "double", "float", "string", "date", "timestamp", "decimal(18,2)", "binary"],
        _ => ["INTEGER", "BIGINT", "SMALLINT", "DOUBLE", "FLOAT", "VARCHAR", "DATE", "TIMESTAMP", "DECIMAL(18,2)", "UUID"]
    };

    public static InMemoryTableCatalog Catalog(TargetSqlDialect dialect)
    {
        string[] n = Native(dialect);
        static CatalogColumn C(string name, string type) => new(name, type);
        return new InMemoryTableCatalog(
        [
            new TableCatalogEntry(Sales, ImmutableArray.Create(
                C("id", n[0]), C("region", n[5]), C("day", n[6]), C("cnt", n[0]), C("price", n[8]),
                C("amount", n[8]), C("qty", n[0]), C("big", n[1]), C("small", n[2]), C("ratio", n[3]), C("rate", n[4]),
                C("note", n[5]), C("due", n[6]), C("seen", n[7]), C("doc", n[9])), 1),
            new TableCatalogEntry(Targets, ImmutableArray.Create(C("id", n[0]), C("region", n[5]), C("goal", n[8])), 1),
            new TableCatalogEntry(Regions, ImmutableArray.Create(C("region", n[5]), C("label", n[5]), C("weight", n[0])), 1)
        ], "main");
    }

    public CompileRequest Request(TargetSqlDialect dialect, MaskedAggregateMode mode = MaskedAggregateMode.Null) => new()
    {
        TargetDialect = dialect,
        TokenGuards = SqlTokenSecurityOptions.Strict,
        AllowRecursiveCte = true,
        MaskedAggregates = mode,
        Policy = new GovernancePolicy
        {
            RowFilters = RowFilters,
            Masks = Masks,
            Catalog = Catalog(dialect),
            TablesWithMaskedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "sales", "main.sales", "targets", "main.targets" }
        }
    };

    public CompiledSql Compile(TargetSqlDialect dialect, string sql, MaskedAggregateMode mode = MaskedAggregateMode.Null,
        Func<CompileRequest, CompileRequest>? configure = null)
    {
        var request = Request(dialect, mode);
        return Engine.Compile(sql.AsMemory(), configure is null ? request : configure(request), CancellationToken.None);
    }

    /// <summary>The emitted native spelling of a type of the closed list.</summary>
    public static string Spelled(TargetSqlDialect dialect, string type)
    {
        string name = type.Split('(')[0];
        string args = type[name.Length..];
        return (dialect, name) switch
        {
            (TargetSqlDialect.SqlServer, "integer") => "int",
            (TargetSqlDialect.SqlServer, "double") => "float",
            (TargetSqlDialect.SqlServer, "boolean") => "bit",
            (TargetSqlDialect.SqlServer, "varchar") => "nvarchar(max)",
            (TargetSqlDialect.SqlServer, "timestamp") => "datetime2" + args,
            (TargetSqlDialect.SqlServer, "timestamp with time zone") => "datetimeoffset",
            (TargetSqlDialect.PostgreSql, "double") => "double precision",
            (TargetSqlDialect.PostgreSql, "decimal") when args.Length == 0 => "numeric",
            (TargetSqlDialect.Oracle, "smallint") => "NUMBER(5)",
            (TargetSqlDialect.Oracle, "integer") => "NUMBER(10)",
            (TargetSqlDialect.Oracle, "bigint") => "NUMBER(19)",
            (TargetSqlDialect.Oracle, "decimal") => "NUMBER" + args,
            (TargetSqlDialect.Oracle, "double") => "BINARY_DOUBLE",
            (TargetSqlDialect.Oracle, "real") => "BINARY_FLOAT",
            (TargetSqlDialect.Oracle, "varchar") => "VARCHAR2(4000)",
            (TargetSqlDialect.Oracle, _) => type.ToUpperInvariant(),
            (TargetSqlDialect.Databricks, "varchar") => "STRING",
            (TargetSqlDialect.Databricks, "integer") => "INT",
            (TargetSqlDialect.Databricks, "real") => "FLOAT",
            (TargetSqlDialect.Databricks, "timestamp") => "TIMESTAMP_NTZ",
            (TargetSqlDialect.Databricks, "timestamp with time zone") => "TIMESTAMP",
            (TargetSqlDialect.Databricks, _) => type.ToUpperInvariant(),
            _ => type
        };
    }

    public static string Quoted(TargetSqlDialect dialect, string name) => dialect switch
    {
        TargetSqlDialect.SqlServer => "[" + name + "]",
        TargetSqlDialect.Databricks => "`" + name + "`",
        _ => "\"" + name + "\""
    };

    /// <summary>The emitted item: <c>CAST(NULL AS type) AS alias</c>, or its form that keeps the implicit group.</summary>
    public static string NullItem(TargetSqlDialect dialect, string type, string alias, bool singleRow = false)
    {
        string spelled = Spelled(dialect, type);
        string cast = $"CAST(NULL AS {spelled})";
        return (singleRow ? $"CAST(CASE WHEN COUNT(*) IS NULL THEN {cast} END AS {spelled})" : cast) + " AS " + Quoted(dialect, alias);
    }

    public static MaskedAggregateNullExpression Node(string type = "bigint", bool singleRow = false) => new(type, singleRow);
}
