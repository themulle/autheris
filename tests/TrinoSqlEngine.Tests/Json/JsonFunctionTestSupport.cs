namespace TrinoSqlEngine.Tests.Json;

using System.Collections.Frozen;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Compiler;

/// <summary>#1966: compile helpers for the JSON_VALUE/JSON_EXISTS tests: <c>dbo.Docs</c> and <c>dbo.Other</c> with a JSON text column per dialect.</summary>
internal static class JsonFunctionTestSupport
{
    public static readonly TableIdentity Docs = new("dbo", "Docs");
    public static readonly TableIdentity Other = new("dbo", "Other");

    public static readonly TargetSqlDialect[] SupportedDialects =
        [TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.DuckDb];

    public static readonly TargetSqlDialect[] AllDialects = [.. SupportedDialects, TargetSqlDialect.Databricks];

    public const StatementPermissions AllDml = StatementPermissions.Insert | StatementPermissions.Update | StatementPermissions.Delete | StatementPermissions.Merge;

    private static readonly FastSqlEngine Engine = new();

    /// <summary>Id, TenantId, Payload (JSON text), Secret (JSON text, masked by <see cref="MaskSecret"/>), Label.</summary>
    public static InMemoryTableCatalog Catalog(TargetSqlDialect dialect)
    {
        var (i, text) = dialect switch
        {
            TargetSqlDialect.SqlServer => ("int", "nvarchar(4000)"),
            TargetSqlDialect.Oracle => ("NUMBER(10)", "VARCHAR2(4000)"),
            TargetSqlDialect.Databricks => ("int", "string"),
            _ => ("integer", "varchar"),
        };
        var columns = ImmutableArray.Create(
            new CatalogColumn("Id", i), new CatalogColumn("TenantId", text), new CatalogColumn("Payload", text),
            new CatalogColumn("Secret", text), new CatalogColumn("Label", text));
        return new InMemoryTableCatalog([new TableCatalogEntry(Docs, columns, 1), new TableCatalogEntry(Other, columns, 1)], "dbo");
    }

    public static DictMaskProvider MaskSecret(MaskKind kind = MaskKind.Nullify)
    {
        var masks = new DictMaskProvider();
        masks.Masks[(Docs, "secret")] = new MaskSpec(kind, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
        return masks;
    }

    public static CompileRequest Request(
        TargetSqlDialect dialect,
        IColumnMaskProvider? masks = null,
        StatementPermissions statements = StatementPermissions.ReadOnly,
        SqlServerVersion sqlServerVersion = SqlServerVersion.Sql2017)
    {
        var filters = new DictPolicyProvider();
        filters.NoPolicy.Add(Docs);
        filters.NoPolicy.Add(Other);
        return new CompileRequest
        {
            TargetDialect = dialect,
            AllowExperimentalDialect = true,
            TokenGuards = SqlTokenSecurityOptions.ForDialect(dialect),
            Statements = statements,
            SqlServerVersion = dialect == TargetSqlDialect.SqlServer ? sqlServerVersion : SqlServerVersion.Sql2017,
            Policy = new GovernancePolicy
            {
                RowFilters = filters,
                Masks = masks ?? new DictMaskProvider(),
                Catalog = Catalog(dialect)
            }
        };
    }

    public static CompiledSql Compile(
        TargetSqlDialect dialect,
        string sql,
        IColumnMaskProvider? masks = null,
        StatementPermissions statements = StatementPermissions.ReadOnly,
        SqlServerVersion sqlServerVersion = SqlServerVersion.Sql2017) =>
        Engine.Compile(sql.AsMemory(), Request(dialect, masks, statements, sqlServerVersion).WithTestWritePermit(sql), CancellationToken.None);
}
