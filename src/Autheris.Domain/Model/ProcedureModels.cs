namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>F-SQL-02: Execution mode of a governed stored procedure.</summary>
public enum ProcedureMode
{
    Read = 0,
    Write = 1
}

/// <summary>F-SQL-02: How row-level security is enforced for the procedure.</summary>
public enum ProcedureRlsMode
{
    /// <summary>Database-side RLS (SQL Server SECURITY POLICY) reading the read-only SESSION_CONTEXT. Default.</summary>
    SessionContext = 0,

    /// <summary>No database-side RLS. Only allowed in Development.</summary>
    None = 1
}

/// <summary>Security context values the gateway may bind to a procedure parameter.</summary>
public enum ProcedureContextKey
{
    // 0 is retired (the former tenant binding) and never reused.
    UserSid = 1,
    Purpose = 2
}

/// <summary>Declared client-supplied input parameter of a stored procedure.</summary>
public sealed record ProcedureParameter(
    string Name,
    string SqlType,
    Type ClrType,
    bool IsRequired,
    int? MaxLength = null,
    string? Description = null,
    string Direction = "in",
    object? Default = null);

/// <summary>Binds a gateway security context value to a procedure parameter (never client-controlled).</summary>
public sealed record ProcedureContextBinding(ProcedureContextKey Key, string ParameterName);

/// <summary>The invocation style of the procedure endpoint.</summary>
public enum ProcedureKind
{
    /// <summary>Stored Procedure invoked via CommandType.StoredProcedure or CALL.</summary>
    Procedure = 0,

    /// <summary>Table-Valued Function invoked via SELECT * FROM func(...).</summary>
    TableValuedFunction = 1
}

/// <summary>
/// Operator-declared mapping of a business error (MSSQL number or provider SQLSTATE) to a stable code and a fixed message.
/// Exactly one of <see cref="Number"/> and <see cref="SqlState"/> is set. The message is constant text, never combined with
/// database output.
/// </summary>
public sealed record ProcedureErrorCode(int? Number, string? SqlState, string Code, string Message);

/// <summary>
/// Immutable declaration of a stored procedure exposed as governed REST endpoint (F-SQL-02).
/// </summary>
public sealed record ProcedureDefinition(
    string Name,
    string Summary,
    string ProcedureName,
    ProcedureMode Mode,
    string? DataSource,
    IReadOnlyList<ProcedureParameter> Parameters,
    IReadOnlyList<ProcedureContextBinding> ContextBindings,
    ProcedureRlsMode RlsMode,
    string? ResultTable,
    IReadOnlyList<string> ClearedResultColumns,
    IReadOnlyList<string> RequiredRoles,
    int TimeoutSeconds,
    IReadOnlyList<string>? DeclaredOutputs = null,
    ProcedureKind Kind = ProcedureKind.Procedure)
{
    public IReadOnlyList<string> DeclaredOutputs { get; init; } = DeclaredOutputs ?? [];
    public string? Description { get; init; }

    /// <summary>
    /// Product schema of the procedure when it is exposed as a data product (<c>products.&lt;domain schema&gt;.&lt;schema&gt;__&lt;name&gt;</c>, the name
    /// being <see cref="Name"/>). Blank means a plain procedure governed by consents on its table set.
    /// </summary>
    public string? ProductSchema { get; init; }

    /// <summary>The product owner (SID) declared by the file; used by the Git synchronisation only.</summary>
    public string? ProductOwner { get; init; }

    /// <summary>Optional catalog visibility mode declared by the file; used by the Git synchronisation only.</summary>
    public CatalogVisibilityMode? ProductVisibility { get; init; }

    /// <summary>Optional governance domain identifier or name declared by the file; used by the Git synchronisation only.</summary>
    public string? ProductDomain { get; init; }

    /// <summary>The reason the <see cref="ClearedResultColumns"/> may leave in clear; used by the Git synchronisation only.</summary>
    public string? ClearedReason { get; init; }

    /// <summary>
    /// Optional (composite) key that identifies a row of <see cref="ResultTable"/> in the result set. When set, a consent
    /// row filter on the result table is not a denial: the result rows are matched against the rows the filter allows
    /// (semi-join on these columns, evaluated by the database) and all other rows are removed. Without it a row filter
    /// denies the call (fail-closed).
    /// </summary>
    public IReadOnlyList<string> RowScopeKey { get; init; } = [];

    /// <summary>Declared business error map (YAML <c>error_codes</c>); empty means every business error is the generic rejection.</summary>
    public IReadOnlyList<ProcedureErrorCode> ErrorCodes { get; init; } = [];

    /// <summary>
    /// Column of <see cref="ResultTable"/> for each <see cref="RowScopeKey"/> column (same index). Equal to the result
    /// column unless declared as <c>result_column=table_column</c>. Empty means "same name".
    /// </summary>
    public IReadOnlyList<string> RowScopeKeyTable { get; init; } = [];

    /// <summary>
    /// Catalog domain of the tables the procedure reads. The catalog keys tables by their data source
    /// (TABLES.source_name), so it is the procedure's data source; "default" only when none is declared.
    /// </summary>
    public string CatalogDomain => string.IsNullOrWhiteSpace(DataSource) ? "default" : DataSource;

    /// <summary>
    /// Catalog source name the declared tables are registered under when it is not the data source itself: a
    /// <c>Gateway:Dbt:DatabaseMappings</c> or <c>Gateway:WebSql:DataSourceMappings</c> key that maps to <see cref="DataSource"/>.
    /// Set by the contract validation only (never by the declaration); blank means <see cref="CatalogDomain"/>.
    /// </summary>
    public string? TableSource { get; init; }

    /// <summary>Catalog domain the declared table keys resolve under: <see cref="TableSource"/> when set, else <see cref="CatalogDomain"/>.</summary>
    public string TableDomain => string.IsNullOrWhiteSpace(TableSource) ? CatalogDomain : TableSource;

    /// <summary>
    /// Optional SQL types of the declared outputs (column name -> normalized type such as "float" or "varchar(255)").
    /// Documentation/contract only (OpenAPI schema); values are never converted at runtime.
    /// </summary>
    public IReadOnlyDictionary<string, string> DeclaredOutputTypes { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Optional human-readable descriptions of the declared outputs (column name -> sanitized description).
    /// </summary>
    public IReadOnlyDictionary<string, string> DeclaredOutputDescriptions { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Contract-First / Pure-YAML: Result column source mappings (output column -> ResultColumnSource) declared in YAML.
    /// Enables table- and column-level consent and masking governance without requiring database catalog inspect permissions.
    /// </summary>
    public IReadOnlyDictionary<string, ResultColumnSource> DeclaredOutputSources { get; init; } = new Dictionary<string, ResultColumnSource>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Explicit list of physical tables referenced by the procedure, declared in YAML.
    /// </summary>
    public IReadOnlyList<string> ReferencedTables { get; init; } = [];

    public TableIdentifier? ResultTableIdentifier =>
        ResultTable == null ? null : (TableIdentifier.TryParse(TableDomain + "." + ResultTable, out var id) ? id : (TableIdentifier.TryParse(ResultTable, out var direct) ? direct : null));

    /// <summary>Maps a table key of this declaration to its catalog identifier (table domain first, then the key as written).</summary>
    public bool TryResolveTable(string key, out TableIdentifier tableId)
    {
        try
        {
            return TableIdentifier.TryParse(TableDomain + "." + key, out tableId) || TableIdentifier.TryParse(key, out tableId);
        }
        catch (ArgumentException)
        {
            tableId = default;
            return false;
        }
    }

    /// <summary>
    /// Optional SHA-256 hash of the procedure DDL/header for schema drift prevention.
    /// </summary>
    public string? DdlHash { get; init; }

    /// <summary>
    /// Review P-2: Order of all arguments (client parameters and context bindings) as declared. Table-valued functions
    /// (and every other positional call) bind their arguments in exactly this order. When not set, client parameters
    /// come first, followed by the context bindings.
    /// </summary>
    public IReadOnlyList<string> ArgumentOrder
    {
        get => _argumentOrder ?? [.. Parameters.Select(p => p.Name), .. ContextBindings.Select(c => c.ParameterName)];
        init => _argumentOrder = value;
    }

    private readonly IReadOnlyList<string>? _argumentOrder;
}

/// <summary>Lifecycle state of a registered procedure.</summary>
public enum ProcedureState
{
    /// <summary>Declared but not (yet) validated against the database.</summary>
    Pending = 0,
    Active = 1,
    /// <summary>Validation failed or drift detected; the endpoint answers 503.</summary>
    Disabled = 2
}

/// <summary>Result of validating a declaration against the database catalog.</summary>
public sealed record ProcedureValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> ResultColumns,
    IReadOnlyList<string> ReferencedTables,
    IReadOnlyDictionary<string, string> ParameterSqlTypes,
    IReadOnlyDictionary<string, ResultColumnSource>? ResultColumnSources = null)
{
    public static ProcedureValidationResult Failed(params string[] errors) =>
        new(false, errors, [], [], new Dictionary<string, string>());
}

/// <summary>
/// Source table and column of a declared procedure output column.
/// Table/Column are null when no explicit source mapping is declared.
/// </summary>
public sealed record ResultColumnSource(string? Schema, string? Table, string? Column)
{
    public TableIdentifier? ToTableIdentifier(string defaultDomain = "default") =>
        !string.IsNullOrWhiteSpace(Table)
            ? new TableIdentifier(defaultDomain, Schema ?? "dbo", Table)
            : null;
}

/// <summary>A procedure together with its runtime validation state.</summary>
public sealed record RegisteredProcedure(
    ProcedureDefinition Definition,
    ProcedureState State,
    ProcedureValidationResult? Validation,
    DateTimeOffset? ValidatedAt,
    string? DisabledReason)
{
    /// <summary>The reason code of a Pending or Disabled entry (<see cref="DisabledReason"/> is <c>CODE</c> or <c>CODE: detail</c>).</summary>
    public string? ReasonCode => SplitReason(DisabledReason).Code;

    /// <summary>The reason detail of a Pending or Disabled entry (such as the unregistered table key), or null.</summary>
    public string? ReasonDetail => SplitReason(DisabledReason).Detail;

    private static (string? Code, string? Detail) SplitReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return (null, null);
        }

        int separator = reason.IndexOf(": ", StringComparison.Ordinal);
        return separator < 0
            ? (reason, null)
            : (reason[..separator], reason[(separator + 2)..]);
    }

    /// <summary>
    /// The one table set consent is checked on for this procedure: the validated referenced tables of an Active procedure plus
    /// the result table (case-insensitive distinct). Executor visibility and the AI guardrail both use it.
    /// </summary>
    public IReadOnlyList<string> GovernedTableKeys()
    {
        var keys = new List<string>();
        if (State == ProcedureState.Active && Validation != null)
        {
            keys.AddRange(Validation.ReferencedTables);
        }

        if (Definition.ResultTable != null)
        {
            keys.Add(Definition.ResultTable);
        }

        return keys.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary><see cref="GovernedTableKeys"/> as identifiers; null (fail closed) when a key cannot be resolved.</summary>
    public IReadOnlyList<TableIdentifier>? GovernedTables()
    {
        var tables = new List<TableIdentifier>();
        foreach (var key in GovernedTableKeys())
        {
            if (!Definition.TryResolveTable(key, out var id))
            {
                return null;
            }

            if (!tables.Contains(id))
            {
                tables.Add(id);
            }
        }

        return tables;
    }
}
