namespace Autheris.Application.Plugins;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Domain.Model;

/// <summary>One declared column of an HTTP plugin table.</summary>
/// <param name="Sensitive">The column carries personal data (PII classification, same as <c>x-sensitive</c> of an OpenAPI property).</param>
public sealed record PluginTableColumnSpec(string Name, string Type, string? Description = null, bool Sensitive = false);

/// <summary>One declared operation argument of an HTTP plugin table.</summary>
/// <param name="Array">The argument takes a list of values (<c>WHERE arg IN (...)</c>, batched key binding); <paramref name="Type"/> is the item type.</param>
public sealed record PluginTableArgumentSpec(string Name, string Type = "string", bool Required = false, bool Array = false, string? Description = null);

/// <summary>The declaration of an HTTP plugin table (Git sync <c>kind: plugin</c> or Catalog API <c>kind: plugin</c>).</summary>
public sealed record PluginTableSpec(
    string PluginName,
    IReadOnlyList<PluginTableColumnSpec> Columns,
    IReadOnlyList<PluginTableArgumentSpec> Arguments,
    IReadOnlyList<string> PrimaryKey,
    int? ExpectedRows = null,
    int? MaxConcurrentCalls = null,
    int? TimeoutSeconds = null)
{
    /// <summary>#1935: non-secret settings (already merged with source-level settings); null when none are declared.</summary>
    public IReadOnlyDictionary<string, string?>? Settings { get; init; }

    /// <summary>#1935: secret name to secret reference (already merged with source-level secrets); null when none are declared.</summary>
    public IReadOnlyDictionary<string, string?>? Secrets { get; init; }
}

/// <summary>A validated plugin table declaration: the call contract, the columns and the PII-flagged columns.</summary>
public sealed record PluginTableDefinitionResult(
    HttpEndpointDescriptor CallContract,
    IReadOnlyList<TableColumn> Columns,
    IReadOnlyList<TableColumn> SensitiveColumns,
    IReadOnlyList<string> PrimaryKey);

/// <summary>
/// #1930: shared rules of a declared HTTP plugin table. The call contract is stored as an <see cref="HttpEndpointDescriptor"/> without
/// transport (no base URL, path, auth or secret): <see cref="HttpEndpointDescriptor.Name"/> is the plugin name, the arguments are
/// query-located <see cref="HttpEndpointParameter"/>s (an array argument has type <c>array</c> and its item type in
/// <see cref="HttpEndpointParameter.Format"/>), plus the expected rows, the parallel calls of a key binding and the per-call deadline.
/// Validation messages name fields, never values.
/// </summary>
public static partial class PluginTableDefinition
{
    public const int MaxColumns = 256;
    public const int MaxArguments = 32;
    public const int MaxPrimaryKeyColumns = 16;
    public const int MaxExpectedRows = 1_000_000;
    public const int MaxConcurrentCallsLimit = 16;
    public const int DefaultConcurrentCalls = 4;
    public const int MaxTimeoutSeconds = 120;
    public const int DefaultTimeoutSeconds = 30;
    public const int MaxDescriptionLength = 2000;

    /// <summary>Argument types; an array argument uses one of them as its item type.</summary>
    public static IReadOnlyList<string> ArgumentTypes { get; } = ["string", "integer", "number", "boolean", "date", "date-time"];

    /// <summary>Column types (OpenAPI type or format vocabulary, as declarative HTTP tables store them).</summary>
    public static IReadOnlyList<string> ColumnTypes { get; } =
        ["string", "integer", "int32", "int64", "number", "float", "double", "boolean", "date", "date-time", "uuid"];

    private static readonly HashSet<string> ArgumentTypeSet = new(ArgumentTypes, StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> ColumnTypeSet = new(ColumnTypes, StringComparer.OrdinalIgnoreCase);

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex PluginNameRegex();

    /// <summary>Whether <paramref name="name"/> is a well-formed plugin name (letters, digits, <c>.</c>, <c>_</c>, <c>-</c>; at most 128).</summary>
    public static bool IsValidPluginName(string? name) => !string.IsNullOrEmpty(name) && PluginNameRegex().IsMatch(name);

    /// <summary>Whether a column or argument name is well formed (<c>^[A-Za-z_][A-Za-z0-9_]{0,62}$</c>).</summary>
    public static bool IsValidIdentifier(string? name) =>
        Autheris.Domain.Common.SqlIdentifierGuard.IsValidIdentifier(name, maxLength: 63);

    /// <summary>
    /// Validates <paramref name="spec"/> and builds the stored form. <paramref name="isPluginLoaded"/> answers whether a data source
    /// plugin of that name is loaded; null means no plugin manager is available, which refuses every declaration (fail closed).
    /// </summary>
    public static bool TryBuild(
        PluginTableSpec spec,
        Func<string, bool>? isPluginLoaded,
        out PluginTableDefinitionResult? result,
        out string? error) =>
        TryBuild(spec, isPluginLoaded, secretPrefix: null, out result, out error);

    /// <summary>
    /// <see cref="TryBuild(PluginTableSpec, Func{string, bool}?, out PluginTableDefinitionResult?, out string?)"/> with the plugin secret
    /// namespace of the declaring source (<see cref="PluginTableConfiguration.SecretPrefix"/>); a null <paramref name="secretPrefix"/>
    /// refuses declared secrets (#1935).
    /// </summary>
    public static bool TryBuild(
        PluginTableSpec spec,
        Func<string, bool>? isPluginLoaded,
        string? secretPrefix,
        out PluginTableDefinitionResult? result,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(spec);
        result = null;

        var pluginName = spec.PluginName?.Trim();
        if (!IsValidPluginName(pluginName))
        {
            error = "plugin must be a plugin name of letters, digits, '.', '_' or '-' (at most 128 characters).";
            return false;
        }

        if (isPluginLoaded is null || !isPluginLoaded(pluginName!))
        {
            error = $"plugin '{pluginName}' is not loaded; install it in Gateway:Plugins:Directory and pin it in Gateway:Plugins:TrustedPluginHashes.";
            return false;
        }

        if (!TryBuildColumns(spec.Columns, out var columns, out var sensitive, out error) ||
            !TryBuildParameters(spec.Arguments, out var parameters, out error) ||
            !TryBuildPrimaryKey(spec.PrimaryKey, columns, out var primaryKey, out error) ||
            !TryValidateBounds(spec, out error))
        {
            return false;
        }

        if (!PluginTableConfiguration.TryNormalizeSettings(spec.Settings, out var settings, out var configError) ||
            !PluginTableConfiguration.TryNormalizeSecrets(spec.Secrets, secretPrefix, out var secrets, out configError))
        {
            error = configError!.Message;
            return false;
        }

        var contract = new HttpEndpointDescriptor
        {
            Name = pluginName!,
            BaseUrl = string.Empty,
            PathTemplate = string.Empty,
            AuthMode = HttpAuthMode.None,
            ExpectedRows = spec.ExpectedRows,
            MaxConcurrentRequests = spec.MaxConcurrentCalls ?? DefaultConcurrentCalls,
            Timeout = TimeSpan.FromSeconds(spec.TimeoutSeconds ?? DefaultTimeoutSeconds),
            Parameters = parameters,
            PluginSettings = settings,
            PluginSecretRefs = secrets
        };

        result = new PluginTableDefinitionResult(contract, columns, sensitive, primaryKey);
        error = null;
        return true;
    }

    /// <summary>A copy of a call contract that keeps the persisted descriptor id of an existing plugin table.</summary>
    public static HttpEndpointDescriptor WithId(HttpEndpointDescriptor contract, Guid id)
    {
        ArgumentNullException.ThrowIfNull(contract);
        return new HttpEndpointDescriptor
        {
            Id = id,
            Name = contract.Name,
            BaseUrl = contract.BaseUrl,
            PathTemplate = contract.PathTemplate,
            AuthMode = contract.AuthMode,
            ExpectedRows = contract.ExpectedRows,
            MaxConcurrentRequests = contract.MaxConcurrentRequests,
            Timeout = contract.Timeout,
            Parameters = contract.Parameters,
            PluginSettings = contract.PluginSettings,
            PluginSecretRefs = contract.PluginSecretRefs
        };
    }

    /// <summary>Whether <paramref name="table"/> is a plugin table with a declared call contract (#1930).</summary>
    public static bool IsDeclared(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.Table.DataSourceType == DataSourceType.HttpPlugin && table.Table.HttpEndpoint is not null;
    }

    /// <summary>
    /// Whether a plugin table takes part in cross-source federation (WebSQL joins, GraphQL cross-source relations): it has a declared call
    /// contract and its plugin is listed in <c>WebSql:CrossSource:AllowedPlugins</c> (#1930, default: none).
    /// </summary>
    public static bool IsFederated(TableMetadata table, Autheris.Domain.Options.CrossSourceOptions? options) =>
        IsDeclared(table) && options is not null && options.IsPluginAllowed(ResolvePluginName(table));

    /// <summary>
    /// A GraphQL cross-source relation to or from a plugin table needs that table to be federated (<see cref="IsFederated"/>); otherwise
    /// the relation is refused before any read (#1930).
    /// </summary>
    public static void EnsureRelationFederated(Autheris.Domain.Options.CrossSourceOptions? options, params TableMetadata[] tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        foreach (var table in tables)
        {
            if (table.Table.DataSourceType == DataSourceType.HttpPlugin && !IsFederated(table, options))
            {
                throw new Autheris.Application.DataSources.Relations.CrossSourceRelationException(
                    Autheris.Application.DataSources.Relations.CrossSourceRelationErrorCodes.CrossSourceRelationNotEnabled,
                    $"Relations to the plugin table '{table.Identifier}' are not enabled (WebSql:CrossSource:AllowedPlugins).");
            }
        }
    }

    /// <summary>The plugin a plugin table routes to: <see cref="Table.PluginName"/>, else the source name (legacy rows).</summary>
    public static string? ResolvePluginName(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return !string.IsNullOrWhiteSpace(table.Table.PluginName) ? table.Table.PluginName : table.Table.SourceName;
    }

    private static bool TryBuildColumns(
        IReadOnlyList<PluginTableColumnSpec>? specs,
        out List<TableColumn> columns,
        out List<TableColumn> sensitive,
        out string? error)
    {
        columns = [];
        sensitive = [];
        if (specs is null || specs.Count == 0)
        {
            error = "at least one column is required.";
            return false;
        }

        if (specs.Count > MaxColumns)
        {
            error = $"at most {MaxColumns} columns are allowed.";
            return false;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < specs.Count; i++)
        {
            var spec = specs[i];
            var name = spec?.Name?.Trim();
            if (spec is null || !IsValidIdentifier(name))
            {
                error = $"columns[{i.ToString(CultureInfo.InvariantCulture)}].name must match ^[A-Za-z_][A-Za-z0-9_]{{0,62}}$.";
                return false;
            }

            if (!seen.Add(name!))
            {
                error = $"column '{name}' is declared twice.";
                return false;
            }

            var type = spec.Type?.Trim();
            if (string.IsNullOrEmpty(type) || !ColumnTypeSet.Contains(type))
            {
                error = $"column '{name}' has an unsupported type; use one of {string.Join(", ", ColumnTypes)}.";
                return false;
            }

            if (spec.Description is { Length: > MaxDescriptionLength })
            {
                error = $"column '{name}' has a description longer than {MaxDescriptionLength.ToString(CultureInfo.InvariantCulture)} characters.";
                return false;
            }

            var column = new TableColumn
            {
                ColumnName = name!,
                DataType = type.ToLowerInvariant(),
                Description = string.IsNullOrWhiteSpace(spec.Description) ? null : spec.Description.Trim()
            };
            columns.Add(column);
            if (spec.Sensitive)
            {
                sensitive.Add(column);
            }
        }

        error = null;
        return true;
    }

    private static bool TryBuildParameters(
        IReadOnlyList<PluginTableArgumentSpec>? specs,
        out List<HttpEndpointParameter> parameters,
        out string? error)
    {
        parameters = [];
        if (specs is null || specs.Count == 0)
        {
            error = null;
            return true;
        }

        if (specs.Count > MaxArguments)
        {
            error = $"at most {MaxArguments} arguments are allowed.";
            return false;
        }

        var reserved = new HashSet<string>(HttpEndpointParameterRules.StaticReservedQueryParameterNames, StringComparer.OrdinalIgnoreCase)
        {
            "limit",
            "offset"
        };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < specs.Count; i++)
        {
            var spec = specs[i];
            var name = spec?.Name?.Trim();
            if (spec is null || !IsValidIdentifier(name))
            {
                error = $"arguments[{i.ToString(CultureInfo.InvariantCulture)}].name must match ^[A-Za-z_][A-Za-z0-9_]{{0,62}}$.";
                return false;
            }

            if (reserved.Contains(name!))
            {
                error = $"argument '{name}' uses a reserved name.";
                return false;
            }

            if (!seen.Add(name!))
            {
                error = $"argument '{name}' is declared twice.";
                return false;
            }

            var type = string.IsNullOrWhiteSpace(spec.Type) ? "string" : spec.Type.Trim();
            if (!ArgumentTypeSet.Contains(type))
            {
                error = $"argument '{name}' has an unsupported type; use one of {string.Join(", ", ArgumentTypes)}.";
                return false;
            }

            if (spec.Description is { Length: > MaxDescriptionLength })
            {
                error = $"argument '{name}' has a description longer than {MaxDescriptionLength.ToString(CultureInfo.InvariantCulture)} characters.";
                return false;
            }

            type = type.ToLowerInvariant();
            parameters.Add(new HttpEndpointParameter(
                Name: name!,
                Location: HttpParameterLocation.Query,
                Type: spec.Array ? "array" : type,
                Required: spec.Required,
                Format: spec.Array ? type : null,
                Description: string.IsNullOrWhiteSpace(spec.Description) ? null : spec.Description.Trim()));
        }

        error = null;
        return true;
    }

    private static bool TryBuildPrimaryKey(
        IReadOnlyList<string>? specs,
        List<TableColumn> columns,
        out List<string> primaryKey,
        out string? error)
    {
        primaryKey = [];
        if (specs is null || specs.Count == 0)
        {
            error = null;
            return true;
        }

        if (specs.Count > MaxPrimaryKeyColumns)
        {
            error = $"the primary key has more than {MaxPrimaryKeyColumns} columns.";
            return false;
        }

        foreach (var raw in specs)
        {
            var column = columns.FirstOrDefault(c => string.Equals(c.ColumnName, raw?.Trim(), StringComparison.OrdinalIgnoreCase));
            if (column is null)
            {
                error = "a primary key column is not a declared column.";
                return false;
            }

            if (primaryKey.Contains(column.ColumnName, StringComparer.OrdinalIgnoreCase))
            {
                error = $"primary key column '{column.ColumnName}' is listed twice.";
                return false;
            }

            primaryKey.Add(column.ColumnName);
        }

        error = null;
        return true;
    }

    private static bool TryValidateBounds(PluginTableSpec spec, out string? error)
    {
        if (spec.ExpectedRows is { } rows && (rows < 1 || rows > MaxExpectedRows))
        {
            error = $"expectedRows must be between 1 and {MaxExpectedRows.ToString(CultureInfo.InvariantCulture)}.";
            return false;
        }

        if (spec.MaxConcurrentCalls is { } calls && (calls < 1 || calls > MaxConcurrentCallsLimit))
        {
            error = $"maxConcurrentCalls must be between 1 and {MaxConcurrentCallsLimit.ToString(CultureInfo.InvariantCulture)}.";
            return false;
        }

        if (spec.TimeoutSeconds is { } seconds && (seconds < 1 || seconds > MaxTimeoutSeconds))
        {
            error = $"timeoutSeconds must be between 1 and {MaxTimeoutSeconds.ToString(CultureInfo.InvariantCulture)}.";
            return false;
        }

        error = null;
        return true;
    }
}
