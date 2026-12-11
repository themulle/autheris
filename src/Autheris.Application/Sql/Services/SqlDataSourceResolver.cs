namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using Autheris.Application.DataSources;
using System.Linq;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

/// <summary>
/// SEC C-03 / SEC P-05: Resolves data source configuration, dialects, connection options and table targets.
/// </summary>
public sealed class SqlDataSourceResolver
{
    public const string DataSourceNotEnabledMessage = "The requested data source is not enabled.";

    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger? _logger;
    private readonly IDataSourceOptionsResolver? _liveEnablement;

    /// <param name="liveEnablement">
    /// The hot-reloaded enablement snapshot the transport gate also uses. When wired, a source removed from the allowlist at run time is
    /// denied here with the same answer as a never-enabled one; an addition still needs a restart (the configured options must list it too).
    /// </param>
    public SqlDataSourceResolver(
        IOptions<GatewayOptions> options,
        ILogger? logger = null,
        IDataSourceOptionsResolver? liveEnablement = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;
        _liveEnablement = liveEnablement;
    }

    /// <summary>
    /// Whether <paramref name="exception"/> is the governed SQL denial of a source that is not enabled (also one removed from the allowlist at run
    /// time), not allowed for the tenant or not mapped, or the transport gate's refusal of a source that is unknown or not enabled (reached when
    /// the source is disabled between the rewrite and the gate). Such a source's datasets are hidden from the catalog, so a channel that answers
    /// a missing dataset with its own fixed denial (REST data, MCP query_dataset, OData) answers this one the same way.
    /// </summary>
    public static bool IsSourceNotUsableDenial(Exception exception) =>
        exception is WebSqlPolicyException { AuditDenyCode: DmlDenyCodes.DataSourceNotAllowed or DmlDenyCodes.DataSourceNotMapped }
            or Autheris.Domain.Exceptions.TransportNotAllowedException { SourceNotUsable: true };

    public string ResolveAllowedDataSource(string? requested, TenantId tenantId)
    {
        string? denial = EvaluateAllowed(requested, tenantId, out string resolved);
        if (denial != null)
        {
            throw new WebSqlPolicyException(denial) { AuditDenyCode = DmlDenyCodes.DataSourceNotAllowed };
        }

        return resolved;
    }

    /// <summary>
    /// non-throwing form of<see cref="ResolveAllowedDataSource"/> (one shared decision, in memory only) so a statement that
    /// names a source the caller may not use can be answered exactly like an unknown table.
    /// </summary>
    public bool TryResolveAllowedDataSource(string? requested, TenantId tenantId, out string resolved) =>
        EvaluateAllowed(requested, tenantId, out resolved) == null;

    private string? EvaluateAllowed(string? requested, TenantId tenantId, out string resolved)
    {
        if (!TryResolveGloballyEnabled(requested, out resolved))
        {
            return DataSourceNotEnabledMessage;
        }

        return GovernedSqlExecutionService.IsDataSourceAllowedForTenant(_options.Value.WebSql, tenantId, resolved, _logger)
            ? null
            : DataSourceNotEnabledMessage;
    }

    public string ResolveGloballyAllowedDataSource(string? requested)
    {
        if (TryResolveGloballyEnabled(requested, out var resolved))
        {
            return resolved;
        }

        throw new WebSqlPolicyException(DataSourceNotEnabledMessage);
    }

    private bool TryResolveGloballyEnabled(string? requested, out string resolved)
    {
        if (!TryResolveGloballyAllowedDataSource(_options.Value, requested, out resolved))
        {
            return false;
        }

        if (_liveEnablement is null)
        {
            return true;
        }

        try
        {
            if (_liveEnablement.IsEnabled(resolved))
            {
                return true;
            }
        }
        catch (Exception)
        {
            // an unreadable live snapshot denies
        }

        resolved = string.Empty;
        return false;
    }

    /// <summary>The global enablement decision (<see cref="DataSourceEnablement"/>); the tenant allowlist is applied by the callers.</summary>
    public static bool TryResolveGloballyAllowedDataSource(GatewayOptions gatewayOptions, string? requested, out string resolved) =>
        DataSourceEnablement.TryResolveEnabled(gatewayOptions, requested, out resolved);

    /// <summary>The <c>DataSources:Connections</c> key a logical data source name resolves to, or null (deny) when there is none.</summary>
    public string? ResolveConnectionKey(string? logicalName) => ResolveConnectionKey(_options.Value, logicalName);

    /// <summary>
    /// The one lookup of <c>WebSql:DataSourceMappings</c> (#668). A mapping is one hop to an existing key of <c>DataSources:Connections</c>
    /// (case-insensitive, returned as spelled there) that is not itself a mapping key. A chain, a cycle, an empty or unknown target, or a name
    /// without a connection resolves to null, which every caller treats as a denial. An unmapped name is its own connection key.
    /// </summary>
    public static string? ResolveConnectionKey(GatewayOptions options, string? logicalName)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(logicalName) || options.DataSources?.Connections is not { } connections)
        {
            return null;
        }

        string candidate = logicalName;
        if (TryGetMapping(options.WebSql, logicalName, out var target))
        {
            if (string.IsNullOrWhiteSpace(target) || TryGetMapping(options.WebSql, target, out _))
            {
                return null;
            }

            candidate = target;
        }

        foreach (var key in connections.Keys)
        {
            if (string.Equals(key, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return key;
            }
        }

        return null;
    }

    /// <summary>
    /// Derives a <c>WebSql:DataSourceMappings</c> entry from <c>Dbt:DatabaseMappings</c> for a dbt database that WebSQL cannot reach
    /// otherwise: the dbt sync registers the tables under the dbt database name, so WebSQL needs the same name-to-connection hop. An
    /// entry is derived only when the database is a WebSQL data source the operator already enables (<c>WebSql:DefaultDataSourceName</c> or
    /// <c>DataSources:Allowlist</c>), has no explicit WebSQL mapping (an explicit entry always wins), is not itself a connection, and the
    /// dbt target is an existing connection that is not a mapping key (one hop). The derived entry never widens an allowlist.
    /// Returns the derived (database, connection) pairs; idempotent.
    /// </summary>
    public static IReadOnlyList<(string Database, string Connection)> ApplyDbtDataSourceMappings(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.WebSql?.DataSourceMappings is not { } mappings ||
            options.Dbt?.DatabaseMappings is not { Count: > 0 } dbtMappings ||
            options.DataSources?.Connections is not { Count: > 0 } connections)
        {
            return [];
        }

        var derived = new List<(string Database, string Connection)>();
        foreach (var (database, dbtTarget) in dbtMappings.OrderBy(m => m.Key, StringComparer.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(database) || string.IsNullOrWhiteSpace(dbtTarget) ||
                TryGetMapping(options.WebSql, database, out _) ||
                !DataSourceEnablement.IsEnabled(options, database) ||
                ResolveConnectionKey(options, database) is not null ||
                TryGetMapping(options.WebSql, dbtTarget, out _))
            {
                continue;
            }

            string? connectionKey = connections.Keys.FirstOrDefault(k => string.Equals(k, dbtTarget.Trim(), StringComparison.OrdinalIgnoreCase));
            if (connectionKey is null)
            {
                continue;
            }

            mappings[database] = connectionKey;
            derived.Add((database, connectionKey));
        }

        return derived;
    }

    /// <summary>Whether <c>WebSql:DataSourceMappings</c> has an entry for <paramref name="name"/>; the entry's raw target (possibly blank) is returned unvalidated.</summary>
    public static bool TryGetMapping(WebSqlOptions? webSqlOptions, string? name, out string target)
    {
        target = string.Empty;
        if (webSqlOptions?.DataSourceMappings is not { } mappings || string.IsNullOrWhiteSpace(name) || !mappings.TryGetValue(name, out var raw))
        {
            return false;
        }

        target = raw ?? string.Empty;
        return true;
    }

    public DatabaseDialect? ResolveConnectionDialect(string dataSourceName)
    {
        DataSourceConnectionOptions? connOptions = ResolveConnectionOptions(dataSourceName);
        if (connOptions == null || string.IsNullOrWhiteSpace(connOptions.ConnectionString))
        {
            return null;
        }

        if (!GovernedSqlExecutionService.TryMapProviderToDialect(connOptions.Provider, out var dialect))
        {
            _logger?.LogWarning("WebSQL rejected data source {DataSource}: provider is not supported by WebSQL.", dataSourceName);
            throw new WebSqlPolicyException(SqlDialectMapper.UnsupportedProviderMessage);
        }

        return dialect;
    }

    public DataSourceConnectionOptions? ResolveConnectionOptions(string dataSourceName) =>
        ResolveConnectionOptions(_options.Value, dataSourceName);

    public static DataSourceConnectionOptions? ResolveConnectionOptions(GatewayOptions options, string? dataSourceName) =>
        ResolveConnectionKey(options, dataSourceName) is { } key ? options.DataSources.Connections[key] : null;

    public static TableIdentifier ResolveTableIdentifier(TableAccessTarget target, string? dataSourceName)
    {
        if (string.IsNullOrWhiteSpace(target.Catalog) && !string.IsNullOrWhiteSpace(target.Schema) &&
            !string.IsNullOrWhiteSpace(dataSourceName))
        {
            return new TableIdentifier(dataSourceName, target.Schema, target.TableName);
        }

        if (TableIdentifier.TryParse(target.FullName, out var parsed))
        {
            return parsed;
        }

        string domain = !string.IsNullOrWhiteSpace(target.Catalog) ? target.Catalog : "default";
        string schema = !string.IsNullOrWhiteSpace(target.Schema) ? target.Schema : "public";
        return new TableIdentifier(domain, schema, target.TableName);
    }

    public static bool ReferencesColumn(string? tableOrAlias, string referencedColumn, string columnName, TableAccessTarget target)
    {
        if (!string.Equals(referencedColumn, columnName, StringComparison.OrdinalIgnoreCase))
            return false;

        return tableOrAlias == null ||
               string.Equals(tableOrAlias, target.Alias, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(tableOrAlias, target.TableName, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(tableOrAlias, target.FullName, StringComparison.OrdinalIgnoreCase);
    }

    public static WebSqlTableDeniedException TableDenied(TableAccessTarget target, string? auditDenyCode = null, string? auditPolicyReason = null) =>
        new($"Access to table '{target.FullName}' is denied or the table is not registered in the governance catalog.")
        {
            AuditDenyCode = auditDenyCode,
            AuditPolicyReason = auditPolicyReason
        };

    public static bool MatchesPostgreSqlCatalogName(TableAccessTarget target, TableIdentifier catalogTable)
    {
        var physicalTable = target.TableNameQuoted ? target.TableName : target.TableName.ToLowerInvariant();
        if (!string.Equals(physicalTable, catalogTable.TableName, StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(target.Schema))
        {
            var physicalSchema = target.SchemaQuoted ? target.Schema : target.Schema.ToLowerInvariant();
            if (!string.Equals(physicalSchema, catalogTable.Schema, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }
}
