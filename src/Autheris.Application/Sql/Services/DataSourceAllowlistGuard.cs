namespace Autheris.Application.Sql.Services;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>
/// SR-H-06 / the single enforcement point for<c>WebSql.AllowedDataSources</c> and
/// <c>WebSql.TenantDataSourceAllowlist</c>. Every path that reads a data source (single-catalog SQL,
/// cross-source routing, HTTP-declarative tables, OLAP staging) must call this before any data is read.
/// Fails closed when the data source name is empty or unknown.
/// </summary>
public static class DataSourceAllowlistGuard
{
    public static string EnsureAllowed(WebSqlOptions webSqlOptions, TenantId tenantId, string? dataSourceName) =>
        EnsureAllowed(webSqlOptions, tenantId, dataSourceName, logger: null);

    public static string EnsureAllowed(WebSqlOptions webSqlOptions, TenantId tenantId, string? dataSourceName, ILogger? logger)
    {
        string? denial = Evaluate(webSqlOptions, tenantId, dataSourceName, logger, out string resolved);
        if (denial != null)
        {
            throw new WebSqlPolicyException(denial);
        }

        return resolved;
    }

    /// <summary>
    /// non-throwing form of<see cref="EnsureAllowed(WebSqlOptions, TenantId, string?)"/> with the identical decision (shared core). In-memory only, never
    /// touches a repository, so callers can answer a denied source uniformly before any metadata lookup.
    /// </summary>
    public static bool IsAllowed(WebSqlOptions webSqlOptions, TenantId tenantId, string? dataSourceName) =>
        IsAllowed(webSqlOptions, tenantId, dataSourceName, logger: null);

    public static bool IsAllowed(WebSqlOptions webSqlOptions, TenantId tenantId, string? dataSourceName, ILogger? logger) =>
        Evaluate(webSqlOptions, tenantId, dataSourceName, logger, out _) == null;

    private static string? Evaluate(WebSqlOptions webSqlOptions, TenantId tenantId, string? dataSourceName, ILogger? logger, out string resolved)
    {
        ArgumentNullException.ThrowIfNull(webSqlOptions);
        resolved = string.Empty;

        if (string.IsNullOrWhiteSpace(dataSourceName))
        {
            return SqlDataSourceResolver.DataSourceNotEnabledMessage;
        }

        // Governance domains of staged/federated tables are not necessarily WebSQL data source names, so the global
        // allowlist is only a restriction once the operator has configured one (AllowedDataSources / mappings).
        bool globalRestricted = webSqlOptions.AllowedDataSources is { Count: > 0 } ||
                                webSqlOptions.DataSourceMappings is { Count: > 0 };
        resolved = dataSourceName;

        // the reserved product source is no configured data source: a product object is read from its cached result, decided by the
        // caller's product grants, so neither allowlist names it (the tenant of the object is checked by the product router).
        if (Autheris.Application.Products.ProductSource.IsProductSource(dataSourceName))
        {
            return null;
        }

        if (globalRestricted &&
            !SqlDataSourceResolver.TryResolveGloballyAllowedDataSource(webSqlOptions, dataSourceName, out resolved))
        {
            return SqlDataSourceResolver.DataSourceNotEnabledMessage;
        }

        if (!GovernedSqlExecutionService.IsDataSourceAllowedForTenant(webSqlOptions, tenantId, resolved, logger))
        {
            return SqlDataSourceResolver.DataSourceNotEnabledMessage;
        }

        return null;
    }

    /// <summary>
    /// SQLA-07: the data source a read of <paramref name="metadata"/> really uses: the catalog <c>SourceName</c> (else the identifier domain), mapped through
    /// <c>DataSourceMappings</c>. Single source of truth for every allowlist check that has table metadata; may be empty (the guard then denies).
    /// </summary>
    public static string EffectiveDataSource(WebSqlOptions webSqlOptions, TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(webSqlOptions);
        ArgumentNullException.ThrowIfNull(metadata);
        string source = !string.IsNullOrWhiteSpace(metadata.Table?.SourceName) ? metadata.Table!.SourceName! : metadata.Identifier.Domain;
        return Autheris.Application.Products.ProductSource.IsProductSource(source) ? Autheris.Application.Products.ProductSource.Name : MapDataSource(webSqlOptions, source);
    }

    /// <summary>
    /// The catalog source name before <c>DataSourceMappings</c> (issue #447: the transport gate canonicalises it itself and echoes only the
    /// logical name, never the physical key).
    /// </summary>
    public static string LogicalDataSource(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return !string.IsNullOrWhiteSpace(metadata.Table?.SourceName) ? metadata.Table!.SourceName! : metadata.Identifier.Domain;
    }

    /// <summary>Maps a data source name through <c>DataSourceMappings</c> (an unmapped or empty mapping keeps the name).</summary>
    public static string MapDataSource(WebSqlOptions webSqlOptions, string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return string.Empty;
        return SqlDataSourceResolver.TryGetMapping(webSqlOptions, name, out var mapped) &&
               !string.IsNullOrWhiteSpace(mapped)
            ? mapped
            : name;
    }
}
