namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

public enum QuerySourceClass
{
    HomogeneousSql,
    CrossSource,
    Unsupported
}

public sealed record ResolvedSourceTable(
    TableAccessTarget Target,
    TableIdentifier ResolvedIdentifier,
    TableMetadata Metadata,
    string EffectiveDataSource);

public sealed record QueryRoutingDecision(
    QuerySourceClass SourceClass,
    IReadOnlyList<ResolvedSourceTable> Tables,
    string? RejectionReason = null);

public interface ICrossSourceQueryRouter
{
    Task<QueryRoutingDecision> RouteAsync(
        SqlQueryMetadata metadata,
        string? requestedDataSource,
        bool isDml,
        CancellationToken ct = default);

    Task<QueryRoutingDecision> RouteAsync(
        SqlQueryMetadata metadata,
        string? requestedDataSource,
        bool isDml,
        bool deferUnsupportedSourceTypes,
        CancellationToken ct = default) =>
        RouteAsync(metadata, requestedDataSource, isDml, ct);
}

public sealed class CrossSourceQueryRouter : ICrossSourceQueryRouter
{
    private readonly ITableMetadataRepository _tableRepository;
    private readonly CrossSourceOptions _crossSourceOptions;
    private readonly GatewayOptions _gatewayOptions;
    private readonly WebSqlOptions _webSqlOptions;

    public CrossSourceQueryRouter(
        ITableMetadataRepository tableRepository,
        Microsoft.Extensions.Options.IOptions<GatewayOptions> options)
        : this(
            tableRepository,
            (options ?? throw new ArgumentNullException(nameof(options))).Value.WebSql.CrossSource,
            options.Value)
    {
    }

    public CrossSourceQueryRouter(
        ITableMetadataRepository tableRepository,
        CrossSourceOptions crossSourceOptions,
        GatewayOptions gatewayOptions)
    {
        _tableRepository = tableRepository ?? throw new ArgumentNullException(nameof(tableRepository));
        _crossSourceOptions = crossSourceOptions ?? throw new ArgumentNullException(nameof(crossSourceOptions));
        _gatewayOptions = gatewayOptions ?? throw new ArgumentNullException(nameof(gatewayOptions));
        _webSqlOptions = _gatewayOptions.WebSql ?? throw new ArgumentNullException(nameof(gatewayOptions));
    }

    public Task<QueryRoutingDecision> RouteAsync(
        SqlQueryMetadata metadata,
        string? requestedDataSource,
        bool isDml,
        CancellationToken ct = default) =>
        RouteAsync(metadata, requestedDataSource, isDml, deferUnsupportedSourceTypes: false, ct);

    public async Task<QueryRoutingDecision> RouteAsync(
        SqlQueryMetadata metadata,
        string? requestedDataSource,
        bool isDml,
        bool deferUnsupportedSourceTypes,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        // a keyword-less self-reference is answered before any table lookup, so the response is the same whether the name is an
        // existing, a forbidden or an unknown table (no existence oracle).
        if (metadata.HasNonRecursiveSelfReference)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "a CTE that references itself requires the RECURSIVE keyword");
        }

        // the opt-in gate runs before any table lookup (also for table-less statements).
        if (metadata.HasRecursiveCte && !_webSqlOptions.AllowRecursiveCte)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "WITH RECURSIVE is not enabled");
        }

        if (metadata.ReferencedTables.Count == 0)
        {
            return new QueryRoutingDecision(QuerySourceClass.HomogeneousSql, Array.Empty<ResolvedSourceTable>());
        }

        var resolvedTables = new List<ResolvedSourceTable>(metadata.ReferencedTables.Count);
        bool hasNonSqlSource = false;
        DataSourceType? unsupportedSourceType = null;
        var distinctDataSources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var target in metadata.ReferencedTables)
        {
            var domain = !string.IsNullOrWhiteSpace(target.Catalog)
                ? target.Catalog
                : (requestedDataSource ?? _webSqlOptions.DefaultDataSourceName);
            var schema = !string.IsNullOrWhiteSpace(target.Schema) ? target.Schema : "public";
            // A short product name (products.<schema>.<name>) names the product object in the domain schema.
            var tableId = Autheris.Application.Catalog.CatalogObjectNames.Expand(new TableIdentifier(domain, schema, target.TableName));

            // SR-H-06: same data-source allowlists as the single-catalog path, for every referenced catalog,
            // before any metadata lookup or data read.
            // a denied source answers exactly like an unknown table (no existence oracle between unknown source and unknown table).
            if (!DataSourceAllowlistGuard.IsAllowed(_gatewayOptions, domain))
            {
                throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
            }

            var meta = await _tableRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
            if (meta == null && !string.Equals(tableId.Domain, "default", StringComparison.OrdinalIgnoreCase))
            {
                var fallbackId = new TableIdentifier("default", tableId.Schema, tableId.TableName);
                meta = await _tableRepository.GetTableMetadataAsync(fallbackId, ct).ConfigureAwait(false);
                if (meta != null) tableId = fallbackId;
            }

            if (meta == null || !meta.Table.IsActive)
            {
                throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
            }

            // a product object is read from its cached result only: the object must be a product, the source is the reserved one
            // (never mapped) and the table is staged like a non-SQL source so the caller's decision on the product applies to every row.
            if (Autheris.Application.Products.ProductSource.IsProductSource(tableId.Domain) ||
                Autheris.Application.Products.ProductSource.IsProductSource(meta.Table.SourceName))
            {
                if (!Autheris.Application.Products.ProductSource.IsProductSource(tableId.Domain) ||
                    !Autheris.Application.Products.ProductSource.IsProductSource(meta.Table.SourceName) ||
                    !Autheris.Application.Products.ProductSource.TryParse(tableId, out _, out _))
                {
                    throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
                }

                hasNonSqlSource = true;
                distinctDataSources.Add(Autheris.Application.Products.ProductSource.Name);
                resolvedTables.Add(new ResolvedSourceTable(target, tableId, meta, Autheris.Application.Products.ProductSource.Name));
                continue;
            }

            // SQLA-07: the read uses the catalog SourceName, so the allowlists are checked on that effective source too (the domain check above
            // stays); an empty effective source is denied. A "default" fallback is only valid when the catalog SourceName names the requested domain
            // (same rule as the single-catalog rewriter).
            string effectiveSource = DataSourceAllowlistGuard.EffectiveDataSource(_webSqlOptions, meta);
            if (string.Equals(tableId.Domain, "default", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(domain, "default", StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrWhiteSpace(meta.Table.SourceName) ||
                 !string.Equals(effectiveSource, DataSourceAllowlistGuard.MapDataSource(_webSqlOptions, domain), StringComparison.OrdinalIgnoreCase)))
            {
                throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
            }

            if (!DataSourceAllowlistGuard.IsAllowed(_gatewayOptions, DataSourceAllowlistGuard.LogicalDataSource(meta)))
            {
                throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
            }

            // Check unsupported types (Phase 0 / 2): without authorization context fail with TableDenied to prevent existence/type oracles;
            // when the caller defers rejection until after AuthorizeAllTablesAsync, classify as Unsupported with the resolved tables.
            if (meta.Table.DataSourceType is DataSourceType.HttpPlugin or DataSourceType.LakehouseIceberg or DataSourceType.LakehouseDelta && !IsFederatedPlugin(meta))
            {
                if (!deferUnsupportedSourceTypes)
                {
                    throw new WebSqlTableDeniedException($"WebSQL access denied to table '{target.FullName}'.");
                }

                unsupportedSourceType ??= meta.Table.DataSourceType;
                var unsupportedSource = meta.Table.SourceName ?? meta.Identifier.Domain;
                distinctDataSources.Add(unsupportedSource);
                resolvedTables.Add(new ResolvedSourceTable(target, tableId, meta, unsupportedSource));
                continue;
            }

            if (HttpEndpointParameterRules.IsOperationTable(meta.Table))
            {
                hasNonSqlSource = true;
                var source = meta.Table.SourceName ?? meta.Identifier.Domain;
                distinctDataSources.Add(source);
                resolvedTables.Add(new ResolvedSourceTable(target, tableId, meta, source));
            }
            else if (meta.Table.DataSourceType == DataSourceType.Sql)
            {
                var source = meta.Table.SourceName ?? meta.Identifier.Domain;
                distinctDataSources.Add(source);
                resolvedTables.Add(new ResolvedSourceTable(target, tableId, meta, source));
            }
        }

        if (unsupportedSourceType is { } rejectedType)
        {
            return new QueryRoutingDecision(
                QuerySourceClass.Unsupported,
                resolvedTables,
                RejectionReason: $"Data source type '{rejectedType}' is not supported in WebSQL.");
        }

        bool isCrossSource = hasNonSqlSource || distinctDataSources.Count > 1;
        if (isCrossSource)
        {
            EnsureNoCteNamedLikeATable(metadata, resolvedTables);
            // 12 / D-8: no recursive CTE across sources (the staging engine rejects RECURSIVE); decided before planning or staging.
            if (metadata.HasRecursiveCte)
            {
                throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "WITH RECURSIVE across data sources");
            }

            if (isDml)
            {
                throw new WebSqlPolicyException("DML statements across multiple data sources or HTTP APIs are not permitted in WebSQL.");
            }

            var productsOnly = distinctDataSources.Count == 1 && distinctDataSources.Contains(Autheris.Application.Products.ProductSource.Name);
            if (!productsOnly && !_crossSourceOptions.Enabled)
            {
                throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
            }

            if (!string.IsNullOrWhiteSpace(requestedDataSource))
            {
                foreach (var t in resolvedTables)
                {
                    if (!string.IsNullOrWhiteSpace(t.Target.Catalog) &&
                        !string.Equals(t.Target.Catalog, requestedDataSource, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new WebSqlPolicyException($"Query catalog '{t.Target.Catalog}' does not match requested data source '{requestedDataSource}'.");
                    }
                }
            }

            return new QueryRoutingDecision(QuerySourceClass.CrossSource, resolvedTables);
        }

        return new QueryRoutingDecision(QuerySourceClass.HomogeneousSql, resolvedTables);
    }

    /// <summary>
    /// #1930: a declared HTTP plugin table whose plugin is listed in <c>CrossSource:AllowedPlugins</c> is staged like a declarative HTTP
    /// table; every other plugin table stays unsupported in WebSQL (fail closed).
    /// </summary>
    private bool IsFederatedPlugin(TableMetadata meta) =>
        Autheris.Application.Plugins.PluginTableDefinition.IsFederated(meta, _crossSourceOptions);

    /// <summary>A CTE named like a table the statement reads would be taken for that table when the sources are planned.</summary>
    private static void EnsureNoCteNamedLikeATable(SqlQueryMetadata metadata, IReadOnlyList<ResolvedSourceTable> resolvedTables)
    {
        if (metadata.CteNames is { Count: > 0 } cteNames &&
            resolvedTables.Any(t => cteNames.Contains(t.Target.TableName, StringComparer.OrdinalIgnoreCase)))
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "a CTE named like a table across data sources");
        }
    }
}
