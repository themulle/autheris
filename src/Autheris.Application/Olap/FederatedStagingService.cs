namespace Autheris.Application.Olap;

using Autheris.Application.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.Adapters;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Application.Sql.Federation.KeySet;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class FederatedStagingService : IFederatedStagingService
{
    private readonly IAutherisConnectorRegistry _connectorRegistry;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly IAuditLogRepository _auditRepo;
    private readonly IOptions<GatewayOptions> _gatewayOptions;
    private readonly ILogger<FederatedStagingService> _logger;
    private readonly IEnumerable<IDataSourceExecutor>? _executors;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly ITableMetadataRepository? _metadataRepository;
    private readonly Autheris.Application.Products.IProductResultRouter? _productRouter;
    private readonly Autheris.Application.Products.IProductReadAudit? _productReadAudit;
    private readonly Autheris.Domain.Caching.TableCache.ITableCacheStore? _productCache;

    public FederatedStagingService(
        IAutherisConnectorRegistry connectorRegistry,
        IColumnMaskingProvider maskingProvider,
        IAuditLogRepository auditRepo,
        IOptions<GatewayOptions> gatewayOptions,
        ILogger<FederatedStagingService> logger,
        IEnumerable<IDataSourceExecutor>? executors = null,
        ITableMetadataRepository? metadataRepository = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        Autheris.Application.Products.IProductResultRouter? productRouter = null,
        Autheris.Domain.Caching.TableCache.ITableCacheStore? productCache = null,
        Autheris.Application.Products.IProductReadAudit? productReadAudit = null)
    {
        _productReadAudit = productReadAudit;
        _productRouter = productRouter;
        _productCache = productCache;
        // Issue #447 no gate means deny, never pass-through.
        _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _connectorRegistry = connectorRegistry ?? throw new ArgumentNullException(nameof(connectorRegistry));
        _maskingProvider = maskingProvider ?? throw new ArgumentNullException(nameof(maskingProvider));
        _auditRepo = auditRepo ?? throw new ArgumentNullException(nameof(auditRepo));
        _gatewayOptions = gatewayOptions ?? throw new ArgumentNullException(nameof(gatewayOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _executors = executors;
        _metadataRepository = metadataRepository;
    }

    public async Task<IReadOnlyList<OlapTableSource>> StageAsync(
        IReadOnlyList<StagingTableRequest> tables,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(budget);

        if (tables.Count == 0)
        {
            return Array.Empty<OlapTableSource>();
        }

        // INV-12: Enforce maximum table count
        if (tables.Count > budget.MaxTableCount)
        {
            _logger.LogWarning("Federated query exceeded maximum table count: {Count} > {Max}", tables.Count, budget.MaxTableCount);
            throw new GatewaySecurityException($"Federated query exceeds maximum allowed distinct table count of {budget.MaxTableCount}.", "LIMIT_EXCEEDED");
        }

        // INV-1 / Phase A: Authorize ALL tables BEFORE reading any data source.
        foreach (var req in tables)
        {
            if (!req.Decision.IsAllowed)
            {
                _logger.LogWarning("Federated staging denied access to table {Table}: {Reasons}",
                    req.Metadata.Identifier, string.Join("; ", req.Decision.DeniedReasons));
                throw new GatewaySecurityException($"Access denied to table '{req.Metadata.Identifier}'.", "TABLE_DENIED");
            }

            // SR-H-06: the data-source allowlist applies to every staged table before any read.
            // SQLA-07: both the identifier domain and the effective source (catalog SourceName, mapped) must pass; the connection below uses the latter.
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.EnsureAllowed(
                _gatewayOptions.Value, req.Metadata.Identifier.Domain);
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.EnsureAllowed(
                _gatewayOptions.Value, Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(req.Metadata));

            // Issue #447 C5: every staged table's source must allow the ingress, in this authorization pass before any read.
            await _transportGate.EnsureCatalogSourceAsync(
                Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(req.Metadata), ct).ConfigureAwait(false);

            if (req.Metadata.RequiredFilterColumns.Length > 0 || req.Metadata.RequiredFilterColumnGroups.Length > 0)
            {
                // MISC-04: shared whole-identifier rule.
                bool IsSatisfied(string reqCol) =>
                    Autheris.Application.DataSources.Services.RequiredFilterColumnRule.IsColumnSatisfied(
                        reqCol, req.Metadata, req.Decision, req.PushdownFilter?.ConstrainedColumns);

                if (req.Metadata.RequiredFilterColumnGroups.Length > 0)
                {
                    bool anyGroupSatisfied = false;
                    foreach (var group in req.Metadata.RequiredFilterColumnGroups)
                    {
                        if (group.Length == 0) continue;
                        if (group.All(IsSatisfied))
                        {
                            anyGroupSatisfied = true;
                            break;
                        }
                    }

                    if (!anyGroupSatisfied)
                    {
                        throw new TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException();
                    }
                }

                if (req.Metadata.RequiredFilterColumns.Length > 0)
                {
                    foreach (var reqCol in req.Metadata.RequiredFilterColumns)
                    {
                        if (!IsSatisfied(reqCol))
                        {
                            throw new TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException();
                        }
                    }
                }
            }

            // HTTP descriptor checks (E-3, INV-8) and plugin table checks (#1930)
            ValidateOperationTable(req);
        }

        // Phase B: Read and stage each source under governed conditions.
        var orderedTables = tables;
        if (tables.Any(t => t.KeySetPlan != null))
        {
            var drivingStagingNames = new HashSet<string>(
                tables.Where(t => t.KeySetPlan != null).Select(t => t.KeySetPlan!.DrivingStagingName),
                StringComparer.OrdinalIgnoreCase);

            var sorted = tables.ToList();
            sorted.Sort((a, b) =>
            {
                bool aIsDriving = drivingStagingNames.Contains(a.StagingName);
                bool bIsDriving = drivingStagingNames.Contains(b.StagingName);
                if (aIsDriving && !bIsDriving) return -1;
                if (!aIsDriving && bIsDriving) return 1;
                return 0;
            });
            orderedTables = sorted;
        }

        var actorSid = user.GetUserSid()?.Value ?? "anonymous";
        var run = new FederatedStagingRun(user, budget, actorSid, tables.ToDictionary(r => r.StagingName, StringComparer.OrdinalIgnoreCase));
        await StageSourcesAsync(orderedTables, run, ct).ConfigureAwait(false);
        var stagedSources = run.StagedSources;
        int totalStagedRows = run.TotalRows;

        // Issue #132: Dual-tier co-located statement audit records
        var connectionMap = _gatewayOptions.Value.DataSources?.Connections;
        if (connectionMap != null)
        {
            var coLocatedByGroup = tables
                .Where(t =>
                {
                    var src = t.Metadata.Table.SourceName ?? t.Metadata.Identifier.Domain;
                    return connectionMap.TryGetValue(src, out var conn) &&
                           !string.IsNullOrWhiteSpace(conn?.CoLocationGroup) &&
                           string.Equals(conn.Provider, "SqlServer", StringComparison.OrdinalIgnoreCase);
                })
                .GroupBy(t =>
                {
                    var src = t.Metadata.Table.SourceName ?? t.Metadata.Identifier.Domain;
                    return connectionMap[src].CoLocationGroup!.Trim();
                }, StringComparer.OrdinalIgnoreCase);

            foreach (var grp in coLocatedByGroup)
            {
                var memberList = grp.ToList();
                if (memberList.Count >= 2)
                {
                    try
                    {
                        var dbs = memberList.Select(m => m.Metadata.Table.PhysicalDatabaseName ?? m.Metadata.Identifier.Domain).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                        var tableNames = memberList.Select(m => m.Metadata.Identifier.ToString()).ToList();
                        var subtreeAuditDetails = new Dictionary<string, object?>
                        {
                            ["colocated"] = true,
                            ["coLocationGroup"] = grp.Key,
                            ["databases"] = dbs,
                            ["tables"] = tableNames,
                            ["rowCount"] = totalStagedRows
                        };

                        await _auditRepo.RecordAuditEventAsync(new AuditLogEntry
                        {
                            EventType = AuditEventTypes.WebSqlCrossSourceSubtreeRead,
                            ActorSid = actorSid,
                            TargetTable = string.Join(",", tableNames),
                            Decision = "ALLOW",
                            TraceId = budget.AuditCorrelationId ?? Guid.NewGuid().ToString("N"),
                            DetailsJson = JsonSerializer.Serialize(subtreeAuditDetails)
                        }, ct).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _logger.Error(ex, "Federated staging subtree audit write failed for group {Group}; failing closed.", grp.Key);
                        throw new InvalidOperationException($"Subtree audit logging failed for group '{grp.Key}'; federated staging aborted.", ex);
                    }
                }
            }
        }

        return stagedSources;
    }

    /// <summary>
    /// Phase A checks of an operation-argument table: a declarative HTTP table needs a permitted auth mode and a complete response; a plugin
    /// table (#1930) must be declared and its plugin listed in <c>CrossSource:AllowedPlugins</c>. Both validate their operation arguments.
    /// </summary>
    private void ValidateOperationTable(StagingTableRequest req)
    {
        if (req.Metadata.Table.DataSourceType == DataSourceType.HttpPlugin)
        {
            if (req.Metadata.HttpEndpoint is not { } contract ||
                !Autheris.Application.Plugins.PluginTableDefinition.IsFederated(req.Metadata, _gatewayOptions.Value.WebSql?.CrossSource))
            {
                _logger.LogWarning("Federated staging rejected plugin table {Table}: it is not declared or its plugin is not in CrossSource:AllowedPlugins.", req.Metadata.Identifier);
                throw new GatewaySecurityException($"Access denied to table '{req.Metadata.Identifier}'.", "TABLE_DENIED");
            }

            ValidateRequiredHttpOperationArguments(req, contract);
            return;
        }

        if (req.Metadata.Table.DataSourceType == DataSourceType.HttpDeclarative &&
            req.Metadata.HttpEndpoint != null)
        {
            var desc = req.Metadata.HttpEndpoint;

            // ForwardBearerToken is never federated (stable code), even if an operator lists it in the allowlist.
            if (desc.AuthMode == HttpAuthMode.ForwardBearerToken)
            {
                _logger.LogWarning("Federated staging rejected HTTP table {Table}: ForwardBearerToken is not supported.", req.Metadata.Identifier);
                throw new GatewaySecurityException($"HTTP table '{req.Metadata.Identifier}' uses ForwardBearerToken which is not permitted in cross-source federation.", "AUTH_MODE_UNSUPPORTED");
            }

            // CrossSource.AllowedHttpAuthModes (fail-closed): the mode must be listed (default: None, StaticApiKey, ClientCredentials).
            var allowedModes = (_gatewayOptions.Value.WebSql?.CrossSource ?? new CrossSourceOptions()).GetEffectiveAllowedHttpAuthModes();
            if (!allowedModes.Contains(desc.AuthMode.ToString(), StringComparer.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Federated staging rejected HTTP table {Table}: auth mode {AuthMode} is not in CrossSource:AllowedHttpAuthModes.", req.Metadata.Identifier, desc.AuthMode);
                throw new GatewaySecurityException($"HTTP table '{req.Metadata.Identifier}' uses an authentication mode that is not permitted in cross-source federation.", "HTTP_AUTH_MODE_DENIED");
            }

            ValidateRequiredHttpOperationArguments(req, desc);

            var isPaged = desc.Pagination != null && desc.Pagination.Strategy != HttpPaginationStrategy.None;
            if (!desc.CompleteResponse && !isPaged)
            {
                _logger.LogWarning("Federated staging rejected HTTP table {Table}: CompleteResponse is false.", req.Metadata.Identifier);
                throw new GatewaySecurityException($"HTTP table '{req.Metadata.Identifier}' does not declare CompleteResponse=true and cannot be federated.", "INCOMPLETE_HTTP_RESPONSE");
            }
        }
    }

    /// <summary>One governed read (row policy, masks, limits) of a key-set request; a row limit overrun is a stable staging error.</summary>
    private async Task<GovernedReadResult> ReadGovernedAsync(
        IAutherisConnector connector,
        ConnectorSessionContext session,
        TableMetadata metadata,
        GovernedRowPolicy rowPolicy,
        CancellationToken ct)
    {
        try
        {
            return await GovernedConnectorReader.ReadAsync(connector, session, metadata, rowPolicy, ct).ConfigureAwait(false);
        }
        catch (ConnectorRowLimitExceededException ex)
        {
            _logger.LogWarning("Table {Table} exceeded staging limit of {Limit} rows.", ex.Table, ex.MaxRows);
            throw new GatewaySecurityException($"Table '{ex.Table}' exceeds maximum allowed staging rows ({ex.MaxRows}).", "ROW_LIMIT_EXCEEDED");
        }
    }

    /// <summary>#2005: the governed connector read of a staging read; the connector reader stays referenced in this reviewed file only.</summary>
    private static Task<GovernedReadResult> ReadConnectorAsync(
        IAutherisConnector connector,
        ConnectorSessionContext session,
        TableMetadata metadata,
        GovernedRowPolicy rowPolicy,
        CancellationToken ct) =>
        GovernedConnectorReader.ReadAsync(connector, session, metadata, rowPolicy, ct);

    private static long EstimateStagedBytes(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) => GovernedConnectorReader.EstimateBytes(rows);

    private static bool IsBoundByVirtualFilter(VirtualFilterPathLookup? pathLookup, string name) =>
        pathLookup != null && string.Equals(pathLookup.Argument, name, StringComparison.OrdinalIgnoreCase);

    private void EnsureNoArgumentConflict(Dictionary<string, object?> sessionArgs, string name, TableMetadata metadata)
    {
        bool conflictsWithGatewayReserved =
            string.Equals(name, "limit", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(name, "offset", StringComparison.OrdinalIgnoreCase);

        bool conflictsWithPagination = false;
        if (metadata.Table.HttpEndpoint?.Pagination is { Strategy: not HttpPaginationStrategy.None } pagination)
        {
            conflictsWithPagination =
                (!string.IsNullOrWhiteSpace(pagination.PageParamName) && string.Equals(name, pagination.PageParamName, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(pagination.SizeParamName) && string.Equals(name, pagination.SizeParamName, StringComparison.OrdinalIgnoreCase));
        }

        if (conflictsWithGatewayReserved ||
            conflictsWithPagination ||
            sessionArgs.Keys.Any(k => string.Equals(k, name, StringComparison.OrdinalIgnoreCase)))
        {
            _logger.LogWarning("Federated staging denied table {Table}: the pushdown argument collides with a gateway argument.", metadata.Identifier);
            throw new GatewaySecurityException(
                $"The Virtual Filter pushdown of '{metadata.Identifier}' conflicts with a gateway argument.",
                Autheris.Application.VirtualFilters.Federation.VirtualFilterErrorCodes.PushdownArgumentConflict);
        }
    }

    private IAutherisConnector? ResolveConnector(TableMetadata metadata)
    {
        // a data product is read from its cached stage-1 result only, never from a registered connector or a base table
        if (Autheris.Application.Products.ProductSource.IsProductSource(metadata.Identifier.Domain) ||
            Autheris.Application.Products.ProductSource.IsProductSource(metadata.Table.SourceName))
        {
            return Autheris.Application.Products.ProductConnector.TryCreate(metadata, _productRouter, _productCache, _productReadAudit);
        }

        if (metadata.Table.DataSourceType == DataSourceType.Sql)
        {
            if (_connectorRegistry.TryGetConnectorForTable(metadata.Identifier, out var sqlConn) && sqlConn != null)
            {
                return sqlConn;
            }
            return null;
        }

        if (metadata.Table.DataSourceType == DataSourceType.HttpPlugin)
        {
            // #1930: a plugin table is read through the plugin executor only (never a registered or SQL connector).
            var pluginExec = _executors?.FirstOrDefault(e => e.SupportedType == DataSourceType.HttpPlugin);
            return pluginExec is null ? null : new LegacyDataSourceExecutorAdapter(pluginExec, "http-plugin-adapter", _metadataRepository);
        }

        if (metadata.Table.DataSourceType == DataSourceType.HttpDeclarative)
        {
            // Do not fall back to default-sql or sql!
            if (_connectorRegistry.TryGetConnectorForTable(metadata.Identifier, out var conn) && conn != null)
            {
                if (!string.Equals(conn.ConnectorId, "default-sql", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(conn.ConnectorId, "sql", StringComparison.OrdinalIgnoreCase))
                {
                    return conn;
                }
            }

            // If an IDataSourceExecutor exists for HttpDeclarative, adapt it
            if (_executors != null)
            {
                var httpExec = _executors.FirstOrDefault(e => e.SupportedType == DataSourceType.HttpDeclarative);
                if (httpExec != null)
                {
                    return new LegacyDataSourceExecutorAdapter(httpExec, "http-declarative-adapter", _metadataRepository);
                }
            }

            return null;
        }

        return null;
    }

    private static void ValidateRequiredHttpOperationArguments(StagingTableRequest req, HttpEndpointDescriptor desc)
    {
        if (req.HttpOperationArguments is { Count: > 0 })
        {
            foreach (var (name, value) in req.HttpOperationArguments)
            {
                foreach (var item in ArgumentValues(value))
                {
                    DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(
                        desc,
                        name,
                        DeclarativeHttpDataSourceExecutor.FormatArgumentValue(item));
                }
            }
        }

        if (req.VirtualFilterPlan is { SkipUpstream: true })
        {
            return;
        }

        bool IsSatisfied(string paramName, bool isPath)
        {
            if (req.HttpOperationArguments is { Count: > 0 })
            {
                foreach (var (argKey, argVal) in req.HttpOperationArguments)
                {
                    if (string.Equals(argKey, paramName, StringComparison.OrdinalIgnoreCase))
                    {
                        foreach (var item in ArgumentValues(argVal))
                        {
                            if (!string.IsNullOrWhiteSpace(DeclarativeHttpDataSourceExecutor.FormatArgumentValue(item)))
                            {
                                return true;
                            }
                        }
                    }
                }
            }

            // #1924: the dynamic key-set plan binds the join keys of the driving table to this argument (refused bindings fail at staging).
            if (req.KeySetPlan is { BindsHttpArgument: true } keySetPlan &&
                string.Equals(keySetPlan.DrivenKeyColumn, paramName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (isPath && req.VirtualFilterPlan?.PathLookup is { } pathLookup &&
                string.Equals(pathLookup.Argument, paramName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (isPath && desc.BatchType == HttpBatchType.ParallelSingleRequests &&
                string.Equals(desc.PrimaryKeyField ?? "id", paramName, StringComparison.OrdinalIgnoreCase) &&
                req.VirtualFilterPlan?.PushdownArguments is { Count: > 0 })
            {
                return true;
            }

            return false;
        }

        foreach (var placeholder in HttpEndpointParameterRules.ExtractPathPlaceholders(desc.PathTemplate))
        {
            if (!IsSatisfied(placeholder, isPath: true))
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required path argument '{placeholder}' for HTTP table '{req.Metadata.Identifier}' is missing.");
            }
        }

        foreach (var param in HttpEndpointParameterRules.ResolveEffectiveParameters(desc))
        {
            if (param.Required && !IsSatisfied(param.Name, param.Location == HttpParameterLocation.Path))
            {
                throw new HttpRequiredArgumentMissingException(
                    $"Required {(param.Location == HttpParameterLocation.Path ? "path" : "query")} argument '{param.Name}' for HTTP table '{req.Metadata.Identifier}' is missing.");
            }
        }
    }

    /// <summary>The values of an operation argument: the items of a repeated (list) argument, or the scalar itself; nulls are skipped.</summary>
    private static IEnumerable<object> ArgumentValues(object? value)
    {
        if (value is null)
        {
            yield break;
        }

        if (value is System.Collections.IEnumerable list && value is not string)
        {
            foreach (var item in list)
            {
                if (item is not null)
                {
                    yield return item;
                }
            }

            yield break;
        }

        yield return value;
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> EnrichOmittedHttpOperationColumns(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        IReadOnlyDictionary<string, object?> operationArguments,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        var clearArgColumns = new List<(string ColumnName, object? Value)>();
        foreach (var (argName, argVal) in operationArguments)
        {
            // A repeated (list) argument does not say which value a row belongs to, so it never fills a column.
            if (argVal is null || (argVal is System.Collections.IEnumerable && argVal is not string))
            {
                continue;
            }

            var col = metadata.GetColumn(argName);
            if (col != null && decision.GetEffectiveColumnAccess(col.ColumnName, metadata) == ColumnAccessLevel.Clear)
            {
                clearArgColumns.Add((col.ColumnName, argVal));
            }
        }

        if (clearArgColumns.Count == 0)
        {
            return rows;
        }

        var result = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            Dictionary<string, object?>? copy = null;
            foreach (var (colName, value) in clearArgColumns)
            {
                bool exists = row.ContainsKey(colName) ||
                              row.Keys.Any(k => string.Equals(k, colName, StringComparison.OrdinalIgnoreCase));
                if (!exists)
                {
                    copy ??= new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase);
                    copy[colName] = value;
                }
            }

            result.Add(copy ?? row);
        }

        return result;
    }
}
