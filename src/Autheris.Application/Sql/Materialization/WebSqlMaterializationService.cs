namespace Autheris.Application.Sql.Materialization;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Governed WebSQL result materialization in DuckDB (#1172): executes a governed statement once against
/// an opted-in source, stores the caller-isolated result in a node-local LRU store with
/// idle + absolute TTL and live epoch invalidation, and serves interactive filter/sort/group/page
/// follow-up queries in-process via <see cref="IDuckDbOlapEngine"/>.
/// </summary>
public sealed class WebSqlMaterializationService : IWebSqlMaterializationService
{
    public static readonly TimeSpan DefaultIdleTtl = TimeSpan.FromMinutes(15);

    private readonly IGovernedSqlExecutionService _sqlService;
    private readonly IDuckDbOlapEngine _duckDbEngine;
    private readonly WebSqlMaterializationStore _store;
    private readonly WebSqlMaterializationHandleCodec _handleCodec;
    private readonly IAuditWriter _auditWriter;
    private readonly IOptions<GatewayOptions> _options;
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard;
    private readonly IServiceProvider _services;
    private readonly GovernanceEpochProvider? _governanceEpochs;
    private readonly IEpochValidationService? _tableEpochs;
    private readonly TimeProvider _time;
    private readonly string _nodeId;

    public WebSqlMaterializationService(
        IGovernedSqlExecutionService sqlService,
        IDuckDbOlapEngine duckDbEngine,
        WebSqlMaterializationStore store,
        WebSqlMaterializationHandleCodec handleCodec,
        IAuditWriter auditWriter,
        IOptions<GatewayOptions> options,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard scopeGuard,
        IServiceProvider services,
        GovernanceEpochProvider? governanceEpochs = null,
        IEpochValidationService? tableEpochs = null,
        TimeProvider? timeProvider = null,
        string? nodeId = null)
    {
        _sqlService = sqlService ?? throw new ArgumentNullException(nameof(sqlService));
        _duckDbEngine = duckDbEngine ?? throw new ArgumentNullException(nameof(duckDbEngine));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _handleCodec = handleCodec ?? throw new ArgumentNullException(nameof(handleCodec));
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _scopeGuard = scopeGuard ?? throw new ArgumentNullException(nameof(scopeGuard));
        _services = services ?? throw new ArgumentNullException(nameof(services));
        _governanceEpochs = governanceEpochs;
        _tableEpochs = tableEpochs;
        _time = timeProvider ?? TimeProvider.System;
        _nodeId = string.IsNullOrWhiteSpace(nodeId) ? Environment.MachineName : nodeId;
    }

    public async Task<WebSqlMaterializationCreated> MaterializeAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);

        var opts = _options.Value;
        var webSql = opts.WebSql ?? new WebSqlOptions();
        if (!webSql.Enabled)
        {
            throw new WebSqlPolicyException("WebSQL is disabled.", TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.EndpointDisabled);
        }

        var userSid = user.GetUserSid()?.Value;
        var principalKey = GovernancePolicyFactory.ComputePrincipalCacheKey(user);
        if (string.IsNullOrWhiteSpace(userSid) || string.IsNullOrEmpty(principalKey))
        {
            throw new WebSqlPolicyException("Caller identity cannot be bound for result materialization.");
        }

        var (dataSourceName, connOpts) = ResolveSource(request, opts, webSql);
        var cross = webSql.CrossSource ?? new CrossSourceOptions();
        int maxRows = Math.Clamp(cross.MaxStagedRowsPerTable > 0 ? cross.MaxStagedRowsPerTable : 50_000, 1, 500_000);
        long maxBytesPerCopy = Math.Max(1024 * 1024, cross.MaxStagedBytesPerTable > 0 ? cross.MaxStagedBytesPerTable : 32L * 1024 * 1024);
        long maxTotalBytes = Math.Max(maxBytesPerCopy, (long)webSql.ResultCacheMaxMegabytes * 1024L * 1024L);
        int maxCopiesPerUser = Math.Clamp(webSql.ResultCacheMaxEntriesPerUser > 0 ? webSql.ResultCacheMaxEntriesPerUser : 100, 1, 1000);

        IReadOnlyList<TableIdentifier>? accessedTables = null;
        ResultCacheEpochSnapshot? epochSnapshot = null;
        IReadOnlyList<SqlResultColumn> columnDescriptions = Array.Empty<SqlResultColumn>();
        var keptRows = new List<IReadOnlyDictionary<string, object?>>();
        long estimatedBytes = 0;
        bool truncated = false;

        var execRequest = request with
        {
            DataSourceName = dataSourceName,
            ReadOnlyRequired = true,
            RowLimit = new SqlRowLimit(maxRows, maxRows),
            OnDatasetFacts = facts =>
            {
                accessedTables = facts.Select(static f => f.Table).Distinct().ToList();
                request.OnDatasetFacts?.Invoke(facts);
            }
        };

        var binding = WebSqlStatementBinding.For(user);
        await binding.BeginAsync(_services, ct).ConfigureAwait(false);
        TablePolicySnapshots.Collect(binding);
        await _sqlService.ExecuteGovernedQueryAsync(
            execRequest,
            user,
            async (reader, info, token) =>
            {
                // Validate governed source allowlist and capture authoritative epoch before streaming any rows.
                epochSnapshot = await ValidateSourcesAndCaptureEpochAsync(accessedTables, connOpts, token).ConfigureAwait(false);

                columnDescriptions = info.Columns.Count > 0 ? info.Columns : SqlResultColumns.Describe(reader);
                var colNames = new string[reader.FieldCount];
                for (int i = 0; i < reader.FieldCount; i++)
                {
                    colNames[i] = i < columnDescriptions.Count
                        ? columnDescriptions[i].Name
                        : reader.GetName(i);
                }

                while (await reader.ReadAsync(token).ConfigureAwait(false))
                {
                    if (keptRows.Count >= maxRows)
                    {
                        truncated = true;
                        break;
                    }

                    var row = new Dictionary<string, object?>(reader.FieldCount, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < reader.FieldCount; i++)
                    {
                        row[colNames[i]] = await reader.IsDBNullAsync(i, token).ConfigureAwait(false)
                            ? null
                            : reader.GetValue(i);
                    }

                    long rowBytes = EstimateRowBytes(row);
                    if (keptRows.Count > 0 && estimatedBytes + rowBytes > maxBytesPerCopy)
                    {
                        truncated = true;
                        break;
                    }

                    keptRows.Add(row);
                    estimatedBytes += rowBytes;
                }

                if (reader is IRowLimitProbe { HasMoreRows: true })
                {
                    truncated = true;
                }
            },
            ct).ConfigureAwait(false);

        epochSnapshot ??= await ValidateSourcesAndCaptureEpochAsync(accessedTables, connOpts, ct).ConfigureAwait(false);

        binding.SetReferenced([.. accessedTables!.Select(static t => new TrinoSqlEngine.Analysis.TableAccessTarget(t.Domain, t.Schema, t.TableName, null, t.ToString()))]);
        var columns = BuildColumnInfos(columnDescriptions);
        var stagingMeta = BuildStagingMetadata(columns);
        var now = _time.GetUtcNow();
        int clampedTtlSeconds = Math.Clamp(connOpts.ResultCacheTtlSeconds, 1, WebSqlOptions.ResultCacheHardMaxTtlSeconds);
        var absoluteTtl = TimeSpan.FromSeconds(clampedTtlSeconds);
        var idleTtl = DefaultIdleTtl < absoluteTtl ? DefaultIdleTtl : absoluteTtl;

        var materializationId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var digest = ComputeSha256Hex(request.Sql);

        var entry = new WebSqlMaterializedEntry
        {
            MaterializationId = materializationId,
            UserSid = userSid,
            PrincipalCacheKey = principalKey,
            SourceStatementDigest = digest,
            DataSourceName = dataSourceName,
            AccessedTables = accessedTables!,
            EpochSnapshot = epochSnapshot,
            Binding = binding,
            Columns = columns,
            Rows = keptRows,
            StagingMetadata = stagingMeta,
            EstimatedBytes = Math.Max(64, estimatedBytes),
            Truncated = truncated,
            CreatedAt = now,
            AbsoluteExpiresAt = now + absoluteTtl,
            IdleTtl = idleTtl,
            LastAccessedAt = now
        };

        _store.Put(entry, maxCopiesPerUser, maxTotalBytes);

        var handle = _handleCodec.Encode(materializationId, entry.AbsoluteExpiresAt, userSid);
        await AuditEventAsync(
            AuditEventTypes.WebSqlQuery,
            userSid,
            outcome: "SUCCESS",
            metadata: new Dictionary<string, object?>
            {
                ["operation"] = "materialize",
                ["materialization_id"] = materializationId,
                ["source_statement_digest"] = digest,
                ["row_count"] = keptRows.Count,
                ["truncated"] = truncated
            },
            ct).ConfigureAwait(false);

        return new WebSqlMaterializationCreated(
            Handle: handle,
            ExpiresAt: entry.EffectiveExpiresAt,
            RowCount: keptRows.Count,
            Truncated: truncated,
            NodeId: _nodeId,
            Columns: columns);
    }

    /// <summary>The source of the statement, when it permits copies of results.</summary>
    private static (string Name, DataSourceConnectionOptions Options) ResolveSource(GovernedSqlQueryRequest request, GatewayOptions opts, WebSqlOptions webSql)
    {
        var dataSourceName = string.IsNullOrWhiteSpace(request.DataSourceName)
            ? webSql.DefaultDataSourceName
            : request.DataSourceName;
        if (string.IsNullOrWhiteSpace(dataSourceName) ||
            opts.DataSources?.Connections is null ||
            !opts.DataSources.Connections.TryGetValue(dataSourceName, out var connOpts))
        {
            throw new WebSqlPolicyException("The requested data source is not enabled for result materialization.");
        }

        if (webSql.ResultCacheMaxMegabytes <= 0 || connOpts.ResultCacheTtlSeconds <= 0)
        {
            throw new WebSqlPolicyException("Result materialization is not enabled for this data source.");
        }

        if (connOpts.EnforcementMode != EnforcementMode.AutherisEnforced)
        {
            throw new WebSqlPolicyException("Result materialization is not permitted for delegated-enforcement data sources.");
        }

        if (connOpts.Databricks?.Auth.Mode == DatabricksAuthMode.OAuthObo)
        {
            throw new WebSqlPolicyException("Result materialization is not permitted for per-user credential data sources.");
        }

        return (dataSourceName, connOpts);
    }

    public async Task<WebSqlMaterializationStatus> GetStatusAsync(
        string handle,
        ClaimsPrincipal user,
        CancellationToken ct = default)
    {
        var entry = await ValidateAndResolveAsync(handle, user, "status", ct).ConfigureAwait(false);
        return new WebSqlMaterializationStatus(
            ExpiresAt: entry.EffectiveExpiresAt,
            RowCount: entry.Rows.Count,
            Truncated: entry.Truncated,
            NodeId: _nodeId);
    }

    public async Task<WebSqlMaterializationQueryResult> ExecuteFollowUpAsync(
        string rewrittenDuckDbSql,
        string handle,
        ClaimsPrincipal user,
        int? limit = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rewrittenDuckDbSql);

        var entry = await ValidateAndResolveAsync(handle, user, "follow_up", ct).ConfigureAwait(false);
        var userSid = user.GetUserSid()?.Value ?? "unknown";

        var webSql = _options.Value.WebSql ?? new WebSqlOptions();
        int maxRows = (int)Math.Clamp(webSql.MaxAllowedRows > 0 ? webSql.MaxAllowedRows : 10_000L, 1L, 100_000L);
        int effectiveLimit = limit is > 0 ? Math.Min(limit.Value, maxRows) : maxRows;

        var tableId = new TableIdentifier("materialized", "main", WebSqlMaterializationSqlRewriter.InternalTableName);
        var source = new OlapTableSource(
            Table: tableId,
            GovernedRows: entry.Rows,
            Metadata: entry.StagingMetadata,
            StagingTableName: WebSqlMaterializationSqlRewriter.InternalTableName);

        // the follow-up is a query like any other: it runs inside the caller's scope limits (concurrency, duration, rows)
        var olapResult = await _scopeGuard.RunAsync(user, apiKey: null, clientIp: null, async (lease, scopedCt) =>
            await _duckDbEngine.ExecuteOlapQueryAsync(
                new OlapQueryRequest(
                    Sql: rewrittenDuckDbSql,
                    Sources: [source],
                    Limit: lease.ClampRows(effectiveLimit),
                    CrossSource: true),
                scopedCt).ConfigureAwait(false),
            ct).ConfigureAwait(false);

        await AuditEventAsync(
            AuditEventTypes.WebSqlQuery,
            userSid,
            outcome: "SUCCESS",
            metadata: new Dictionary<string, object?>
            {
                ["served_from"] = "materialization",
                ["materialization_id"] = entry.MaterializationId,
                ["source_statement_digest"] = entry.SourceStatementDigest,
                ["row_count"] = olapResult.Rows.Count
            },
            ct).ConfigureAwait(false);

        return new WebSqlMaterializationQueryResult(
            Columns: olapResult.Columns,
            Rows: olapResult.Rows,
            TotalRowCount: olapResult.TotalRowCount,
            ExecutionDuration: olapResult.ExecutionDuration,
            MaterializationId: entry.MaterializationId,
            SourceStatementDigest: entry.SourceStatementDigest,
            ExpiresAt: entry.EffectiveExpiresAt);
    }

    private async Task<ResultCacheEpochSnapshot> ValidateSourcesAndCaptureEpochAsync(
        IReadOnlyList<TableIdentifier>? accessedTables,
        DataSourceConnectionOptions connOpts,
        CancellationToken ct)
    {
        if (accessedTables is null || accessedTables.Count == 0)
        {
            throw new WebSqlPolicyException("Materialization requires at least one governed source table.");
        }

        if (connOpts.ResultCacheTables is { Count: > 0 } allowedTables)
        {
            var allowedSet = new HashSet<string>(allowedTables.Where(static t => !string.IsNullOrWhiteSpace(t)).Select(static t => t.Trim()), StringComparer.OrdinalIgnoreCase);
            foreach (var table in accessedTables)
            {
                if (!allowedSet.Contains(table.ToQualifiedName()))
                {
                    throw new WebSqlPolicyException("One or more referenced tables are not enabled for result materialization.");
                }
            }
        }

        // Fail closed when epoch state is not authoritative.
        var epochSnapshot = await ResultCacheEpochSnapshot.TryCaptureAsync(
            _governanceEpochs, _tableEpochs, accessedTables, ct).ConfigureAwait(false);
        if (epochSnapshot is null)
        {
            throw new WebSqlPolicyException("Result materialization is unavailable because governance epoch state is not authoritative.");
        }

        return epochSnapshot;
    }

    private async Task<WebSqlMaterializedEntry> ValidateAndResolveAsync(
        string handle,
        ClaimsPrincipal user,
        string operation,
        CancellationToken ct)
    {
        var userSid = user.GetUserSid()?.Value;
        var principalKey = GovernancePolicyFactory.ComputePrincipalCacheKey(user);

        if (string.IsNullOrWhiteSpace(userSid) ||
            string.IsNullOrEmpty(principalKey) ||
            !_handleCodec.TryDecode(handle, userSid, out var materializationId, out var handleAbsoluteExpiry))
        {
            await AuditExpiredAsync(userSid ?? "unknown", operation, WebSqlMaterializationExpiredReasons.Unavailable, ct).ConfigureAwait(false);
            throw new WebSqlMaterializationExpiredException(WebSqlMaterializationExpiredReasons.Unavailable);
        }

        if (!_store.TryGet(materializationId, userSid, out var entry, out var expiredReason) || entry is null)
        {
            var reason = expiredReason ?? (_time.GetUtcNow() >= handleAbsoluteExpiry
                ? WebSqlMaterializationExpiredReasons.Ttl
                : WebSqlMaterializationExpiredReasons.Unavailable);
            await AuditExpiredAsync(userSid, operation, reason, ct).ConfigureAwait(false);
            throw new WebSqlMaterializationExpiredException(reason);
        }

        // Governance fingerprint check + live authoritative epoch validation (fail-closed).
        if (!string.Equals(entry.PrincipalCacheKey, principalKey, StringComparison.Ordinal))
        {
            _store.InvalidateForGovernance(materializationId, userSid);
            await AuditExpiredAsync(userSid, operation, WebSqlMaterializationExpiredReasons.GovernanceChanged, ct).ConfigureAwait(false);
            throw new WebSqlMaterializationExpiredException(WebSqlMaterializationExpiredReasons.GovernanceChanged);
        }

        var currentEpoch = await ResultCacheEpochSnapshot.TryCaptureAsync(
            _governanceEpochs, _tableEpochs, entry.AccessedTables, ct).ConfigureAwait(false);
        if (currentEpoch is null ||
            _tableEpochs is null ||
            ResultCacheEpochSnapshot.FindInvalidation(entry.EpochSnapshot, currentEpoch, _tableEpochs, entry.AccessedTables) is not null ||
            entry.Binding is not { } binding || !await binding.HoldsAsync(_services, user, ct).ConfigureAwait(false))
        {
            _store.InvalidateForGovernance(materializationId, userSid);
            await AuditExpiredAsync(userSid, operation, WebSqlMaterializationExpiredReasons.GovernanceChanged, ct).ConfigureAwait(false);
            throw new WebSqlMaterializationExpiredException(WebSqlMaterializationExpiredReasons.GovernanceChanged);
        }

        return entry;
    }

    private Task AuditExpiredAsync(string userSid, string operation, string reason, CancellationToken ct) =>
        AuditEventAsync(
            AuditEventTypes.WebSqlQueryDenied,
            userSid,
            outcome: "DENIED",
            metadata: new Dictionary<string, object?>
            {
                ["served_from"] = "materialization",
                ["operation"] = operation,
                ["error_code"] = WebSqlMaterializationExpiredException.ErrorCode,
                ["reason"] = reason
            },
            ct);

    private Task AuditEventAsync(
        string eventType,
        string userSid,
        string outcome,
        Dictionary<string, object?> metadata,
        CancellationToken ct)
    {
        var entry = new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            OccurredAt = _time.GetUtcNow(),
            ActorSid = new Sid(string.IsNullOrWhiteSpace(userSid) ? "unknown" : userSid),
            EventType = eventType,
            TargetTable = "websql.materialization",
            Decision = string.Equals(outcome, "SUCCESS", StringComparison.OrdinalIgnoreCase) ? "ALLOW" : "DENY",
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(metadata)
        };
        return _auditWriter.RecordAsync(entry, ct);
    }

    private static long EstimateRowBytes(IReadOnlyDictionary<string, object?> row)
    {
        long bytes = 64;
        foreach (var (key, val) in row)
        {
            bytes += 24 + (key.Length * 2);
            bytes += val switch
            {
                null or DBNull => 8,
                string s => 24 + (s.Length * 2L),
                byte[] b => 24 + b.LongLength,
                _ => 16
            };
        }

        return bytes;
    }

    private static IReadOnlyList<MaterializedColumnInfo> BuildColumnInfos(IReadOnlyList<SqlResultColumn> descriptions) =>
        descriptions
            .Select(static d => new MaterializedColumnInfo(d.Name, string.IsNullOrWhiteSpace(d.DataTypeName) ? "varchar" : d.DataTypeName))
            .ToList();

    private static TableMetadata BuildStagingMetadata(IReadOnlyList<MaterializedColumnInfo> columns)
    {
        var id = new TableIdentifier("materialized", "main", WebSqlMaterializationSqlRewriter.InternalTableName);
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                Id = Guid.Empty,
                SourceName = "materialized",
                SchemaName = "main",
                TableName = WebSqlMaterializationSqlRewriter.InternalTableName,
                DisplayName = WebSqlMaterializationSqlRewriter.InternalTableName,
                IsActive = true
            },
            Columns = columns.Select(static c => new TableColumn { ColumnName = c.Name, DataType = c.DataType }).ToList()
        };
    }

    private static string ComputeSha256Hex(string text)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexStringLower(hash);
    }
}
