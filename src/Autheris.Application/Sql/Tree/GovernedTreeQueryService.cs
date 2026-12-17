using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Tree.Federation;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Sql.Tree;

public interface IGovernedTreeQueryService
{
    /// <summary>
    /// Runs a GraphQL selection tree as one governed statement and returns the JSON array of root rows.
    /// The caller owns (disposes) the document.
    /// </summary>
    Task<JsonDocument> ExecuteAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        string operationId,
        CancellationToken ct = default);

    /// <summary>
    /// Runs a GraphQL selection tree and notifies an optional observer about statement/relation execution metrics.
    /// </summary>
    Task<JsonDocument> ExecuteAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        string operationId,
        ITreeExecutionObserver? observer,
        CancellationToken ct = default) => ExecuteAsync(principal, root, requestHeaders, operationId, ct);

    /// <summary>
    /// Counts the root rows the caller may read under the row policy and <c>root.Where</c>; relations, order and paging are
    /// ignored. Uses the access decision memoized by a preceding <see cref="ExecuteAsync(ClaimsPrincipal?, TreeQueryNode, IReadOnlyDictionary{string, string[]}?, string, CancellationToken)"/>
    /// of the same operation and never resolves a new one: without it the call is refused.
    /// </summary>
    Task<long> CountAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        string operationId,
        CancellationToken ct = default);

    /// <summary>
    /// Lists the columns of <paramref name="root"/> that are masked for the caller, using the access decisions memoized
    /// by a preceding <see cref="ExecuteAsync"/> of the same operation. Empty when nothing is masked or no decision exists.
    /// </summary>
    IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId);

    /// <summary>Access facts of every table read by <paramref name="root"/>, from the memo of a preceding execute; empty when unavailable.</summary>
    IReadOnlyList<DatasetAccessFacts> GetDatasetFacts(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => [];

    /// <summary>
    /// Cleans up any cached table access decisions, locks, and audit tracking for the given GraphQL operation.
    /// </summary>
    void ClearOperation(string operationId);
}

/// <summary>
/// G2/G3/G5: governed execution of a GraphQL selection tree.
/// <list type="bullet">
/// <item>Access per table is resolved once per operation through <see cref="ITableAccessResolver"/>,
/// the same decision path as OData and the table root field; one audit entry per table and operation.</item>
/// <item>All tables must live in one SQL data source whose provider matches the catalog dialect (D-1).</item>
/// <item>The tree runs as ONE statement (<see cref="TreeSqlCompiler"/>); the database builds the JSON, the gateway reads
/// one text value with a size limit, parses it once and only rewrites HMAC columns.</item>
/// </list>
/// </summary>
public sealed partial class GovernedTreeQueryService : IGovernedTreeQueryService, IDisposable
{
    private sealed class OperationMemo : IDisposable
    {
        public System.Collections.Concurrent.ConcurrentDictionary<(TableIdentifier Table, string UserSid), ResolvedTableAccess> AccessByTable { get; } = new();
        public System.Collections.Concurrent.ConcurrentDictionary<(TableIdentifier Table, string UserSid, bool Allowed), byte> Audited { get; } = new();
        public System.Collections.Concurrent.ConcurrentDictionary<string, OperationReadSlots> ReadSlots { get; } = new(StringComparer.Ordinal);
        public SemaphoreSlim Lock { get; } = new(1, 1);
        public DateTime CreatedAtUtc { get; } = DateTime.UtcNow;

        public void Dispose()
        {
            foreach (var slots in ReadSlots.Values)
            {
                slots.Dispose();
            }

            Lock.Dispose();
        }
    }

    public void Dispose()
    {
        foreach (var memo in _memos.Values)
        {
            memo.Dispose();
        }
        _memos.Clear();
    }

    private readonly ITableAccessResolver _accessResolver;
    private readonly ISqlConnectionFactory _connectionFactory;
    private readonly IAuditLogRepository _auditLog;
    private readonly Autheris.Application.Audit.IAuditWriter _auditWriter;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly GatewayOptions _options;
    private readonly ITableReadConcurrencyGate? _concurrencyGate;
    private readonly ILogger<GovernedTreeQueryService>? _logger;
    private readonly IDbSessionContextInitializer _sessionInitializer;
    private readonly ICrossSourceRelationResolver? _crossSourceResolver;
    private readonly ITableRelationRepository? _relationRepository;
    private readonly Autheris.Application.Usage.IUsageRecorder? _usageRecorder;
    private readonly TreeSecuredSourceBuilder? _securedSourceBuilder;
    private readonly IGatewayExecutionService? _executionService;
    private readonly Autheris.Application.DataSources.IDataSourceOptionsResolver? _dataSourceProfiles;
    private readonly Autheris.Application.Sql.Services.CompiledSqlAuditDigester _auditDigester;

    // G3, G4, G7, D7 & R-GQL-3: memo and audit are scoped per operationId and user to isolate operations and prevent cross-principal leak.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, OperationMemo> _memos = new();

    private const int ThrottledRetryAfterSeconds = 2;

    public GovernedTreeQueryService(
        ITableAccessResolver accessResolver,
        ISqlConnectionFactory connectionFactory,
        IAuditLogRepository auditLog,
        IColumnMaskingProvider maskingProvider,
        IOptions<GatewayOptions> options,
        ITableReadConcurrencyGate? concurrencyGate = null,
        ILogger<GovernedTreeQueryService>? logger = null,
        IDbSessionContextInitializer? sessionInitializer = null,
        Autheris.Application.Audit.IAuditWriter? auditWriter = null,
        ICrossSourceRelationResolver? crossSourceResolver = null,
        ITableRelationRepository? relationRepository = null,
        Autheris.Application.Usage.IUsageRecorder? usageRecorder = null,
        TreeSecuredSourceBuilder? securedSourceBuilder = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        IGatewayExecutionService? executionService = null,
        IGovernedSqlExecutionService? governedSqlExecution = null,
        IGovernedTableReadPlanner? readPlanner = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? dataSourceProfiles = null,
        Autheris.Application.Sql.Services.CompiledSqlAuditDigester? auditDigester = null) {
        _dataSourceProfiles = dataSourceProfiles;
        _productReader = governedSqlExecution is not null && readPlanner is not null
            ? new GovernedTreeProductReader(governedSqlExecution, readPlanner)
            : null;
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _executionService = executionService;
        _securedSourceBuilder = securedSourceBuilder;
        _accessResolver = accessResolver ?? throw new ArgumentNullException(nameof(accessResolver));
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        _auditLog = auditLog ?? throw new ArgumentNullException(nameof(auditLog));
        _auditWriter = auditWriter ?? new Autheris.Application.Audit.AuditWriter(_auditLog, Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Application.Audit.AuditWriter>.Instance);
        _maskingProvider = maskingProvider ?? throw new ArgumentNullException(nameof(maskingProvider));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _auditDigester = auditDigester ?? new Autheris.Application.Sql.Services.CompiledSqlAuditDigester(options);
        _concurrencyGate = concurrencyGate;
        _logger = logger;
        _sessionInitializer = sessionInitializer ?? new DbSessionContextInitializer();
        _crossSourceResolver = crossSourceResolver;
        _relationRepository = relationRepository;
        _usageRecorder = usageRecorder;
    }

    public IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId)
    {
        ArgumentNullException.ThrowIfNull(root);
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return [];
        }
        var userSid = principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = "anonymous";
        }

        if (!_memos.TryGetValue($"{operationId}|{userSid}", out var memo))
        {
            return [];
        }

        var columnsByTable = new Dictionary<TableIdentifier, List<string>>();
        CollectColumns(root, columnsByTable);

        var treeAccess = new Dictionary<TableIdentifier, TreeTableAccess>();
        foreach (var table in columnsByTable.Keys)
        {
            if (!memo.AccessByTable.TryGetValue((table, userSid), out var access) || !access.Decision.IsAllowed)
            {
                return [];
            }
            treeAccess[table] = new TreeTableAccess(access.Metadata, access.Decision);
        }

        return TreeSqlCompiler.CollectMaskedColumns(root, treeAccess, _options.IsColumnMaskingDisabled);
    }

    public void ClearOperation(string operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return;
        }

        var prefix = operationId + "|";
        foreach (var key in _memos.Keys)
        {
            if (string.Equals(key, operationId, StringComparison.Ordinal) ||
                key.StartsWith(prefix, StringComparison.Ordinal))
            {
                if (_memos.TryRemove(key, out var memo))
                {
                    memo.Dispose();
                }
            }
        }
    }

    private void EvictStaleMemosIfNecessary()
    {
        if (_memos.Count <= 50)
        {
            return;
        }

        var threshold = DateTime.UtcNow.AddMinutes(-5);
        foreach (var kvp in _memos)
        {
            if (kvp.Value.CreatedAtUtc < threshold && _memos.TryRemove(kvp.Key, out var stale))
            {
                stale.Dispose();
            }
        }

        // Hard capacity cap to defend against exhaustion attacks
        if (_memos.Count > 200)
        {
            var oldestKeys = _memos
                .OrderBy(kvp => kvp.Value.CreatedAtUtc)
                .Take(_memos.Count - 200)
                .Select(kvp => kvp.Key)
                .ToList();

            foreach (var key in oldestKeys)
            {
                if (_memos.TryRemove(key, out var oldest))
                {
                    oldest.Dispose();
                }
            }
        }
    }

    private async Task<JsonDocument> ExecuteScopedAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        string operationId,
        ITreeExecutionObserver? observer,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);

        EvictStaleMemosIfNecessary();
        var userSid = principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = "anonymous";
        }

        var memoKey = $"{operationId}|{userSid}";
        var memo = _memos.GetOrAdd(memoKey, _ => new OperationMemo());

        var maxRows = _options.GraphQL?.MaxResponseRows > 0 ? _options.GraphQL.MaxResponseRows : 1000;
        if (root.Limit > maxRows)
        {
            throw new GatewayInvalidQueryException($"The page size must not exceed {maxRows}.", "INVALID_QUERY_OPTION");
        }

        var maxOffset = _options.GraphQL?.MaxAllowedOffset >= 0 ? _options.GraphQL.MaxAllowedOffset : 10000;
        if (root.Offset < 0)
        {
            throw new GatewayInvalidQueryException("The offset cannot be negative.", "INVALID_QUERY_OPTION");
        }
        if (root.Offset > maxOffset)
        {
            throw new GatewayInvalidQueryException($"The offset cannot exceed {maxOffset}.", "INVALID_QUERY_OPTION");
        }

        var maxBudget = _options.GraphQL?.MaxAggregateRowBudget > 0 ? _options.GraphQL.MaxAggregateRowBudget : 50000;
        ValidateTreeBudget(root, maxBudget);

        // 1. Access per table (memoized per operation), denied tables fail before any database access.
        var columnsByTable = new Dictionary<TableIdentifier, List<string>>();
        CollectColumns(root, columnsByTable);

        var resolved = new Dictionary<TableIdentifier, ResolvedTableAccess>();
        foreach (var (table, columns) in columnsByTable)
        {
            var access = await ResolveOnceAsync(memo, principal, table, columns, requestHeaders, ct).ConfigureAwait(false);
            await AuditOnceAsync(memo, access, table, ct).ConfigureAwait(false);
            if (!access.Decision.IsAllowed)
            {
                throw new GatewayForbiddenException("Access denied.");
            }
            resolved[table] = access;
        }

        await EnforceTreeStepUpAsync(principal, userSid, root, resolved, requestHeaders, ct).ConfigureAwait(false);

        // 2. One SQL data source, provider dialect == catalog dialect. The source-name rule is shared with the schema
        //    (RelationExecutability.IsSameExecutionSource); the type and dialect checks stay separate here so that each
        //    failure keeps its own exception and message. Together they are never more permissive than the schema predicate.
        var rootAccess = resolved[root.Table];
        if (IsProductTree(resolved))
        {
            return await ExecuteProductRootAsync(principal, root, rootAccess, memo, observer, ct).ConfigureAwait(false);
        }

        if (rootAccess.Metadata.DataSourceType == DataSourceType.HttpDeclarative)
        {
            return await ExecuteHttpRootAsync(principal, root, rootAccess, resolved, requestHeaders, memo, maxRows, observer, ct).ConfigureAwait(false);
        }

        var sourceName = rootAccess.Metadata.Table.SourceName;

        // Partition root relations into single-source vs cross-source
        var sameSourceRelations = new List<TreeRelationNode>();
        var crossSourceRelations = new List<TreeRelationNode>();

        foreach (var rel in root.Relations)
        {
            var childAccess = resolved[rel.Child.Table];
            if (RelationExecutability.HasSameSourceName(rootAccess.Metadata, childAccess.Metadata))
            {
                sameSourceRelations.Add(rel);
            }
            else
            {
                crossSourceRelations.Add(rel);
            }
        }

        await ValidateCrossSourceRelationsAsync(root, rootAccess, resolved, crossSourceRelations, ct).ConfigureAwait(false);

        // Collect all tables belonging to the primary single-source query
        var sameSourceTables = new HashSet<TableIdentifier> { root.Table };
        void CollectSameSourceTables(TreeRelationNode rel)
        {
            sameSourceTables.Add(rel.Child.Table);
            foreach (var r in rel.Child.Relations)
            {
                CollectSameSourceTables(r);
            }
        }
        foreach (var rel in sameSourceRelations)
        {
            CollectSameSourceTables(rel);
        }

        // Validate that all tables in the primary query belong to the same SQL data source
        foreach (var tableId in sameSourceTables)
        {
            var access = resolved[tableId];
            if (access.Metadata.DataSourceType != DataSourceType.Sql)
            {
                throw new GatewayInvalidQueryException($"The table '{access.Metadata.Identifier}' is not a SQL table and cannot be queried with relations.");
            }
            if (!RelationExecutability.HasSameSourceName(rootAccess.Metadata, access.Metadata))
            {
                throw new GatewayInvalidQueryException("Relations across data sources are not supported in one query.");
            }
        }

        var connections = _options.DataSources?.Connections;
        if (connections == null || !connections.TryGetValue(sourceName, out var connOptions) || !HasUsableConnection(connOptions))
        {
            // #341: a catalog entry whose data source has no connection (unbacked entry, governance system table) cannot be queried. It
            // answers like a denied table, after the access decision, and the cause stays in the server log only.
            _logger?.LogWarning("GovernedTreeQueryService: the data source '{SourceName}' has no database connection; the request is refused.", sourceName);
            throw new GatewayForbiddenException("Access denied.");
        }

        var provider = connOptions.Provider;
        if (!DataSourceProvider.TryResolveDialect(provider, out var dialect))
        {
            throw new InvalidOperationException($"The provider '{provider}' of data source '{sourceName}' is not supported.");
        }
        foreach (var tableId in sameSourceTables)
        {
            var access = resolved[tableId];
            if (access.Metadata.Dialect != dialect)
            {
                throw new InvalidOperationException($"Catalog dialect '{access.Metadata.Dialect}' of '{access.Metadata.Identifier}' does not match the provider '{provider}' of data source '{sourceName}'.");
            }
        }

        // 3. Compile primary query (stripping cross-source relations, appending join keys to parent Columns)
        var primaryColumns = new List<string>(root.Columns);
        foreach (var cr in crossSourceRelations)
        {
            foreach (var pCol in cr.ParentColumns)
            {
                if (!primaryColumns.Contains(pCol, StringComparer.OrdinalIgnoreCase))
                {
                    primaryColumns.Add(pCol);
                }
            }
        }

        var primaryRootNode = root with
        {
            Columns = primaryColumns,
            Relations = sameSourceRelations
        };

        var treeAccess = new Dictionary<TableIdentifier, TreeTableAccess>();
        foreach (var tableId in sameSourceTables)
        {
            var access = resolved[tableId];
            treeAccess[tableId] = new TreeTableAccess(access.Metadata, access.Decision);
        }

        // Policy-independent client errors (required filter columns, invalid filters) are reported with their stable code before any
        // row-policy support check, and without touching the policy (SQLA-06 follow-up ordering).
        TreeSqlCompiler.Validate(primaryRootNode, treeAccess, dialect, _options.IsColumnMaskingDisabled);

        foreach (var tableId in sameSourceTables)
        {
            var access = resolved[tableId];
            if (TreeSqlCompiler.RowPolicyRequiresEnginePipeline(access.Decision)
                && access.Decision.RowPolicy is Autheris.Application.Policy.PolicyPredicateRowPolicy
                && _securedSourceBuilder is not null)
            {

                var securedSource = await _securedSourceBuilder.BuildAsync(access, sourceName, dialect, ct).ConfigureAwait(false);
                treeAccess[tableId] = treeAccess[tableId] with { SecuredSource = securedSource };
            }
        }

        var compiled = TreeSqlCompiler.Compile(primaryRootNode, treeAccess, dialect, _options.IsColumnMaskingDisabled);

        // 4. Bounded concurrency per user and root table, then one round trip.
        await AuditStatementAsync(compiled, dialect, rootAccess, sameSourceTables, "tree", ct).ConfigureAwait(false);
        using var lease = await AcquireReadSlotAsync(memo, rootAccess, ct).ConfigureAwait(false);
        var stmtSw = System.Diagnostics.Stopwatch.StartNew();
        var statsBox = new UsageStatsBox();
        var json = await RunAsync(compiled, connOptions, dialect, sourceName, rootAccess.UserSid.Value, purpose: null, ct, statsBox).ConfigureAwait(false);
        stmtSw.Stop();
        long measuredRows = 0;
        try
        {
            using var tempDoc = JsonDocument.Parse(json);
            measuredRows = tempDoc.RootElement.ValueKind == JsonValueKind.Array ? tempDoc.RootElement.GetArrayLength() : 1;
        }
        catch
        {
            measuredRows = 1;
        }
        RecordTreeUsage(rootAccess, Autheris.Application.Usage.UsageOutcome.Allow, measuredRows, true, statsBox.Value);

        var crossListExecs = new List<CrossSourceListExecution>();

        // Fast path: no cross-source relations and no HMAC columns
        if (crossSourceRelations.Count == 0 && compiled.HmacColumns.Count == 0)
        {
            observer?.OnReport(new TreeExecutionReport(stmtSw.Elapsed, (int)Math.Min(measuredRows, int.MaxValue), compiled.Lists, crossListExecs));
            return JsonDocument.Parse(json);
        }

        // Parse JSON for HMAC pseudonymization or cross-source merging
        var node = JsonNode.Parse(json) ?? new JsonArray();
        foreach (var hmac in compiled.HmacColumns)
        {
            var rule = Autheris.Application.Services.GatewayExecutionService.WithEffectiveHmacKeyId(hmac.Rule, _options.DataMasking?.HmacKeyId);
            Pseudonymize(node, hmac.Path, 0, hmac.Column, rule);
        }

        if (crossSourceRelations.Count > 0 && node is JsonArray rootArray)
        {
            await ResolveAndStitchCrossSourceRelationsAsync(
                principal, root, rootAccess, resolved, crossSourceRelations, rootArray, maxRows, crossListExecs, ct).ConfigureAwait(false);
        }

        using var stream = new System.IO.MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            node.WriteTo(writer);
        }
        stream.Position = 0;
        observer?.OnReport(new TreeExecutionReport(stmtSw.Elapsed, (int)Math.Min(measuredRows, int.MaxValue), compiled.Lists, crossListExecs));
        return JsonDocument.Parse(stream);
    }

    private static void CollectColumns(TreeQueryNode node, Dictionary<TableIdentifier, List<string>> columnsByTable)
    {
        if (!columnsByTable.TryGetValue(node.Table, out var columns))
        {
            columns = [];
            columnsByTable[node.Table] = columns;
        }
        columns.AddRange(node.Columns.Where(c => !columns.Contains(c, StringComparer.OrdinalIgnoreCase)));
        foreach (var relation in node.Relations)
        {
            CollectColumns(relation.Child, columnsByTable);
        }
    }

    private async Task<ResolvedTableAccess> ResolveOnceAsync(
        OperationMemo memo,
        ClaimsPrincipal? principal,
        TableIdentifier table,
        IReadOnlyList<string> columns,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        CancellationToken ct)
    {
        var userSid = principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = "anonymous";
        }
        var key = (table, userSid);

        if (memo.AccessByTable.TryGetValue(key, out var cached))
        {
            return cached;
        }

        await memo.Lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (memo.AccessByTable.TryGetValue(key, out cached))
            {
                return cached;
            }
            var access = await _accessResolver.ResolveTableAccessAsync(principal, table, columns, requestHeaders, ct).ConfigureAwait(false);
            memo.AccessByTable[key] = access;
            return access;
        }
        finally
        {
            memo.Lock.Release();
        }
    }

    private async Task AuditOnceAsync(OperationMemo memo, ResolvedTableAccess access, TableIdentifier table, CancellationToken ct)
    {
        var userSid = string.IsNullOrWhiteSpace(access.UserSid.Value) ? "anonymous" : access.UserSid.Value;
        var auditKey = (table, userSid, access.Decision.IsAllowed);

        if (!memo.Audited.TryAdd(auditKey, 1))
        {
            return;
        }

        await GovernedQueryStages.RecordTableReadAsync(
            _auditWriter, access.UserSid, table, access.Decision.IsAllowed,
            GovernedQueryStages.DecisionDetails(access.Decision, path: "graphql_tree"), ct,
            usageRecorder: access.Decision.IsAllowed ? null : _usageRecorder,
            dataSource: access.Decision.IsAllowed ? null : access.Metadata.Table.SourceName, grants: access.Decision.Grants).ConfigureAwait(false);
    }

    private async Task<string> RunAsync(
        CompiledTreeQuery compiled,
        DataSourceConnectionOptions connOptions,
        DatabaseDialect dialect,
        string sourceName,
        string? userSid,
        string? purpose,
        CancellationToken callerCt,
        UsageStatsBox? statsBox = null)
    {
        // The same overall statement deadline as GovernedSqlExecutor: it bounds connect, session setup, execution and the read.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        deadline.CancelAfter(ResolveStatementDeadline(sourceName));
        try
        {
            return await RunCoreAsync(compiled, connOptions, dialect, userSid, purpose, statsBox, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (deadline.IsCancellationRequested && !callerCt.IsCancellationRequested)
        {
            throw new TimeoutException("The statement exceeded its overall time limit.", ex);
        }
    }

    private async Task<string> RunCoreAsync(
        CompiledTreeQuery compiled,
        DataSourceConnectionOptions connOptions,
        DatabaseDialect dialect,
        string? userSid,
        string? purpose,
        UsageStatsBox? statsBox,
        CancellationToken ct)
    {
        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(connOptions, ct).ConfigureAwait(false);
        DbTransaction? tx = null;
        bool txCompleted = false;
        try
        {
            tx = await _sessionInitializer.InitializeSessionAsync(
                connection,
                dialect,
                AccessMode.ReadOnly,
                userSid: userSid,
                purpose: purpose,
                requireTransaction: true,
                ct: ct).ConfigureAwait(false);

            await using var command = connection.CreateCommand();
            command.Transaction = tx;
            command.CommandText = compiled.Sql;
            command.CommandTimeout = Math.Max(1, ClampScopeCommandTimeout(connOptions.CommandTimeoutSeconds));
            foreach (var (name, value) in compiled.Parameters)
            {
                var parameter = command.CreateParameter();
                ConfigureCommandParameter(parameter, name, value, dialect);
                command.Parameters.Add(parameter);
            }

            bool allowStatementText = _options.Logging?.AllowStatementText ?? true;
            if (_options.Logging?.LogGeneratedSql == allowStatementText && _logger != null && _logger.IsEnabled(LogLevel.Debug))
            {
                if (SqlTextScrubber.TryScrub(compiled.Sql, dialect, out var scrubbed, out var queryHash))
                {
                    _logger.LogDebug("GovernedTreeQueryService: Generated SQL [{QueryHash}]: {StatementText}", queryHash, scrubbed);
                }
            }

            string json;
            await using (var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess | CommandBehavior.SingleRow, ct).ConfigureAwait(false))
            {
                json = await reader.ReadAsync(ct).ConfigureAwait(false) && !await reader.IsDBNullAsync(0, ct).ConfigureAwait(false)
                    ? await ReadBoundedTextAsync(reader, MaxResponseBytes(), ct).ConfigureAwait(false)
                    : "[]";
            }
            CaptureSourceStats(command, statsBox);

            return json;
        }
        catch (Exception)
        {
            if (tx != null && !txCompleted)
            {
                try
                {
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception rbEx)
                {
                    _logger?.LogWarning(rbEx, "Failed to rollback transaction after error in GovernedTreeQueryService");
                }

                txCompleted = true;
            }
            throw;
        }
        finally
        {
            if (tx != null)
            {
                if (!txCompleted)
                {
                    try
                    {
                        await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception rbEx)
                    {
                        _logger?.LogWarning(rbEx, "Failed to rollback read-only transaction in GovernedTreeQueryService");
                    }

                    txCompleted = true;
                }

                await tx.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private long MaxResponseBytes() =>
        _options.GraphQL?.MaxResponseBytes > 0 ? _options.GraphQL.MaxResponseBytes : 10 * 1024 * 1024;

    /// <summary>O11: reads the JSON text in chunks and stops at the byte limit (UTF-16 estimate, as elsewhere).</summary>
    private static async Task<string> ReadBoundedTextAsync(DbDataReader reader, long maxBytes, CancellationToken ct)
    {
        using var textReader = reader.GetTextReader(0);
        var builder = new StringBuilder();
        var buffer = new char[8192];
        int read;
        while ((read = await textReader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
        {
            builder.Append(buffer, 0, read);
            if (builder.Length * 2L > maxBytes)
            {
                throw new GatewaySecurityException($"Response size exceeds the configured limit of {maxBytes} bytes.", "RESPONSE_TOO_LARGE");
            }
        }
        return builder.ToString();
    }

    private void Pseudonymize(JsonNode? node, IReadOnlyList<string> path, int index, string column, MaskingRule rule)
    {
        switch (node)
        {
            case JsonArray array:
                foreach (var item in array)
                {
                    Pseudonymize(item, path, index, column, rule);
                }
                break;
            case JsonObject obj when index < path.Count:
                Pseudonymize(obj[path[index]], path, index + 1, column, rule);
                break;
            case JsonObject obj:
                if (obj.TryGetPropertyValue(column, out var value) && value != null)
                {
                    // SQL2-12: same canonical input as the REST paths, so a value gets the same pseudonym on every API.
                    var raw = Autheris.Application.Services.MaskingInputCanonicalizer.FromJson(value);
                    var masked = _maskingProvider.MaskValue(column, raw, rule);
                    obj[column] = masked == null ? null : JsonValue.Create(Convert.ToString(masked, System.Globalization.CultureInfo.InvariantCulture));
                }
                break;
        }
    }

    private static void ValidateTreeBudget(TreeQueryNode root, int maxBudget)
    {
        long estimatedRows = EstimateRows(root, 1, isList: true, maxBudget);
        if (estimatedRows > maxBudget)
        {
            throw new GatewayInvalidQueryException($"The query exceeds the aggregate row budget of {maxBudget} across nested relations (estimated worst-case rows: {estimatedRows}).");
        }
    }

    /// <summary>
    /// SQLA-01: worst-case row estimate with saturating arithmetic (an overflow yields <see cref="long.MaxValue"/>, which is always over budget)
    /// that stops descending as soon as the running total exceeds <paramref name="cap"/>. A non-positive limit counts as the maximum page size.
    /// </summary>
    internal static long EstimateRows(TreeQueryNode node, long parentMultiplier, bool isList, long cap)
    {
        long limit = node.Limit < 1 ? TreeSqlCompiler.MaxLimit : node.Limit;
        long currentRows = isList ? SaturatingMultiply(parentMultiplier, limit) : parentMultiplier;
        long total = currentRows;
        foreach (var rel in node.Relations)
        {
            if (total > cap)
            {
                break;
            }

            total = SaturatingAdd(total, EstimateRows(rel.Child, currentRows, rel.IsList, cap));
        }

        return total;
    }

    private static long SaturatingMultiply(long a, long b) =>
        a <= 0 || b <= 0 ? 0 : a > long.MaxValue / b ? long.MaxValue : a * b;

    private static long SaturatingAdd(long a, long b) => a > long.MaxValue - b ? long.MaxValue : a + b;

    /// <summary>
    /// R-GQL-10: Returns parameter values for native provider binding.
    /// </summary>
    internal static object? ToProviderValue(object? value, DatabaseDialect dialect) => value;
}
