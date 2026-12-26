namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>Dynamic key-set reads of a driven table: SQL key-set filters (#124) and HTTP argument binding (#1924).</summary>
public sealed partial class FederatedStagingService
{
    /// <summary>The outcome of a key-set read. Not applied: the table is read the plain way.</summary>
    private sealed record KeySetReadOutcome(
        bool Applied,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows,
        int KeyCount,
        int Requests,
        bool RlsPushedDown,
        bool InDbMaskingExecuted,
        TableMetadata? StagedMetadata = null)
    {
        public static readonly KeySetReadOutcome NotApplied = new(false, Array.Empty<IReadOnlyDictionary<string, object?>>(), 0, 0, false, false);
    }

    private DynamicKeySetOptions KeySetOptions => _gatewayOptions.Value.WebSql?.CrossSource?.DynamicKeySet ?? new DynamicKeySetOptions();

    private static IReadOnlyList<string> ProjectionOf(StagingTableRequest req) =>
        req.Projection.Count > 0 ? req.Projection : req.Metadata.Columns.Select(c => c.ColumnName).ToList();

    private async Task<KeySetReadOutcome> ReadSqlKeySetAsync(
        StagingTableRequest req,
        IAutherisConnector connector,
        IAutherisConnector readConnector,
        Dictionary<string, object?> sessionArgs,
        GovernedRowPolicy rowPolicy,
        Dictionary<string, OlapTableSource> stagedByStagingName,
        Dictionary<string, StagingTableRequest> requestByStagingName,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct)
    {
        if (req.KeySetPlan == null ||
            connector is Autheris.Application.Products.ProductConnector ||
            req.Metadata.Table.DataSourceType != DataSourceType.Sql)
        {
            return KeySetReadOutcome.NotApplied;
        }

        stagedByStagingName.TryGetValue(req.KeySetPlan.DrivingStagingName, out var drivingSource);
        requestByStagingName.TryGetValue(req.KeySetPlan.DrivingStagingName, out var drivingReq);

        var targetSourceName = req.Metadata.Table.SourceName ?? req.Metadata.Identifier.Domain;
        var targetConn = Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions.Value, targetSourceName);

        if (drivingSource == null ||
            drivingReq == null ||
            !KeySetGovernanceGuard.CanApplyKeySetPushdown(
                drivingSource.Metadata,
                drivingReq.Decision,
                req.KeySetPlan.DrivingKeyColumn,
                req.Metadata,
                req.Decision,
                req.KeySetPlan.DrivenKeyColumn,
                targetConn))
        {
            return KeySetReadOutcome.NotApplied;
        }

        IReadOnlyList<object> distinctKeys;
        try
        {
            distinctKeys = KeyBatcher.ExtractDistinctKeys(drivingSource.GovernedRows, req.KeySetPlan.DrivingKeyColumn);
        }
        catch (TrinoSqlEngine.Ast.Emit.SqlNumericNotRepresentableException) when (KeySetGovernanceGuard.ReadSameSource(drivingSource.Metadata, req.Metadata))
        {
            // a key that may be rounded is never sent; inside one source the plain read needs no key
            return KeySetReadOutcome.NotApplied;
        }

        var kind = KeySetTypes.Common(drivingSource.Metadata, req.KeySetPlan.DrivingKeyColumn, req.Metadata, req.KeySetPlan.DrivenKeyColumn);
        if (!KeySetTypes.AreOfKind(kind, distinctKeys))
        {
            return KeySetReadOutcome.NotApplied;
        }

        var keySetOpts = KeySetOptions;
        int batchSize = KeyBatcher.ResolveBatchSize(req.Metadata.Dialect, keySetOpts.MaxKeySetBatchSize);
        int batchCount = distinctKeys.Count == 0 ? 1 : (distinctKeys.Count + batchSize - 1) / batchSize;

        if (!KeyBatcher.IsWithinBounds(distinctKeys.Count, batchCount, keySetOpts.MaxKeySetKeys, keySetOpts.MaxKeySetBatches))
        {
            _logger.LogInformation("Dynamic key-set pushdown bounds exceeded for {Table} (keys: {KeyCount}, batches: {BatchCount}). Falling back to plain staging.",
                req.Metadata.Identifier, distinctKeys.Count, batchCount);
            return KeySetReadOutcome.NotApplied;
        }

        var batches = distinctKeys.Count == 0 ? [Array.Empty<object>()] : KeyBatcher.CreateBatches(distinctKeys, batchSize);
        if (KeyBatcher.ExceedsBatchSize(batches, batchSize) || batches.Count > keySetOpts.MaxKeySetBatches ||
            (batches.Count > 1 && !KeySetTypes.MayBeSplit(kind, req.Metadata.GetColumn(req.KeySetPlan.DrivenKeyColumn))))
        {
            // keys a tolerant collation treats as equal cannot be separated; the plain read is the safe fallback
            return KeySetReadOutcome.NotApplied;
        }

        var combinedRows = new List<IReadOnlyDictionary<string, object?>>();
        int batchesExecuted = 0;
        bool rlsPushedDown = false;
        bool inDbMaskingExecuted = false;

        foreach (var batch in batches)
        {
            var batchFilter = KeySetClauseBuilder.Build(req.KeySetPlan.DrivenKeyColumn, batch, req.PushdownFilter);
            var batchSession = NewSession(req, user, new Dictionary<string, object?>(sessionArgs), budget);
            batchSession.Items[TableQueryItems.Filter] = batchFilter;

            var batchResult = await ReadGovernedAsync(readConnector, batchSession, req.Metadata, rowPolicy, ct).ConfigureAwait(false);

            batchesExecuted++;
            if (batchResult.RlsPushdownExecuted) rlsPushedDown = true;
            if (batchResult.InDbMaskingExecuted) inDbMaskingExecuted = true;

            foreach (var row in batchResult.Rows)
            {
                combinedRows.Add(row);
                EnsureWithinStagedRows(req, combinedRows.Count, budget);
            }
        }

        return new KeySetReadOutcome(true, combinedRows, distinctKeys.Count, batchesExecuted, rlsPushedDown, inDbMaskingExecuted);
    }

    /// <summary>
    /// #1924: binds the governed join keys of the driving table as the operation argument of a declarative HTTP table: one request
    /// per key, or IN-list batches of repeated values. Each request is a governed read (row policy, masks, limits); each
    /// row is then attributed to its requested key, so an upstream that ignores the argument cannot add rows of other keys.
    /// </summary>
    private async Task<KeySetReadOutcome> ReadHttpKeyBindingAsync(
        StagingTableRequest req,
        IAutherisConnector readConnector,
        Dictionary<string, object?> sessionArgs,
        VirtualFilterPathLookup? pathLookup,
        GovernedRowPolicy rowPolicy,
        Dictionary<string, OlapTableSource> stagedByStagingName,
        Dictionary<string, StagingTableRequest> requestByStagingName,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct)
    {
        var plan = req.KeySetPlan!;
        var parameter = HttpKeyBinding.FindParameter(req.Metadata, plan.DrivenKeyColumn);

        // A literal or bound predicate keeps its binding of the argument, and a table under a Virtual Filter keeps the
        // Virtual Filter's own key strategy (path lookup, pushdown or skipped read); an argument neither supplies still fails closed.
        if (parameter is null ||
            readConnector is Autheris.Application.Products.ProductConnector ||
            req.VirtualFilterPlan is not null ||
            sessionArgs.Keys.Any(k => string.Equals(k, parameter.Name, StringComparison.OrdinalIgnoreCase)) ||
            IsBoundByVirtualFilter(pathLookup, parameter.Name))
        {
            return KeySetReadOutcome.NotApplied;
        }

        stagedByStagingName.TryGetValue(plan.DrivingStagingName, out var drivingSource);
        requestByStagingName.TryGetValue(plan.DrivingStagingName, out var drivingReq);
        if (drivingSource == null ||
            drivingReq == null ||
            !KeySetGovernanceGuard.IsHttpKeyBindingClear(drivingSource.Metadata, drivingReq.Decision, plan.DrivingKeyColumn, req.Metadata, req.Decision, parameter.Name))
        {
            // a key the caller does not see in clear is never sent; a required argument then fails before any request.
            _logger.LogWarning("Key binding for HTTP table {Table} refused: the driving key is not available in clear.", req.Metadata.Identifier);
            return RefuseBinding(req, parameter);
        }

        var keys = KeyBatcher.ExtractDistinctKeys(drivingSource.GovernedRows, plan.DrivingKeyColumn);
        var options = KeySetOptions;
        bool batched = HttpKeyBinding.IsBatched(req.Metadata, parameter);
        int batchSize = HttpKeyBinding.BatchSize(options);
        long requests = HttpKeyBinding.RequestCount(keys.Count, batched, batchSize);
        if (!HttpKeyBinding.IsWithinBounds(keys.Count, requests, batched, options))
        {
            // no partial read; a required argument fails closed, an optional one falls back to the plain read.
            _logger.LogWarning("Key binding for HTTP table {Table} exceeds its bounds (keys: {KeyCount}, requests: {Requests}).", req.Metadata.Identifier, keys.Count, requests);
            if (parameter.Required)
            {
                throw new GatewaySecurityException(
                    $"The join on HTTP table '{req.Metadata.Identifier}' needs {keys.Count} keys in {requests} upstream requests, above the configured key-set bounds " +
                    $"(MaxKeySetKeys {options.MaxKeySetKeys}, MaxKeySetBatches {options.MaxKeySetBatches}); restrict the driving table.",
                    "LIMIT_EXCEEDED");
            }

            return KeySetReadOutcome.NotApplied;
        }

        var groups = batched
            ? KeyBatcher.CreateBatches(keys, batchSize)
            : keys.Select(k => (IReadOnlyList<object>)[k]).ToList();
        var reads = await ReadKeyGroupsAsync(req, readConnector, sessionArgs, parameter, batched, groups, rowPolicy, user, budget, ct).ConfigureAwait(false);

        var rows = new List<IReadOnlyDictionary<string, object?>>();
        bool rls = false;
        bool inDb = false;
        for (int i = 0; i < groups.Count; i++)
        {
            var read = reads[i];
            if (read is null)
            {
                continue;
            }

            rls |= read.RlsPushdownExecuted;
            inDb |= read.InDbMaskingExecuted;
            foreach (var row in AttributeRows(read.Rows, groups[i], parameter.Name, batched))
            {
                rows.Add(row);
                EnsureWithinStagedRows(req, rows.Count, budget);
            }
        }

        var stagedMetadata = req.Metadata.GetColumn(parameter.Name) is null
            ? WithSyntheticKeyColumn(req.Metadata, parameter.Name, drivingSource.Metadata.GetColumn(plan.DrivingKeyColumn)?.DataType)
            : null;
        return new KeySetReadOutcome(true, rows, keys.Count, (int)requests, rls, inDb, stagedMetadata);
    }

    /// <summary>A refused binding: a required argument fails before any request, an optional one is left out (plain read).</summary>
    private static KeySetReadOutcome RefuseBinding(StagingTableRequest req, HttpEndpointParameter parameter)
    {
        if (parameter.Required)
        {
            throw new HttpRequiredArgumentMissingException(
                $"Required {(parameter.Location == HttpParameterLocation.Path ? "path" : "query")} argument '{parameter.Name}' for HTTP table '{req.Metadata.Identifier}' is missing.");
        }

        return KeySetReadOutcome.NotApplied;
    }

    /// <summary>
    /// One governed read per key group, at most <see cref="HttpEndpointDescriptor.MaxConcurrentRequests"/> at a time; the first failure
    /// cancels the reads still in flight. A path key the upstream does not know (404) yields no rows, like a Virtual Filter path lookup.
    /// </summary>
    private async Task<GovernedReadResult?[]> ReadKeyGroupsAsync(
        StagingTableRequest req,
        IAutherisConnector readConnector,
        Dictionary<string, object?> sessionArgs,
        HttpEndpointParameter parameter,
        bool batched,
        IReadOnlyList<IReadOnlyList<object>> groups,
        GovernedRowPolicy rowPolicy,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct)
    {
        var results = new GovernedReadResult?[groups.Count];
        int concurrency = Math.Max(1, req.Metadata.HttpEndpoint?.MaxConcurrentRequests ?? 1);
        using var throttle = new SemaphoreSlim(concurrency, concurrency);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);

        async Task ReadOneAsync(int index)
        {
            await throttle.WaitAsync(linked.Token).ConfigureAwait(false);
            try
            {
                var arguments = new Dictionary<string, object?>(sessionArgs, StringComparer.OrdinalIgnoreCase)
                {
                    [parameter.Name] = batched ? groups[index].ToArray() : groups[index][0]
                };

                results[index] = await ReadGovernedAsync(readConnector, NewSession(req, user, arguments, budget), req.Metadata, rowPolicy, linked.Token).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound && parameter.Location == HttpParameterLocation.Path)
            {
                results[index] = null;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                await linked.CancelAsync().ConfigureAwait(false);
                throw;
            }
            finally
            {
                throttle.Release();
            }
        }

        var tasks = new Task[groups.Count];
        for (int i = 0; i < tasks.Length; i++)
        {
            tasks[i] = ReadOneAsync(i);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return results;
    }

    /// <summary>
    /// keeps the rows of the requested keys only. Per key, a row without the key gets the requested key and a row that
    /// echoes another key is dropped; in a batch, a row is kept only when it echoes one of the batch keys.
    /// </summary>
    private static IEnumerable<IReadOnlyDictionary<string, object?>> AttributeRows(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        IReadOnlyList<object> keys,
        string column,
        bool batched)
    {
        var wanted = new HashSet<string>(keys.Select(HttpKeyEcho.KeyText), StringComparer.Ordinal);
        var keyTypes = keys.Select(k => k.GetType()).Distinct().ToArray();
        foreach (var row in rows)
        {
            bool echoed = TryGetValueIgnoreCase(row, column, out var value) && value is not null and not DBNull;
            if (echoed)
            {
                if (EchoesWantedKey(value!, keyTypes, wanted))
                {
                    yield return row;
                }

                continue;
            }

            if (!batched)
            {
                yield return new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase) { [column] = keys[0] };
            }
        }
    }

    /// <summary>The echoed value is read as the type of the driving keys and compared in their canonical form (#2011 M-3).</summary>
    private static bool EchoesWantedKey(object value, Type[] keyTypes, HashSet<string> wanted)
    {
        foreach (var keyType in keyTypes)
        {
            var text = HttpKeyEcho.EchoText(value, keyType);
            if (text is not null && wanted.Contains(text))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryGetValueIgnoreCase(IReadOnlyDictionary<string, object?> row, string column, out object? value)
    {
        if (row.TryGetValue(column, out value))
        {
            return true;
        }

        foreach (var (key, v) in row)
        {
            if (string.Equals(key, column, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    /// <summary>The staged schema of an HTTP table whose bound argument is not a column: the argument becomes a column typed like the driving key.</summary>
    private static TableMetadata WithSyntheticKeyColumn(TableMetadata metadata, string parameterName, string? drivingKeyType) =>
        metadata with
        {
            Columns = [.. metadata.Columns, new TableColumn { ColumnName = parameterName, DataType = string.IsNullOrWhiteSpace(drivingKeyType) ? "varchar" : drivingKeyType }]
        };

    private ConnectorSessionContext NewSession(StagingTableRequest req, ClaimsPrincipal user, Dictionary<string, object?> arguments, FederationBudget budget)
    {
        var session = new ConnectorSessionContext(
            Principal: user,
            AccessDecision: req.Decision,
            ProjectedColumns: ProjectionOf(req),
            Arguments: arguments,
            PushdownFilterSql: req.Decision.CombinedRowFilterSql,
            Limit: budget.MaxStagedRowsPerTable + 1,
            Offset: 0);
        session.Items[Autheris.Application.DataSources.IngressTransportContext.SessionItemKey] = _transportGate.Ingress;
        return session;
    }

    private static void EnsureWithinStagedRows(StagingTableRequest req, int count, FederationBudget budget)
    {
        if (count > budget.MaxStagedRowsPerTable)
        {
            throw new GatewaySecurityException($"Table '{req.Metadata.Identifier}' exceeds maximum allowed staging rows ({budget.MaxStagedRowsPerTable}).", "ROW_LIMIT_EXCEEDED");
        }
    }
}
