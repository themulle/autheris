namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Services;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// #2005: the governed source reads of one staging request. Independent reads run concurrently, at most
/// <see cref="FederationBudget.MaxParallelSourceReads"/> at a time, each with its own session and connector call; their audit
/// records are written and their staged tables kept in source order, independent of completion order. A read that depends on
/// another staged table (a key-set driven table) starts only after that table is staged, and a data-product read (its
/// connector records its own read audit) runs alone.
/// </summary>
public sealed partial class FederatedStagingService
{
    /// <summary>
    /// Phase B: reads and stages every table in <paramref name="orderedTables"/> order, in batches of independent reads. A batch
    /// is read concurrently and committed in source order before the next batch starts. With
    /// <see cref="FederationBudget.MaxParallelSourceReads"/> = 1 every batch holds one read: the sequential path.
    /// </summary>
    private async Task StageSourcesAsync(IReadOnlyList<StagingTableRequest> orderedTables, FederatedStagingRun run, CancellationToken ct)
    {
        int degree = Math.Max(1, run.Budget.MaxParallelSourceReads);
        var batch = new List<StagingTableRequest>(Math.Min(degree, orderedTables.Count));
        foreach (var req in orderedTables)
        {
            if (batch.Count > 0 && StartsNewBatch(req, batch, degree))
            {
                await StageBatchAsync(batch, run, degree, ct).ConfigureAwait(false);
                batch.Clear();
            }

            batch.Add(req);
        }

        if (batch.Count > 0)
        {
            await StageBatchAsync(batch, run, degree, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A read joins the current batch only when it is independent of it: it does not read the keys of a table of the batch, and
    /// neither it nor the batch reads a data product.
    /// </summary>
    private static bool StartsNewBatch(StagingTableRequest req, List<StagingTableRequest> batch, int degree)
    {
        if (degree == 1 || ReadsProduct(req) || ReadsProduct(batch[0]))
        {
            return true;
        }

        return req.KeySetPlan is { } plan &&
               batch.Exists(queued => string.Equals(queued.StagingName, plan.DrivingStagingName, StringComparison.OrdinalIgnoreCase));
    }

    private static bool ReadsProduct(StagingTableRequest req)
    {
        var metadata = req.Subtree?.MemberTables[0].Metadata ?? req.Metadata;
        return Autheris.Application.Products.ProductSource.IsProductSource(metadata.Identifier.Domain) ||
               Autheris.Application.Products.ProductSource.IsProductSource(metadata.Table.SourceName);
    }

    private async Task StageBatchAsync(List<StagingTableRequest> batch, FederatedStagingRun run, int degree, CancellationToken ct)
    {
        if (batch.Count == 1)
        {
            var read = await ReadSourceAsync(batch[0], run, ct).ConfigureAwait(false);
            await RecordAuditAsync(read, run).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            Commit(read, run);
            return;
        }

        var reads = new FederatedSourceRead?[batch.Count];
        var failures = new Exception?[batch.Count];
        using var throttle = new SemaphoreSlim(degree, degree);
        using var siblings = CancellationTokenSource.CreateLinkedTokenSource(ct);

        // Fail closed: the first failure (a budget breach or a source error) cancels every read still waiting or in flight.
        async Task ReadOneAsync(int index)
        {
            try
            {
                await throttle.WaitAsync(siblings.Token).ConfigureAwait(false);
                try
                {
                    reads[index] = await ReadSourceAsync(batch[index], run, siblings.Token).ConfigureAwait(false);
                }
                finally
                {
                    throttle.Release();
                }
            }
            catch (Exception ex)
            {
                failures[index] = ex;
                await siblings.CancelAsync().ConfigureAwait(false);
            }
        }

        var tasks = new Task[batch.Count];
        for (int i = 0; i < tasks.Length; i++)
        {
            tasks[i] = ReadOneAsync(i);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);

        if (ct.IsCancellationRequested || FirstFailureInSourceOrder(failures) is not null)
        {
            // The reads that completed still left their source: they are audited (in source order, independent of the caller's
            // cancellation), then the whole query fails closed. Nothing of the batch is staged.
            await RecordCompletedReadsAsync(reads, run).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            FirstFailureInSourceOrder(failures)!.Throw();
        }

        foreach (var read in reads)
        {
            await RecordAuditAsync(read!, run).ConfigureAwait(false);
        }

        ct.ThrowIfCancellationRequested();

        foreach (var read in reads)
        {
            Commit(read!, run);
        }
    }

    /// <summary>
    /// The error of the lowest source index wins, not the first to complete; a cancellation is only reported when no read failed
    /// otherwise (a read cancelled because a sibling failed never hides that failure).
    /// </summary>
    private static ExceptionDispatchInfo? FirstFailureInSourceOrder(Exception?[] failures)
    {
        Exception? cancellation = null;
        foreach (var failure in failures)
        {
            if (failure is OperationCanceledException)
            {
                cancellation ??= failure;
            }
            else if (failure is not null)
            {
                return ExceptionDispatchInfo.Capture(failure);
            }
        }

        return cancellation is null ? null : ExceptionDispatchInfo.Capture(cancellation);
    }

    private async Task RecordCompletedReadsAsync(FederatedSourceRead?[] reads, FederatedStagingRun run)
    {
        foreach (var read in reads)
        {
            if (read is null)
            {
                continue;
            }

            try
            {
                await RecordAuditAsync(read, run).ConfigureAwait(false);
            }
            catch (InvalidOperationException ex)
            {
                // Already failing closed with the read error, which takes precedence; RecordAuditAsync logged the audit failure.
                _logger.LogDebug(ex, "Federated staging fails; the audit of a completed read was not written.");
            }
        }
    }

    /// <summary>Upper bound of the audit write of a completed read, which must not depend on the caller's cancellation or timeout.</summary>
    private static readonly TimeSpan CompletedReadAuditTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Writes the audit records of one completed read (fail-closed, INV-17). A read that completed has left its source, so its audit is
    /// written under its own short bound and not under the caller's token, which may already be cancelled.
    /// </summary>
    private async Task RecordAuditAsync(FederatedSourceRead read, FederatedStagingRun run)
    {
        using var auditBound = new CancellationTokenSource(CompletedReadAuditTimeout);
        var ct = auditBound.Token;
        try
        {
            foreach (var audit in read.Audits)
            {
                await _auditRepo.RecordAuditEventAsync(new AuditLogEntry
                {
                    EventType = audit.EventType,
                    ActorSid = run.ActorSid,
                    TargetTable = audit.TargetTable,
                    Decision = "ALLOW",
                    TraceId = run.Budget.AuditCorrelationId ?? Guid.NewGuid().ToString("N"),
                    DetailsJson = audit.Details
                }, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || auditBound.IsCancellationRequested)
        {
            _logger.Error(ex, "Federated staging audit write failed for {Scope}; failing closed.", read.AuditScope);
            throw new InvalidOperationException($"Audit logging failed for {read.AuditScope}; federated staging aborted.", ex);
        }
    }

    private static void Commit(FederatedSourceRead read, FederatedStagingRun run)
    {
        run.StagedSources.Add(read.Source);
        if (read.KeySetDrivingName is { } name)
        {
            run.StagedByStagingName[name] = read.Source;
        }
    }

    private Task<FederatedSourceRead> ReadSourceAsync(StagingTableRequest req, FederatedStagingRun run, CancellationToken ct) =>
        req.Subtree != null ? ReadSubtreeAsync(req, req.Subtree, run, ct) : ReadTableAsync(req, run, ct);

    /// <summary>Charges a read to the shared totals; the first breach fails the staging (and, in a batch, cancels the siblings).</summary>
    private void ChargeTotals(FederatedStagingRun run, int rows, long bytes)
    {
        var charge = run.Charge(rows, bytes);
        if (charge.RowsExceeded)
        {
            _logger.LogWarning("Federated staging exceeded total row limit: {Total} > {Max}", charge.TotalRows, run.Budget.MaxTotalStagedRows);
            throw new GatewaySecurityException($"Federated query exceeds maximum allowed total staged rows of {run.Budget.MaxTotalStagedRows}.", "TOTAL_ROW_LIMIT_EXCEEDED");
        }

        if (charge.BytesExceeded)
        {
            _logger.LogWarning("Federated staging exceeded total byte limit: {Total} > {Max}", charge.TotalBytes, run.Budget.MaxTotalStagedBytes);
            throw new GatewaySecurityException($"Federated query exceeds maximum allowed total staged bytes of {run.Budget.MaxTotalStagedBytes}.", "TOTAL_BYTES_LIMIT_EXCEEDED");
        }
    }

    private async Task<FederatedSourceRead> ReadSubtreeAsync(StagingTableRequest req, SubtreeExecutionPlan subtree, FederatedStagingRun run, CancellationToken ct)
    {
        var budget = run.Budget;
        var subtreeConnector = ResolveConnector(subtree.MemberTables[0].Metadata);
        if (subtreeConnector == null)
        {
            _logger.LogWarning("No active connector available for subtree {Subtree}", subtree.SubtreeId);
            throw new GatewaySecurityException($"No active connector available for table '{subtree.MemberTables[0].Metadata.Identifier}'.", "CONNECTOR_UNAVAILABLE");
        }

        var subtreeSession = new ConnectorSessionContext(
            Principal: run.User,
            AccessDecision: req.Decision,
            ProjectedColumns: subtree.ProjectedColumns.Count > 0 ? subtree.ProjectedColumns : subtree.SyntheticMetadata.Columns.Select(c => c.ColumnName).ToList(),
            Arguments: new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase),
            // #327: the subtree statement is a SELECT, not a row filter; it travels in Items["SubtreeSql"]/["SubtreePlan"] and runs through the
            // governed pipeline (which validates it again). Passing it as PushdownFilterSql made the connector's predicate validation reject
            // every subtree read.
            PushdownFilterSql: null,
            Limit: budget.MaxStagedRowsPerTable + 1,
            Offset: 0);

        subtreeSession.Items["TableMetadata"] = subtree.SyntheticMetadata;
        subtreeSession.Items[Autheris.Application.DataSources.IngressTransportContext.SessionItemKey] = _transportGate.Ingress;
        subtreeSession.Items["Subtree"] = subtree;
        subtreeSession.Items["SubtreePlan"] = subtree;
        subtreeSession.Items["SubtreeSql"] = subtree.Compiled.Sql;
        if (subtree.Parameters != null)
        {
            subtreeSession.Items["SubtreeParameters"] = subtree.Parameters;
        }

        var subtreeRowPolicy = new GovernedRowPolicy(
            MaskingProvider: _maskingProvider,
            HmacKeyId: _gatewayOptions.Value.DataMasking?.HmacKeyId,
            MaskingDisabled: req.Decision.MaskingDisabled,
            MaxRows: budget.MaxStagedRowsPerTable,
            MaxBytes: budget.MaxStagedBytesPerTable);

        var clock = System.Diagnostics.Stopwatch.StartNew();
        GovernedReadResult subtreeReadResult;
        try
        {
            subtreeReadResult = await ReadConnectorAsync(subtreeConnector, subtreeSession, subtree.SyntheticMetadata, subtreeRowPolicy, ct).ConfigureAwait(false);
        }
        catch (ConnectorRowLimitExceededException ex)
        {
            _logger.LogWarning("Subtree {Subtree} exceeded staging limit of {Limit} rows.", subtree.SubtreeId, ex.MaxRows);
            throw new GatewaySecurityException($"Subtree '{subtree.SubtreeId}' exceeds maximum allowed staging rows ({ex.MaxRows}).", "ROW_LIMIT_EXCEEDED");
        }

        clock.Stop();

        var subtreeRows = subtreeReadResult.Rows;
        long subtreeTableBytes = EstimateStagedBytes(subtreeRows);
        ChargeTotals(run, subtreeRows.Count, subtreeTableBytes);

        var source = new OlapTableSource(
            Table: subtree.SyntheticMetadata.Identifier,
            GovernedRows: subtreeRows,
            Metadata: subtree.SyntheticMetadata,
            StagingTableName: req.StagingName,
            MaskedColumns: subtree.MaskedColumns);

        // Dual-Tier Audit Logging
        var audits = FederatedSourceReadAudit.ForSubtree(req, subtree, subtreeRows.Count, subtreeTableBytes, clock.ElapsedMilliseconds, subtreeReadResult.InDbMaskingExecuted);
        return new FederatedSourceRead(source, audits, $"subtree '{subtree.SubtreeId}'", KeySetDrivingName: null);
    }

    private async Task<FederatedSourceRead> ReadTableAsync(StagingTableRequest req, FederatedStagingRun run, CancellationToken ct)
    {
        var budget = run.Budget;
        var connector = ResolveConnector(req.Metadata);
        if (connector == null)
        {
            _logger.LogWarning("No active connector available for table {Table}", req.Metadata.Identifier);
            throw new GatewaySecurityException($"No active connector available for table '{req.Metadata.Identifier}'.", "CONNECTOR_UNAVAILABLE");
        }

        var vfPlan = req.VirtualFilterPlan;
        var pathLookup = vfPlan is { SkipUpstream: false } ? vfPlan.PathLookup : null;
        var sessionArgs = BuildSessionArguments(req, pathLookup);

        var session = new ConnectorSessionContext(
            Principal: run.User,
            AccessDecision: req.Decision,
            ProjectedColumns: req.Projection.Count > 0 ? req.Projection : req.Metadata.Columns.Select(c => c.ColumnName).ToList(),
            Arguments: sessionArgs,
            PushdownFilterSql: req.Decision.CombinedRowFilterSql,
            Limit: budget.MaxStagedRowsPerTable + 1,
            Offset: 0);
        session.Items[Autheris.Application.DataSources.IngressTransportContext.SessionItemKey] = _transportGate.Ingress;

        if (req.PushdownFilter != null && req.Metadata.Table.DataSourceType == DataSourceType.Sql)
        {
            session.Items[TableQueryItems.Filter] = req.PushdownFilter;
        }

        var rowPolicy = new GovernedRowPolicy(
            MaskingProvider: _maskingProvider,
            HmacKeyId: _gatewayOptions.Value.DataMasking?.HmacKeyId,
            MaskingDisabled: req.Decision.MaskingDisabled,
            MaxRows: budget.MaxStagedRowsPerTable,
            MaxBytes: budget.MaxStagedBytesPerTable,
            // F-GOV-14 (C-6): the enforcement travels as a typed parameter, never through session.Items. A skipped
            // upstream read (Tier 0) runs after the guards above and the connector resolution.
            VirtualFilterEnforcement: vfPlan?.Enforcement,
            SkipUpstream: vfPlan?.SkipUpstream == true);

        var readConnector = connector;
        PathLookupConnector? lookupConnector = null;
        if (pathLookup != null)
        {
            lookupConnector = new PathLookupConnector(connector, pathLookup, req.Metadata.HttpEndpoint?.MaxConcurrentRequests ?? 1);
            readConnector = lookupConnector;
        }

        // The key-set reads only look up their driving table, which an earlier batch staged (StartsNewBatch).
        var keySet = req.KeySetPlan is { BindsHttpArgument: true } && HttpEndpointParameterRules.IsOperationTable(req.Metadata.Table)
            ? await ReadHttpKeyBindingAsync(req, readConnector, sessionArgs, pathLookup, rowPolicy, run.StagedByStagingName, run.RequestByStagingName, run.User, budget, ct).ConfigureAwait(false)
            : await ReadSqlKeySetAsync(req, connector, readConnector, sessionArgs, rowPolicy, run.StagedByStagingName, run.RequestByStagingName, run.User, budget, ct).ConfigureAwait(false);
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        bool rlsPushedDown = keySet.RlsPushedDown;
        bool inDbMaskingExecuted = keySet.InDbMaskingExecuted;
        int? rowsBeforeVf = null;

        if (keySet.Applied)
        {
            rows = keySet.Rows;
        }
        else
        {
            var readResult = await ReadGovernedAsync(readConnector, session, req.Metadata, rowPolicy, ct).ConfigureAwait(false);
            rows = readResult.Rows;
            rlsPushedDown = readResult.RlsPushdownExecuted;
            inDbMaskingExecuted = readResult.InDbMaskingExecuted;
            rowsBeforeVf = readResult.RowsBeforeVirtualFilter;
        }

        if (HttpEndpointParameterRules.IsOperationTable(req.Metadata.Table) &&
            req.HttpOperationArguments is { Count: > 0 } &&
            rows.Count > 0)
        {
            rows = EnrichOmittedHttpOperationColumns(rows, req.HttpOperationArguments, req.Metadata, req.Decision);
        }

        ChargeTotals(run, rows.Count, EstimateStagedBytes(rows));

        // Determine masked columns for DuckDB VARCHAR schema mapping
        var source = new OlapTableSource(
            Table: req.Metadata.Identifier,
            GovernedRows: rows,
            Metadata: keySet.StagedMetadata ?? req.Metadata,
            StagingTableName: req.StagingName,
            MaskedColumns: MaskedColumnSet.For(req.Metadata, req.Decision));

        // The audit record of this source read; the caller writes it in source order (fail-closed, INV-17).
        var audits = FederatedSourceReadAudit.ForTable(req, new FederatedTableReadFacts(
            rows.Count, rlsPushedDown, inDbMaskingExecuted, keySet.Applied, keySet.KeyCount, keySet.Requests, rowsBeforeVf, lookupConnector?.Stats));
        return new FederatedSourceRead(source, audits, $"table '{req.Metadata.Identifier}'", KeySetDrivingName: req.StagingName);
    }

    /// <summary>
    /// The connector arguments of a table read. The path placeholder the virtual filter binds for a point lookup stays owned by the
    /// virtual filter: the queried key is restricted to the authorized keys there, so the table-argument copy of the same equality
    /// predicate is dropped instead of colliding with it. Only a catalog column qualifies: its equality predicate stays as a
    /// residual filter over the staged rows. A non-column argument has no residual predicate, so a collision with it stays fail-closed.
    /// </summary>
    private Dictionary<string, object?> BuildSessionArguments(StagingTableRequest req, VirtualFilterPathLookup? pathLookup)
    {
        var sessionArgs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (req.HttpOperationArguments is { Count: > 0 })
        {
            foreach (var (name, value) in req.HttpOperationArguments)
            {
                if (req.Metadata.GetColumn(name) != null && IsBoundByVirtualFilter(pathLookup, name))
                {
                    continue;
                }

                EnsureNoArgumentConflict(sessionArgs, name, req.Metadata);
                sessionArgs[name] = value;
            }
        }

        // F-GOV-14 (AC-8.5): the pushdown restricts what is fetched; it can never overwrite a gateway argument. A path
        // lookup does not pass its key list to the connector (the executor would fan out and concatenate the answers);
        // the lookup reader sends one request per key and restricts and de-duplicates the answers (CR-01).
        if (pathLookup != null)
        {
            EnsureNoArgumentConflict(sessionArgs, pathLookup.Argument, req.Metadata);
        }
        else if (req.VirtualFilterPlan?.PushdownArguments is { } pushdown)
        {
            foreach (var (name, value) in pushdown)
            {
                EnsureNoArgumentConflict(sessionArgs, name, req.Metadata);
                sessionArgs[name] = value;
            }
        }

        return sessionArgs;
    }
}
