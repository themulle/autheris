namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The policy a result was produced under, per table (allowed, effective column access, and the digest of row policies, cell scopes and masks with their values),
/// and the rule that decides whether a later decision for the same table is still compatible with it. Shared by the async job result
/// download and the finished WebSQL statement poll.
/// </summary>
internal static class TablePolicySnapshots
{
    private static readonly AsyncLocal<WebSqlStatementBinding?> Sink = new();

    /// <summary>Routes the snapshots reported by the executions started from this async flow to <paramref name="binding"/> (and to no other statement).</summary>
    public static void Collect(WebSqlStatementBinding binding) => Sink.Value = binding;

    /// <summary>
    /// Reports the policy the statement just authorized was decided under; builds it only when a collector is listening. The reporter names
    /// the tables it resolved for the statement: a table without a snapshot marks the binding incomplete, so it is never served after a
    /// policy change on the strength of the tables that were reported. <paramref name="planned"/> names the tables that were read with a
    /// decision the caller of the execution made (a semantic query over its backing table).
    /// </summary>
    public static void Report(
        Func<IReadOnlyDictionary<TableIdentifier, AsyncJobTablePolicySnapshot>> snapshots,
        IEnumerable<TableIdentifier> resolvedTables,
        IEnumerable<TableIdentifier>? planned = null)
    {
        if (Sink.Value is { } binding)
        {
            var reported = snapshots();
            binding.AddSnapshots(reported, resolvedTables.All(reported.ContainsKey), planned);
        }
    }

    /// <summary>Reports the semantic models a query was decided for; builds them only when a collector is listening.</summary>
    public static void ReportModels(Func<IReadOnlyList<SemanticModelRead>> models) => Sink.Value?.AddModels(models());

    public static AsyncJobTablePolicySnapshot Capture(TableMetadata meta, TableAccessDecision decision)
    {
        var cols = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in meta.Columns) cols[col.ColumnName] = decision.GetEffectiveColumnAccess(col.ColumnName, meta);
        foreach (var colKey in decision.ColumnAccess.Keys) cols.TryAdd(colKey, decision.GetEffectiveColumnAccess(colKey, meta));
        return new AsyncJobTablePolicySnapshot(decision.IsAllowed, cols, AccessDecisionDigest.Create(decision));
    }

    /// <summary>The table's metadata and its current read decision; both null when the table is missing or inactive.</summary>
    public static async Task<(TableMetadata? Meta, TableAccessDecision? Decision)> TryDecideReadAsync(
        SecurityPrincipalContext secCtx,
        TableIdentifier tableId,
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        CancellationToken ct)
    {
        if (await TryGetActiveAsync(tableId, metadataRepository, ct).ConfigureAwait(false) is not { } meta) return (null, null);

        var decision = await decisionPoint.DecideAsync(new AccessRequest(secCtx, meta, AccessOperation.Read, AccessTransport.WebSql), ct).ConfigureAwait(false);
        return (meta, decision);
    }

    /// <summary>The table's metadata; null when the table is missing or inactive.</summary>
    public static async Task<TableMetadata?> TryGetActiveAsync(TableIdentifier tableId, ITableMetadataRepository metadataRepository, CancellationToken ct)
    {
        try { return await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false) is { Table.IsActive: true } meta ? meta : null; }
        catch (TableMetadataUnavailableException) { return null; }
    }

    public static bool IsCompatible(AsyncJobTablePolicySnapshot snapshot, TableAccessDecision current, TableMetadata meta)
    {
        if (!snapshot.IsAllowed || !current.IsAllowed || !AccessDecisionDigest.Matches(snapshot.PolicyDigest, current))
        {
            return false;
        }

        var columns = new HashSet<string>(snapshot.ColumnAccess.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var col in meta.Columns) columns.Add(col.ColumnName);
        foreach (var col in current.ColumnAccess.Keys) columns.Add(col);
        foreach (var col in columns)
        {
            var prev = snapshot.ColumnAccess.TryGetValue(col, out var lvl) ? lvl : (current.HasUnconstrainedColumnAllow ? ColumnAccessLevel.Clear : ColumnAccessLevel.Mask);
            if (current.GetEffectiveColumnAccess(col, meta) != prev) return false;
        }

        return true;
    }
}
