namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The policy a result was produced under, per table (allowed, effective column access, mask, row filter and row policy fingerprints),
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
    /// policy change on the strength of the tables that were reported. <paramref name="composedOf"/> names the objects the statement
    /// references that are composed of the reported tables (a semantic model over its backing table); they are covered by those snapshots.
    /// </summary>
    public static void Report(
        Func<IReadOnlyDictionary<TableIdentifier, AsyncJobTablePolicySnapshot>> snapshots,
        IEnumerable<TableIdentifier> resolvedTables,
        IEnumerable<TableIdentifier>? composedOf = null)
    {
        if (Sink.Value is { } binding)
        {
            var reported = snapshots();
            binding.AddSnapshots(reported, resolvedTables.All(reported.ContainsKey), composedOf);
        }
    }

    public static AsyncJobTablePolicySnapshot Capture(TableMetadata meta, TableAccessDecision decision)
    {
        var cols = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in meta.Columns) cols[col.ColumnName] = decision.GetEffectiveColumnAccess(col.ColumnName, meta);
        foreach (var colKey in decision.ColumnAccess.Keys) cols.TryAdd(colKey, decision.GetEffectiveColumnAccess(colKey, meta));
        return new AsyncJobTablePolicySnapshot(
            decision.IsAllowed,
            cols,
            decision.ColumnMasks?.Fingerprint,
            decision.CombinedRowFilterSql,
            decision.RowPolicy?.Fingerprint,
            decision.MandatoryRowPolicy?.Fingerprint,
            decision.AppliedVirtualFilters);
    }

    /// <summary>The table's metadata and its current read decision; both null when the table is missing or inactive.</summary>
    public static async Task<(TableMetadata? Meta, TableAccessDecision? Decision)> TryDecideReadAsync(
        SecurityPrincipalContext secCtx,
        TableIdentifier tableId,
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        CancellationToken ct)
    {
        TableMetadata? meta;
        try { meta = await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false); }
        catch (TableMetadataUnavailableException) { meta = null; }
        if (meta is null || !meta.Table.IsActive) return (null, null);

        var decision = await decisionPoint.DecideAsync(new AccessRequest(secCtx, meta, AccessOperation.Read, AccessTransport.WebSql), ct).ConfigureAwait(false);
        return (meta, decision);
    }

    public static bool IsCompatible(AsyncJobTablePolicySnapshot snapshot, TableAccessDecision current, TableMetadata meta)
    {
        if (!snapshot.IsAllowed || !current.IsAllowed ||
            !string.Equals(snapshot.CombinedRowFilterSql ?? string.Empty, current.CombinedRowFilterSql ?? string.Empty, StringComparison.Ordinal) ||
            !string.Equals(snapshot.RowPolicyFingerprint ?? string.Empty, current.RowPolicy?.Fingerprint ?? string.Empty, StringComparison.Ordinal) ||
            !string.Equals(snapshot.MandatoryRowPolicyFingerprint ?? string.Empty, current.MandatoryRowPolicy?.Fingerprint ?? string.Empty, StringComparison.Ordinal) ||
            !SequenceEqualsOrdinal(snapshot.AppliedVirtualFilters, current.AppliedVirtualFilters) ||
            !string.Equals(snapshot.ColumnMasksFingerprint ?? string.Empty, current.ColumnMasks?.Fingerprint ?? string.Empty, StringComparison.Ordinal))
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

    private static bool SequenceEqualsOrdinal(IReadOnlyList<string>? left, IReadOnlyList<string>? right) =>
        (left ?? []).SequenceEqual(right ?? [], StringComparer.Ordinal);
}
