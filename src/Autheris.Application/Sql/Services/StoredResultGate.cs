namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Why a stored result is not handed out.</summary>
internal enum StoredResultRefusal
{
    CallerNotResolved,
    TableUnavailable,
    Denied,
    PolicyChanged,
    ProductChanged,
    StepUpRequired
}

/// <summary>One decision a stored result depends on: a table, or a semantic model over its backing table.</summary>
internal sealed record StoredResultRead(TableIdentifier Table, AsyncJobTablePolicySnapshot Snapshot, SemanticModelRead? Model = null);

/// <summary>
/// The one gate before rows that were produced earlier are handed out: the poll of a finished statement, a materialization and the download of a
/// job. It keeps the policy a result was produced under per table (allowed, effective column access, and the digest of row policies, cell scopes
/// and masks with their values), asks the same decisions again and compares. The result caches need no gate: they decide every request anew and
/// have the policy with its values in their key.
/// </summary>
internal static class StoredResultGate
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

    /// <summary>
    /// Null when the caller may still have the rows: the groups are resolved, every table is active and allowed under a policy with the same values,
    /// and a data product has the state the rows came from. Otherwise the first reason with its table and decision.
    /// </summary>
    /// <param name="services">The services of the request; without them a data product or a semantic model cannot be checked and is refused.</param>
    /// <param name="user">The caller who asks for the rows.</param>
    /// <param name="groupResolutionComplete">The groups of the caller were completely resolved when the result was produced.</param>
    /// <param name="reads">The recorded decisions.</param>
    /// <param name="decisionPoint">The decision point.</param>
    /// <param name="tables">The catalog.</param>
    /// <param name="now">The time of the request.</param>
    /// <param name="stepUp">Set when a table may need a step-up approval now that it did not need for the execution.</param>
    /// <param name="ct">Cancels the check.</param>
    public static async Task<(StoredResultRefusal Refusal, TableIdentifier? Table, TableAccessDecision? Decision)?> CheckAsync(
        IServiceProvider? services,
        ClaimsPrincipal user,
        bool groupResolutionComplete,
        IEnumerable<StoredResultRead> reads,
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository tables,
        DateTimeOffset now,
        IHitLStepUpEnforcer? stepUp,
        CancellationToken ct)
    {
        var context = SecurityPrincipalContext.FromPrincipal(user);
        if (GroupResolutionClaims.IsMarkedDegraded(user) || GroupResolutionClaims.IsExpired(user, now)
            || (groupResolutionComplete && (context.GroupResolutionStatus != GroupResolutionStatus.Complete || (context.GroupsExpireAt is { } expires && expires <= now))))
        {
            return (StoredResultRefusal.CallerNotResolved, null, null);
        }

        foreach (var (table, snapshot, model) in reads)
        {
            var meta = await TryGetActiveAsync(table, tables, ct).ConfigureAwait(false);
            var decision = meta is null ? null
                : model is null ? await decisionPoint.DecideAsync(new AccessRequest(context, meta, AccessOperation.Read, AccessTransport.WebSql), ct).ConfigureAwait(false)
                : services is null ? null
                : await model.DecideAsync(services, user, meta, ct).ConfigureAwait(false);
            if (meta is null || decision is null)
            {
                return (StoredResultRefusal.TableUnavailable, table, null);
            }

            if (!decision.IsAllowed)
            {
                return (StoredResultRefusal.Denied, table, decision);
            }

            if (!IsCompatible(snapshot, decision, meta))
            {
                return (StoredResultRefusal.PolicyChanged, table, decision);
            }

            // the stored product takes a mask or class of a base column over only with its next read
            if (ProductSource.IsProductSource(table.Domain)
                && (services is null || !await ProductResultBinding.IsCurrentAsync(services, table, decision.ProductBinding, ct).ConfigureAwait(false)))
            {
                return (StoredResultRefusal.ProductChanged, table, decision);
            }

            if (stepUp is not null && await stepUp.IsTableStepUpRestrictedAsync(table, decision, meta, ct).ConfigureAwait(false))
            {
                return (StoredResultRefusal.StepUpRequired, table, decision);
            }
        }

        return null;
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
