namespace Autheris.Application.Lineage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The caller's view of one dataset's lineage: <see cref="UpstreamNodes"/> (sources) and <see cref="DownstreamNodes"/> (consumers) list only
/// datasets the caller may see, nearest first. <see cref="Truncated"/> is set when a direction was cut by the read bounds.
/// </summary>
public sealed record DatasetLineageView(
    string Dataset,
    string Name,
    LineageNodeType Type,
    IReadOnlyList<string> UpstreamNodes,
    IReadOnlyList<string> DownstreamNodes,
    string? OwnerTeam,
    int Depth,
    bool Truncated);

/// <summary>
/// The bounds of one lineage read: the depth walked in each direction and the maximum datasets returned per direction. The caps are fixed
/// (no option): depth at most <see cref="MaxDepth"/>, at most <see cref="MaxNodes"/> datasets per direction.
/// </summary>
public sealed record LineageReadLimits(int Depth, int MaxNodesPerDirection)
{
    public const int MaxDepth = 5;
    public const int MaxNodes = 100;

    /// <summary>Direct neighbours only, with the default node cap.</summary>
    public static readonly LineageReadLimits Default = new(1, MaxNodes);

    /// <summary>The requested depth (missing or below 1 means 1) clamped to <see cref="MaxDepth"/>.</summary>
    public static LineageReadLimits For(int? requestedDepth) =>
        new(requestedDepth is null or < 1 ? 1 : Math.Min(requestedDepth.Value, MaxDepth), MaxNodes);

    /// <summary>Visibility checks one direction may spend; walking stops (truncated) when they are used up.</summary>
    internal int CandidateBudget => MaxNodesPerDirection * 4;
}

/// <summary>
/// The one visibility-filtered lineage read of MCP <c>get_data_lineage</c> and the REST catalog dataset detail. A node is served only when it
/// belongs to the caller's tenant (or carries none, or the caller is a cluster administrator) and names a catalog dataset the caller can
/// discover; neighbour ids the caller cannot discover are left out, because their ids alone disclose hidden datasets, and the walk never
/// continues through them, so nothing reachable only through a hidden or foreign node is shown. Unknown, foreign and hidden nodes give the
/// same answer (null).
/// </summary>
public static class DatasetLineageReader
{
    /// <inheritdoc cref="ReadAsync(ILineageGraphStore, Func{TableIdentifier, CancellationToken, Task{bool}}, string, string?, bool, LineageReadLimits, CancellationToken)"/>
    public static Task<DatasetLineageView?> ReadAsync(
        ILineageGraphStore store,
        Func<TableIdentifier, CancellationToken, Task<bool>> isDatasetVisible,
        string dataset,
        string? callerTenant,
        bool isClusterAdmin,
        CancellationToken ct) =>
        ReadAsync(store, isDatasetVisible, dataset, callerTenant, isClusterAdmin, LineageReadLimits.Default, ct);

    /// <param name="store">The lineage graph.</param>
    /// <param name="isDatasetVisible">Whether the caller can discover a catalog dataset (the caller's catalog detail visibility).</param>
    /// <param name="dataset">The lineage node id (<c>domain.schema.table</c>).</param>
    /// <param name="callerTenant">The caller's tenant.</param>
    /// <param name="isClusterAdmin">A cluster administrator may read nodes of every tenant (still filtered by visibility).</param>
    /// <param name="limits">Depth and node cap of each direction.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<DatasetLineageView?> ReadAsync(
        ILineageGraphStore store,
        Func<TableIdentifier, CancellationToken, Task<bool>> isDatasetVisible,
        string dataset,
        string? callerTenant,
        bool isClusterAdmin,
        LineageReadLimits limits,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(isDatasetVisible);
        ArgumentNullException.ThrowIfNull(limits);

        if (string.IsNullOrWhiteSpace(dataset))
        {
            return null;
        }

        var node = Lookup(store, dataset, callerTenant, isClusterAdmin);
        if (node == null || !IsInScope(node, callerTenant, isClusterAdmin) || !await IsVisibleAsync(isDatasetVisible, node.Id, ct).ConfigureAwait(false))
        {
            return null;
        }

        var walk = new Walk(store, isDatasetVisible, callerTenant, isClusterAdmin, limits);
        var (downstream, downstreamTruncated) = await walk.RunAsync(node.Id, upstream: false, ct).ConfigureAwait(false);
        var (upstream, upstreamTruncated) = await walk.RunAsync(node.Id, upstream: true, ct).ConfigureAwait(false);

        return new DatasetLineageView(node.Id, node.Name, node.Type, upstream, downstream, node.OwnerTeam, limits.Depth, downstreamTruncated || upstreamTruncated);
    }

    /// <summary>
    /// The node of the caller's tenant group, else the untenanted one; a cluster administrator falls back to the node of another tenant.
    /// Tenants that ingested the same catalog table each keep their own node, so the lookup never depends on ingest order.
    /// </summary>
    private static LineageNode? Lookup(ILineageGraphStore store, string nodeId, string? callerTenant, bool isClusterAdmin) =>
        store.GetNode(nodeId, callerTenant) ?? (isClusterAdmin ? store.GetNode(nodeId) : null);

    private static bool IsInScope(LineageNode node, string? callerTenant, bool isClusterAdmin) =>
        isClusterAdmin || string.IsNullOrWhiteSpace(node.TenantId) || string.Equals(node.TenantId, callerTenant, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Ids that are no table identifier (dashboards, pipelines, malformed ids) cannot be checked against the catalog and are not visible
    /// (fail closed).
    /// </summary>
    private static async Task<bool> IsVisibleAsync(Func<TableIdentifier, CancellationToken, Task<bool>> isDatasetVisible, string? nodeId, CancellationToken ct)
    {
        TableIdentifier tableId;
        try
        {
            if (!TableIdentifier.TryParse(nodeId, out tableId))
            {
                return false;
            }
        }
        catch (ArgumentException)
        {
            return false;
        }

        return await isDatasetVisible(tableId, ct).ConfigureAwait(false);
    }

    /// <summary>A breadth-first walk of one direction; visibility answers are shared between both directions of one read.</summary>
    private sealed class Walk(
        ILineageGraphStore store,
        Func<TableIdentifier, CancellationToken, Task<bool>> isDatasetVisible,
        string? callerTenant,
        bool isClusterAdmin,
        LineageReadLimits limits)
    {
        private readonly Dictionary<string, bool> _visibility = new(StringComparer.Ordinal);

        public async Task<(IReadOnlyList<string> Nodes, bool Truncated)> RunAsync(string rootId, bool upstream, CancellationToken ct)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal) { rootId };
            var frontier = new List<string> { rootId };
            var checks = 0;

            for (var level = 1; level <= limits.Depth && frontier.Count > 0; level++)
            {
                var next = new List<string>();
                foreach (var currentId in frontier)
                {
                    foreach (var neighbourId in Neighbours(currentId, upstream))
                    {
                        if (string.IsNullOrEmpty(neighbourId) || !seen.Add(neighbourId))
                        {
                            continue;
                        }

                        if (checks >= limits.CandidateBudget)
                        {
                            return (result, true);
                        }

                        checks++;
                        if (!await IsVisibleCachedAsync(neighbourId, ct).ConfigureAwait(false))
                        {
                            continue;
                        }

                        if (result.Count >= limits.MaxNodesPerDirection)
                        {
                            return (result, true);
                        }

                        result.Add(neighbourId);
                        if (level < limits.Depth && Lookup(store, neighbourId, callerTenant, isClusterAdmin) is { } neighbour && IsInScope(neighbour, callerTenant, isClusterAdmin))
                        {
                            next.Add(neighbourId);
                        }
                    }
                }

                frontier = next;
            }

            return (result, false);
        }

        private IEnumerable<string> Neighbours(string nodeId, bool upstream)
        {
            var scoped = store.GetNode(nodeId, callerTenant) is not null || !isClusterAdmin;
            return upstream
                ? (scoped ? store.GetUpstreamNodeIds(nodeId, callerTenant) : store.GetUpstreamNodeIds(nodeId)) ?? []
                : Lookup(store, nodeId, callerTenant, isClusterAdmin)?.DownstreamNodeIds ?? [];
        }

        private async Task<bool> IsVisibleCachedAsync(string nodeId, CancellationToken ct)
        {
            if (!_visibility.TryGetValue(nodeId, out var visible))
            {
                visible = await IsVisibleAsync(isDatasetVisible, nodeId, ct).ConfigureAwait(false);
                _visibility[nodeId] = visible;
            }

            return visible;
        }
    }
}
