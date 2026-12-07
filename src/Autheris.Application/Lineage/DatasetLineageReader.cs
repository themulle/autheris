namespace Autheris.Application.Lineage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>The caller's view of one dataset's lineage node; <see cref="DownstreamNodes"/> lists only datasets the caller may see.</summary>
public sealed record DatasetLineageView(
    string Dataset,
    string Name,
    LineageNodeType Type,
    IReadOnlyList<string> DownstreamNodes,
    string? OwnerTeam);

/// <summary>
/// The one visibility-filtered lineage read of MCP <c>get_data_lineage</c> and the REST catalog dataset detail. A node is served only when it
/// belongs to the caller's tenant (or carries none, or the caller is a cluster administrator) and names a catalog dataset the caller can
/// discover; downstream ids the caller cannot discover are left out, because their ids alone disclose hidden datasets. Unknown, foreign and
/// hidden nodes give the same answer (null).
/// </summary>
public static class DatasetLineageReader
{
    /// <param name="store">The lineage graph.</param>
    /// <param name="isDatasetVisible">Whether the caller can discover a catalog dataset (the caller's catalog detail visibility).</param>
    /// <param name="dataset">The lineage node id (<c>domain.schema.table</c>).</param>
    /// <param name="callerTenant">The caller's tenant.</param>
    /// <param name="isClusterAdmin">A cluster administrator may read nodes of every tenant (still filtered by visibility).</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<DatasetLineageView?> ReadAsync(
        ILineageGraphStore store,
        Func<TableIdentifier, CancellationToken, Task<bool>> isDatasetVisible,
        string dataset,
        string? callerTenant,
        bool isClusterAdmin,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(isDatasetVisible);

        if (string.IsNullOrWhiteSpace(dataset))
        {
            return null;
        }

        var node = store.GetNode(dataset);
        var isTenantMatch = node != null &&
            (isClusterAdmin || string.IsNullOrWhiteSpace(node.TenantId) || string.Equals(node.TenantId, callerTenant, StringComparison.OrdinalIgnoreCase));
        if (node == null || !isTenantMatch || !await IsVisibleAsync(isDatasetVisible, node.Id, ct).ConfigureAwait(false))
        {
            return null;
        }

        var downstream = new List<string>();
        foreach (var downstreamId in node.DownstreamNodeIds)
        {
            if (await IsVisibleAsync(isDatasetVisible, downstreamId, ct).ConfigureAwait(false))
            {
                downstream.Add(downstreamId);
            }
        }

        return new DatasetLineageView(node.Id, node.Name, node.Type, downstream, node.OwnerTeam);
    }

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
}
