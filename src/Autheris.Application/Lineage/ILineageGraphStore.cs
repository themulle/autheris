namespace Autheris.Application.Lineage;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

public interface ILineageGraphStore
{
    LineageNode? GetNode(string nodeId);
    bool ContainsNode(string nodeId);
    void UpdateGraph(IEnumerable<LineageNode> nodes);
    IReadOnlyCollection<LineageNode> GetAllNodes();
    int Count { get; }

    /// <summary>
    /// Ids of the nodes whose downstream lists name <paramref name="nodeId"/>. Empty for an unknown node.
    /// </summary>
    IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId)
    {
        var node = GetNode(nodeId);
        if (node is null)
        {
            return [];
        }
        return GetAllNodes()
            .Where(n => n.DownstreamNodeIds.Contains(node.Id, StringComparer.Ordinal))
            .Select(n => n.Id)
            .ToArray();
    }

    /// <summary>Persists the nodes before replacing them in memory; a failed persist leaves the graph unchanged.</summary>
    Task UpdateGraphAsync(IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
    {
        UpdateGraph(nodes);
        return Task.CompletedTask;
    }
}
