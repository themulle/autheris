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
    /// Ids of the nodes whose downstream lists name <paramref name="nodeId"/>, restricted to the node's tenant group (the same tenant, or
    /// untenanted with untenanted): another tenant's manifest never adds an upstream. Empty for an unknown node.
    /// </summary>
    IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId)
    {
        var node = GetNode(nodeId);
        if (node is null)
        {
            return [];
        }

        var tenant = LineageTenantGroup.Of(node.TenantId);
        return GetAllNodes()
            .Where(n => string.Equals(LineageTenantGroup.Of(n.TenantId), tenant, StringComparison.Ordinal) &&
                        n.DownstreamNodeIds.Contains(node.Id, StringComparer.Ordinal))
            .Select(n => n.Id)
            .ToArray();
    }

    /// <summary>Persists the nodes (per tenant group) before replacing them in memory; a failed persist leaves the graph unchanged.</summary>
    Task UpdateGraphAsync(IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
    {
        UpdateGraph(nodes);
        return Task.CompletedTask;
    }
}

/// <summary>The tenant group of a lineage node: its tenant id in lower case, or null for an untenanted (legacy) node.</summary>
public static class LineageTenantGroup
{
    public static string? Of(string? tenantId) => string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.ToLowerInvariant();
}
