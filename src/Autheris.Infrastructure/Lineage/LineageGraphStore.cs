namespace Autheris.Infrastructure.Lineage;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Model;

public sealed class LineageGraphStore : ILineageGraphStore
{
    private readonly object _gate = new();
    private readonly ILineageGraphRepository _repository;
    private Snapshot _snapshot = Snapshot.Empty;

    // Counts the merges of this process, so a reload that loaded before a local ingestion never overwrites it.
    private long _localWrites;

    // The persisted graph version the in-memory graph reflects; zero until a load saw a persisted graph.
    private long _loadedVersion;

    public LineageGraphStore()
        : this(NullLineageGraphRepository.Instance)
    {
    }

    public LineageGraphStore(ILineageGraphRepository repository)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    }

    /// <summary>
    /// The node of <paramref name="nodeId"/> without a tenant: the untenanted node, else the node of the lowest tenant group (ordinal).
    /// The graph is keyed by tenant group and node id (like the persisted graph), so tenants that ingested the same catalog table each
    /// keep their node; this unscoped lookup is deterministic and independent of ingest order and restarts.
    /// </summary>
    public LineageNode? GetNode(string nodeId) => Find(_snapshot, nodeId, tenantId: null, scoped: false);

    /// <summary>The node of <paramref name="nodeId"/> in the tenant group of <paramref name="tenantId"/>, else the untenanted node.</summary>
    public LineageNode? GetNode(string nodeId, string? tenantId) => Find(_snapshot, nodeId, tenantId, scoped: true);

    public bool ContainsNode(string nodeId) => _snapshot.Groups.ContainsKey(nodeId);

    /// <summary>The upstream ids of a node from the reverse index, which never links nodes of different tenant groups.</summary>
    public IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId) => Upstream(_snapshot, nodeId, tenantId: null, scoped: false);

    /// <summary>The upstream ids of the node <see cref="GetNode(string, string?)"/> resolves for <paramref name="tenantId"/>.</summary>
    public IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId, string? tenantId) => Upstream(_snapshot, nodeId, tenantId, scoped: true);

    /// <summary>
    /// SEC SR-L-19: replaces the nodes of the tenants present in <paramref name="nodes"/> (untenanted nodes form their own
    /// group) and retains the nodes of all other tenants, so one tenant's ingestion run cannot wipe another tenant's graph.
    /// </summary>
    public void UpdateGraph(IEnumerable<LineageNode> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        Merge(nodes.ToList());
    }

    /// <summary>Persists each tenant group of <paramref name="nodes"/> first; the in-memory graph changes only after every write succeeded.</summary>
    public async Task UpdateGraphAsync(IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var incoming = nodes.ToList();

        foreach (var group in incoming.GroupBy(n => LineageTenantGroup.Of(n.TenantId), StringComparer.Ordinal))
        {
            await _repository.ReplaceTenantGraphAsync(group.Key, group.ToList(), ct).ConfigureAwait(false);
        }

        Merge(incoming);
    }

    /// <summary>
    /// Loads the persisted graph once at startup. Tenant groups ingested in this process meanwhile are newer and are kept. A load failure
    /// leaves the graph as it is (empty after a restart) and returns false.
    /// </summary>
    public async Task<bool> RestoreAsync(CancellationToken ct = default)
    {
        IReadOnlyList<LineageNode> persisted;
        long version;
        try
        {
            version = await _repository.GetGraphVersionAsync(ct).ConfigureAwait(false);
            persisted = await _repository.LoadAllAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }

        lock (_gate)
        {
            _loadedVersion = version;
            var current = _snapshot;
            var ingestedGroups = new HashSet<string?>(current.Nodes.Values.Select(n => LineageTenantGroup.Of(n.TenantId)), StringComparer.Ordinal);
            var merged = new Dictionary<NodeKey, LineageNode>(current.Nodes);
            foreach (var node in persisted)
            {
                if (!ingestedGroups.Contains(LineageTenantGroup.Of(node.TenantId)))
                {
                    merged.TryAdd(NodeKey.Of(node), node);
                }
            }

            _snapshot = Snapshot.Build(merged);
        }

        return true;
    }

    /// <summary>
    /// Reloads the persisted graph when its version moved since the last load, so a replica picks up the ingestion of another replica.
    /// The persisted graph replaces the in-memory graph as a whole (every ingestion of this process was persisted first). A local
    /// ingestion that merged while the load ran wins: the loaded graph is dropped and the next call loads again. Returns true when the
    /// graph was replaced; a load failure propagates and leaves the graph as it is.
    /// </summary>
    public async Task<bool> ReloadIfChangedAsync(CancellationToken ct = default)
    {
        var version = await _repository.GetGraphVersionAsync(ct).ConfigureAwait(false);
        if (version == 0 || version == Volatile.Read(ref _loadedVersion))
        {
            return false;
        }

        var localWrites = Volatile.Read(ref _localWrites);
        var persisted = await _repository.LoadAllAsync(ct).ConfigureAwait(false);
        var nodes = new Dictionary<NodeKey, LineageNode>(persisted.Count);
        foreach (var node in persisted)
        {
            nodes.TryAdd(NodeKey.Of(node), node);
        }

        var snapshot = Snapshot.Build(nodes);
        lock (_gate)
        {
            if (_localWrites != localWrites)
            {
                return false;
            }

            _snapshot = snapshot;
            _loadedVersion = version;
        }

        return true;
    }

    public IReadOnlyCollection<LineageNode> GetAllNodes() => _snapshot.Nodes.Values;

    public int Count => _snapshot.Nodes.Count;

    private void Merge(List<LineageNode> incoming)
    {
        var replacedTenants = new HashSet<string?>(incoming.Select(n => LineageTenantGroup.Of(n.TenantId)), StringComparer.Ordinal);

        lock (_gate)
        {
            var merged = new Dictionary<NodeKey, LineageNode>();
            foreach (var (key, existing) in _snapshot.Nodes)
            {
                if (!replacedTenants.Contains(key.Group))
                {
                    merged[key] = existing;
                }
            }

            foreach (var node in incoming)
            {
                merged[NodeKey.Of(node)] = node;
            }

            _snapshot = Snapshot.Build(merged);
            _localWrites++;
        }
    }

    private static NodeKey? Resolve(Snapshot snapshot, string nodeId, string? tenantId, bool scoped)
    {
        if (nodeId is null || !snapshot.Groups.TryGetValue(nodeId, out var groups))
        {
            return null;
        }

        if (scoped)
        {
            var group = LineageTenantGroup.Of(tenantId);
            if (group is not null && Array.IndexOf(groups, group) >= 0)
            {
                return new NodeKey(group, nodeId);
            }

            return Array.IndexOf(groups, null) >= 0 ? new NodeKey(null, nodeId) : null;
        }

        // The groups are sorted with the untenanted group (null) first.
        return new NodeKey(groups[0], nodeId);
    }

    private static LineageNode? Find(Snapshot snapshot, string nodeId, string? tenantId, bool scoped) =>
        Resolve(snapshot, nodeId, tenantId, scoped) is { } key ? snapshot.Nodes[key] : null;

    private static IReadOnlyCollection<string> Upstream(Snapshot snapshot, string nodeId, string? tenantId, bool scoped) =>
        Resolve(snapshot, nodeId, tenantId, scoped) is { } key && snapshot.Upstream.TryGetValue(key, out var upstream) ? upstream : [];

    /// <summary>The identity of a node in the graph: its tenant group (null when untenanted) and its id, the key of the persisted graph.</summary>
    private readonly record struct NodeKey(string? Group, string Id)
    {
        public static NodeKey Of(LineageNode node) => new(LineageTenantGroup.Of(node.TenantId), node.Id);
    }

    /// <summary>
    /// One immutable view of the graph: the nodes by tenant group and id, the tenant groups of each id, and the per-tenant-group reverse
    /// index, swapped together.
    /// </summary>
    private sealed record Snapshot(
        FrozenDictionary<NodeKey, LineageNode> Nodes,
        FrozenDictionary<string, string?[]> Groups,
        FrozenDictionary<NodeKey, string[]> Upstream)
    {
        public static readonly Snapshot Empty = new(
            FrozenDictionary<NodeKey, LineageNode>.Empty,
            FrozenDictionary<string, string?[]>.Empty,
            FrozenDictionary<NodeKey, string[]>.Empty);

        public static Snapshot Build(Dictionary<NodeKey, LineageNode> nodes)
        {
            var upstream = new Dictionary<NodeKey, List<string>>();
            foreach (var (parentKey, parent) in nodes)
            {
                foreach (var childId in parent.DownstreamNodeIds)
                {
                    // An edge links nodes of one tenant group only; an id that is no node of the parent's group is no upstream link.
                    var childKey = new NodeKey(parentKey.Group, childId);
                    if (childId is null || !nodes.ContainsKey(childKey))
                    {
                        continue;
                    }

                    if (!upstream.TryGetValue(childKey, out var parents))
                    {
                        parents = [];
                        upstream[childKey] = parents;
                    }

                    if (!parents.Contains(parent.Id, StringComparer.Ordinal))
                    {
                        parents.Add(parent.Id);
                    }
                }
            }

            var groups = nodes.Keys
                .GroupBy(k => k.Id, StringComparer.Ordinal)
                .ToFrozenDictionary(
                    g => g.Key,
                    g => g.Select(k => k.Group).OrderBy(group => group, StringComparer.Ordinal).ToArray(),
                    StringComparer.Ordinal);

            return new Snapshot(
                nodes.ToFrozenDictionary(),
                groups,
                upstream.ToFrozenDictionary(kv => kv.Key, kv => kv.Value.ToArray()));
        }
    }
}
