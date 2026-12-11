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

    public LineageNode? GetNode(string nodeId)
    {
        return _snapshot.Nodes.GetValueOrDefault(nodeId);
    }

    public bool ContainsNode(string nodeId) => _snapshot.Nodes.ContainsKey(nodeId);

    /// <summary>The upstream ids of a node from the reverse index, which never links nodes of different tenant groups.</summary>
    public IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId)
        => _snapshot.Upstream.TryGetValue(nodeId, out var upstream) ? upstream : [];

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
            var merged = new Dictionary<string, LineageNode>(current.Nodes, StringComparer.Ordinal);
            foreach (var node in persisted)
            {
                if (!ingestedGroups.Contains(LineageTenantGroup.Of(node.TenantId)))
                {
                    merged.TryAdd(node.Id, node);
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
        var nodes = new Dictionary<string, LineageNode>(persisted.Count, StringComparer.Ordinal);
        foreach (var node in persisted)
        {
            nodes.TryAdd(node.Id, node);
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
            var merged = new Dictionary<string, LineageNode>(StringComparer.Ordinal);
            foreach (var existing in _snapshot.Nodes.Values)
            {
                if (!replacedTenants.Contains(LineageTenantGroup.Of(existing.TenantId)))
                {
                    merged[existing.Id] = existing;
                }
            }

            foreach (var node in incoming)
            {
                merged[node.Id] = node;
            }

            _snapshot = Snapshot.Build(merged);
            _localWrites++;
        }
    }

    /// <summary>One immutable view of the graph: the nodes and the per-tenant-group reverse index, swapped together.</summary>
    private sealed record Snapshot(FrozenDictionary<string, LineageNode> Nodes, FrozenDictionary<string, string[]> Upstream)
    {
        public static readonly Snapshot Empty = new(FrozenDictionary<string, LineageNode>.Empty, FrozenDictionary<string, string[]>.Empty);

        public static Snapshot Build(Dictionary<string, LineageNode> nodes)
        {
            var upstream = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var parent in nodes.Values)
            {
                var parentGroup = LineageTenantGroup.Of(parent.TenantId);
                foreach (var childId in parent.DownstreamNodeIds)
                {
                    // An edge to a node of another tenant group, or to an id that is no node, is no upstream link.
                    if (childId is null ||
                        !nodes.TryGetValue(childId, out var child) ||
                        !string.Equals(LineageTenantGroup.Of(child.TenantId), parentGroup, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (!upstream.TryGetValue(childId, out var parents))
                    {
                        parents = [];
                        upstream[childId] = parents;
                    }

                    if (!parents.Contains(parent.Id, StringComparer.Ordinal))
                    {
                        parents.Add(parent.Id);
                    }
                }
            }

            return new Snapshot(
                nodes.ToFrozenDictionary(StringComparer.Ordinal),
                upstream.ToFrozenDictionary(kv => kv.Key, kv => kv.Value.ToArray(), StringComparer.Ordinal));
        }
    }
}
