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

    public LineageNode? GetNode(string nodeId) =>
        nodeId is not null && _snapshot.Nodes.TryGetValue(nodeId, out var node) ? node : null;

    public bool ContainsNode(string nodeId) => nodeId is not null && _snapshot.Nodes.ContainsKey(nodeId);

    /// <summary>The upstream ids of a node from the reverse index.</summary>
    public IReadOnlyCollection<string> GetUpstreamNodeIds(string nodeId) =>
        nodeId is not null && _snapshot.Upstream.TryGetValue(nodeId, out var upstream) ? upstream : [];

    /// <summary>Replaces the graph with <paramref name="nodes"/>; an empty ingestion leaves the graph as it is.</summary>
    public void UpdateGraph(IEnumerable<LineageNode> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        Merge(nodes.ToList());
    }

    /// <summary>Persists <paramref name="nodes"/> first; the in-memory graph changes only after the write succeeded.</summary>
    public async Task UpdateGraphAsync(IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var incoming = nodes.ToList();
        if (incoming.Count > 0)
        {
            await _repository.ReplaceTenantGraphAsync(incoming, ct).ConfigureAwait(false);
        }

        Merge(incoming);
    }

    /// <summary>
    /// Loads the persisted graph once at startup. A graph ingested in this process meanwhile is newer and is kept. A load failure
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
            if (_snapshot.Nodes.Count == 0)
            {
                _snapshot = Snapshot.Build(ToNodeMap(persisted));
            }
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
        var snapshot = Snapshot.Build(ToNodeMap(persisted));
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
        lock (_gate)
        {
            if (incoming.Count > 0)
            {
                var replaced = new Dictionary<string, LineageNode>(StringComparer.Ordinal);
                foreach (var node in incoming)
                {
                    replaced[node.Id] = node;
                }

                _snapshot = Snapshot.Build(replaced);
            }

            _localWrites++;
        }
    }

    private static Dictionary<string, LineageNode> ToNodeMap(IReadOnlyList<LineageNode> nodes)
    {
        var map = new Dictionary<string, LineageNode>(nodes.Count, StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            map.TryAdd(node.Id, node);
        }

        return map;
    }

    /// <summary>One immutable view of the graph: the nodes by id and the reverse index, swapped together.</summary>
    private sealed record Snapshot(
        FrozenDictionary<string, LineageNode> Nodes,
        FrozenDictionary<string, string[]> Upstream)
    {
        public static readonly Snapshot Empty = new(
            FrozenDictionary<string, LineageNode>.Empty,
            FrozenDictionary<string, string[]>.Empty);

        public static Snapshot Build(Dictionary<string, LineageNode> nodes)
        {
            var upstream = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var parent in nodes.Values)
            {
                foreach (var childId in parent.DownstreamNodeIds)
                {
                    // An id that is no node of the graph is no upstream link.
                    if (childId is null || !nodes.ContainsKey(childId))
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
