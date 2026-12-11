namespace Autheris.Application.Lineage;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Durable storage of the lineage graph, so the in-memory <see cref="ILineageGraphStore"/> survives a restart. A write replaces the whole
/// graph of one tenant group (the tenant id, or null for untenanted nodes); a load returns the nodes of every tenant with their tenant id.
/// </summary>
public interface ILineageGraphRepository
{
    Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default);

    Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default);

    /// <summary>
    /// A monotonic version of the whole persisted graph: it grows with every replace of any tenant group, so a replica reloads the graph
    /// when the value moved. Zero means nothing was ever persisted.
    /// </summary>
    Task<long> GetGraphVersionAsync(CancellationToken ct = default);
}

/// <summary>No durable lineage storage: the graph lives in memory until the next ingestion.</summary>
public sealed class NullLineageGraphRepository : ILineageGraphRepository
{
    public static readonly NullLineageGraphRepository Instance = new();

    public Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<LineageNode>>([]);

    public Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default) => Task.CompletedTask;

    public Task<long> GetGraphVersionAsync(CancellationToken ct = default) => Task.FromResult(0L);
}
