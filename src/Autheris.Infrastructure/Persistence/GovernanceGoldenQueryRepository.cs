namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Infrastructure.Persistence.GoldenQueries;

/// <summary>
/// Golden queries stored in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="IGoldenQueryRepository"/>.
/// </summary>
public sealed class GovernanceGoldenQueryRepository(IGovernanceDbSession session) : IGoldenQueryRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public Task ReplaceForTableAsync(string tableId, GoldenQuerySource source, IReadOnlyList<GoldenQueryStoreEntry> entries, CancellationToken ct = default) =>
        GoldenQueryStoreOperations.ReplaceForTableAsync(_session, tableId, source, entries, ct);

    public Task<IReadOnlyList<GoldenQueryStoreRecord>> GetAllEntriesAsync(CancellationToken ct = default) =>
        GoldenQueryStoreOperations.GetAllEntriesAsync(_session, ct);
}
