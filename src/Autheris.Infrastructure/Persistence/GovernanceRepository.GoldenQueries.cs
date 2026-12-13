namespace Autheris.Infrastructure.Persistence;

using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence.GoldenQueries;

public partial class GovernanceRepository : IGoldenQueryRepository
{
    public Task ReplaceForTableAsync(string tableId, GoldenQuerySource source, IReadOnlyList<GoldenQueryStoreEntry> entries, CancellationToken ct = default)
        => GoldenQueryStoreOperations.ReplaceForTableAsync(this, tableId, source, entries, ct);

    public Task<IReadOnlyList<GoldenQueryStoreRecord>> GetAllEntriesAsync(CancellationToken ct = default)
        => GoldenQueryStoreOperations.GetAllEntriesAsync(this, ct);

    internal Task FlushGoldenScopeAsync(CancellationToken ct) => FlushScopePendingAsync(ct);
}
