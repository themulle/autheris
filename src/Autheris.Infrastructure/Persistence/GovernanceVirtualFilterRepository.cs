namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;

/// <summary>
/// Virtual filters in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="IVirtualFilterRepository"/>.
/// </summary>
public sealed class GovernanceVirtualFilterRepository(IGovernanceDbSession session) : IVirtualFilterRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await VirtualFilterStore.LoadSnapshotAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<long> GetGenerationAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await VirtualFilterStore.GetGenerationAsync(conn, ct).ConfigureAwait(false);
    }

    public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) =>
        changes.IsEmpty
            ? Task.CompletedTask
            : _session.WriteWithAuditAsync(
                async (c, tx) =>
                {
                    await VirtualFilterStore.ApplyAsync(c, tx, changes, ct).ConfigureAwait(false);
                    return true;
                },
                static _ => true,
                changes.AuditEntries,
                ct);
}
