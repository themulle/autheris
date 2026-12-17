namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// App-scoped trusted documents in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>, registered
/// directly on <see cref="ITrustedDocumentRepository"/>.
/// </summary>
public sealed class GovernanceTrustedDocumentRepository(IGovernanceDbSession session) : ITrustedDocumentRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<long> GetTrustedDocumentGenerationAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TrustedDocumentStore.GetGenerationAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<TrustedDocumentStoreSnapshot> LoadTrustedDocumentSnapshotAsync(CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TrustedDocumentStore.LoadSnapshotAsync(conn, ct).ConfigureAwait(false);
    }

    public async Task<TrustedDocumentAppView?> GetTrustedDocumentAppAsync(string appId, CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TrustedDocumentStore.GetAppAsync(conn, appId, ct).ConfigureAwait(false);
    }

    public async Task<TrustedDocumentSetDelta> ReplaceTrustedDocumentVersionAsync(
        string appId, string version, IReadOnlyList<string> origins, IReadOnlyList<string> hashes, int maxActiveVersions, DateTimeOffset at, CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TrustedDocumentStore.ReplaceVersionAsync(conn, _session.Dialect, appId, version, origins, hashes, maxActiveVersions, at, ct).ConfigureAwait(false);
    }

    public async Task<TrustedDocumentRetireOutcome> RetireTrustedDocumentVersionAsync(string appId, string version, DateTimeOffset at, CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await TrustedDocumentStore.RetireVersionAsync(conn, appId, version, at, ct).ConfigureAwait(false);
    }
}
