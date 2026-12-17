namespace Autheris.Infrastructure.Persistence.Docs;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Docs.Interfaces;

/// <summary>
/// Documents and doc links in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>, registered
/// directly on <see cref="IDocumentRepository"/> and <see cref="IDocLinkRepository"/>.
/// </summary>
public sealed class GovernanceDocumentStore(IGovernanceDbSession session) : IDocumentRepository, IDocLinkRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public Task<DocWriteOutcome> CreateAsync(DocRecord record, DocQuota quota, CancellationToken ct = default)
        => CreateManyAsync([record ?? throw new ArgumentNullException(nameof(record))], quota ?? throw new ArgumentNullException(nameof(quota)), ct);

    public Task<DocWriteOutcome> UpsertOfficialManyAsync(IReadOnlyList<DocRecord> records, CancellationToken ct = default)
        => DocumentStoreOperations.UpsertOfficialManyAsync(_session, records ?? throw new ArgumentNullException(nameof(records)), ct);

    public Task<DocWriteOutcome> CreateManyAsync(IReadOnlyList<DocRecord> records, DocQuota quota, CancellationToken ct = default)
        => DocumentStoreOperations.CreateManyAsync(_session, records ?? throw new ArgumentNullException(nameof(records)), quota ?? throw new ArgumentNullException(nameof(quota)), ct);

    public Task<DocWriteOutcome> ReplaceAsync(DocRecord record, long? expectedVersion, DocQuota quota, CancellationToken ct = default)
        => DocumentStoreOperations.ReplaceAsync(_session, record ?? throw new ArgumentNullException(nameof(record)), expectedVersion, quota ?? throw new ArgumentNullException(nameof(quota)), ct);

    public Task<DocWriteOutcome> DeleteAsync(DocKey key, long? expectedVersion, DateTimeOffset deletedAt, CancellationToken ct = default)
        => DocumentStoreOperations.DeleteAsync(_session, key ?? throw new ArgumentNullException(nameof(key)), expectedVersion, deletedAt, ct);

    public Task<DocRecord?> GetAsync(DocKey key, CancellationToken ct = default)
        => DocumentStoreOperations.GetAsync(_session, key ?? throw new ArgumentNullException(nameof(key)), ct);

    public Task<IReadOnlyList<DocRecord>> ReadChangedSinceAsync(DateTimeOffset? since, CancellationToken ct = default)
        => DocumentStoreOperations.ReadChangedSinceAsync(_session, since, ct);

    public Task<int> PurgeTombstonesAsync(DateTimeOffset cutoff, CancellationToken ct = default)
        => DocumentStoreOperations.PurgeTombstonesAsync(_session, cutoff, ct);

    public Task<DocUsage> GetUsageAsync(CancellationToken ct = default)
        => DocumentStoreOperations.GetUsageAsync(_session, ct);

    public Task<bool?> SetDiscoveryHiddenAsync(DocKey key, bool hidden, DateTimeOffset at, CancellationToken ct = default)
        => DocumentStoreOperations.SetDiscoveryHiddenAsync(_session, key ?? throw new ArgumentNullException(nameof(key)), hidden, at, ct);

    public Task<IReadOnlyList<DocLinkRecord>> ListForTargetsAsync(IReadOnlyList<DocLinkTarget> targets, CancellationToken ct = default)
        => DocLinkOperations.ListForTargetsAsync(_session, targets, ct);

    public Task<IReadOnlyList<DocLinkRecord>> ListForSourceAsync(DocLinkSource source, CancellationToken ct = default)
        => DocLinkOperations.ListForSourceAsync(_session, source, ct);

    public Task ReplaceForSourceAsync(DocLinkSource source, IReadOnlyList<DocLinkTarget> targets, string actor, CancellationToken ct = default)
        => DocLinkOperations.ReplaceForSourceAsync(_session, source, targets, actor, ct);

    public Task<int> DeleteForSourceAsync(DocLinkSource source, CancellationToken ct = default)
        => DocLinkOperations.DeleteForSourceAsync(_session, source, ct);
}
