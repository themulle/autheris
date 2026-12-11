namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Common;

internal sealed class InMemoryCatalogChangeStore : ICatalogChangeStore
{
    private readonly Dictionary<(string TenantId, string ObjectId), CatalogObjectVersionRow> _versions = [];
    private readonly Dictionary<string, List<CatalogChangeRecord>> _changesByTenant = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _nextSeqByTenant = new(StringComparer.Ordinal);

    public HashSet<string> ExtraTenantIds { get; } = new(StringComparer.Ordinal);

    /// <summary>Runs at the start of every feed read: lets a test commit a retention purge between a reader's decision and its page read.</summary>
    public Action? BeforeRead { get; set; }

    public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(
        TenantId tenantId,
        CancellationToken ct = default)
    {
        var dict = _versions
            .Where(kv => string.Equals(kv.Key.TenantId, tenantId.Value, StringComparison.Ordinal))
            .ToDictionary(kv => kv.Key.ObjectId, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        return Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(dict);
    }

    public Task<long> ApplyVersionChangesAsync(
        TenantId tenantId,
        IReadOnlyList<CatalogVersionUpsert> upserts,
        DateTimeOffset changedAt,
        CancellationToken ct = default)
    {
        if (!_changesByTenant.TryGetValue(tenantId.Value, out var list))
        {
            list = [];
            _changesByTenant[tenantId.Value] = list;
        }

        var seq = _nextSeqByTenant.TryGetValue(tenantId.Value, out var existingSeq) ? existingSeq : 0L;
        foreach (var change in upserts)
        {
            seq++;
            _versions[(tenantId.Value, change.ObjectId)] = new CatalogObjectVersionRow(
                change.ObjectId,
                change.ContentHash,
                seq,
                change.Removed);
            list.Add(new CatalogChangeRecord(
                change.ObjectId,
                change.Removed ? "removed" : "upsert",
                seq,
                changedAt));
        }

        _nextSeqByTenant[tenantId.Value] = seq;
        return Task.FromResult(seq);
    }

    public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(
        TenantId tenantId,
        long sinceSeq,
        int limit,
        CancellationToken ct = default)
    {
        BeforeRead?.Invoke();
        if (!_changesByTenant.TryGetValue(tenantId.Value, out var all))
        {
            return Task.FromResult(new CatalogChangesFeedResult([], 0));
        }

        // Same contract as the SQL store: one read; a non-zero cursor whose first following change is more than one past it crossed a purge gap.
        var headSeq = _nextSeqByTenant.TryGetValue(tenantId.Value, out var s) ? s : 0L;
        var items = all.Where(c => c.Seq > sinceSeq).OrderBy(c => c.Seq).Take(limit).ToList();
        var expired = sinceSeq > 0 && items.Count > 0 && items[0].Seq > sinceSeq + 1;
        return Task.FromResult(new CatalogChangesFeedResult(items, headSeq, expired));
    }

    /// <summary>Retention purge of one tenant's feed below <paramref name="seqExclusive"/>, keeping the newest change like the SQL store.</summary>
    public void PurgeBelow(string tenantId, long seqExclusive)
    {
        if (_changesByTenant.TryGetValue(tenantId, out var all) && all.Count > 0)
        {
            var newest = all.Max(static c => c.Seq);
            all.RemoveAll(c => c.Seq < seqExclusive && c.Seq < newest);
        }
    }

    public Task<IReadOnlyList<TenantId>> ListKnownTenantIdsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<TenantId>>(_versions.Keys.Select(static k => k.TenantId).Concat(ExtraTenantIds)
            .Distinct(StringComparer.Ordinal).OrderBy(static x => x, StringComparer.Ordinal).Select(static id => new TenantId(id)).ToList());
}
