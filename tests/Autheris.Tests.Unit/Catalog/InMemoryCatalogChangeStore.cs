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
    private readonly Dictionary<string, CatalogObjectVersionRow> _versions = new(StringComparer.Ordinal);
    private readonly List<CatalogChangeRecord> _changes = [];
    private long _nextSeq;

    /// <summary>Runs at the start of every feed read: lets a test commit a retention purge between a reader's decision and its page read.</summary>
    public Action? BeforeRead { get; set; }

    public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(
        CancellationToken ct = default)
    {
        var dict = _versions.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        return Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(dict);
    }

    public Task<long> ApplyVersionChangesAsync(
        IReadOnlyList<CatalogVersionUpsert> upserts,
        DateTimeOffset changedAt,
        CancellationToken ct = default)
    {
        var seq = _nextSeq;
        foreach (var change in upserts)
        {
            seq++;
            _versions[change.ObjectId] = new CatalogObjectVersionRow(
                change.ObjectId,
                change.ContentHash,
                seq,
                change.Removed);
            _changes.Add(new CatalogChangeRecord(
                change.ObjectId,
                change.Removed ? "removed" : "upsert",
                seq,
                changedAt));
        }

        _nextSeq = seq;
        return Task.FromResult(seq);
    }

    public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(
        long sinceSeq,
        int limit,
        CancellationToken ct = default)
    {
        BeforeRead?.Invoke();
        // Same contract as the SQL store: one read; a non-zero cursor whose first following change is more than one past it crossed a purge gap.
        var headSeq = _nextSeq;
        var items = _changes.Where(c => c.Seq > sinceSeq).OrderBy(c => c.Seq).Take(limit).ToList();
        var expired = sinceSeq > 0 && items.Count > 0 && items[0].Seq > sinceSeq + 1;
        return Task.FromResult(new CatalogChangesFeedResult(items, headSeq, expired));
    }

    /// <summary>Retention purge of the feed below <paramref name="seqExclusive"/>, keeping the newest change like the SQL store.</summary>
    public void PurgeBelow(long seqExclusive)
    {
        if (_changes.Count > 0)
        {
            var newest = _changes.Max(static c => c.Seq);
            _changes.RemoveAll(c => c.Seq < seqExclusive && c.Seq < newest);
        }
    }
}
