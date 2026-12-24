namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class CatalogSearchEngine
{
    /// <summary>Attempts of one retry run and the delay before the first one (it grows by this amount per attempt).</summary>
    internal const int EmbeddingRetryAttempts = 3;
    internal static readonly TimeSpan EmbeddingRetryDelay = TimeSpan.FromSeconds(30);

    private readonly object _retryLock = new();
    private readonly Dictionary<TableIdentifier, TableMetadata> _tablesWithoutVector = [];
    private int _retryAttempts;
    private DateTimeOffset _retryDueUtc;

    /// <summary>
    /// A document whose embedding could not be computed is indexed by keywords only. This notes such tables; the warmup loop calls
    /// <see cref="RetryMissingVectorsAsync"/>, which retries their vectors a bounded number of times without the build waiting for the endpoint.
    /// </summary>
    private void ScheduleMissingVectorRetry(PreparedDocument[] docs, ReadOnlyMemory<float>[] vectors)
    {
        if (!IsVectorSearchAvailable())
        {
            return;
        }

        lock (_retryLock)
        {
            var added = false;
            for (var i = 0; i < docs.Length; i++)
            {
                if (vectors[i].IsEmpty)
                {
                    added |= !_tablesWithoutVector.ContainsKey(docs[i].Table.Identifier);
                    _tablesWithoutVector[docs[i].Table.Identifier] = docs[i].Table;
                }
                else
                {
                    _tablesWithoutVector.Remove(docs[i].Table.Identifier);
                }
            }

            if (_tablesWithoutVector.Count == 0)
            {
                _retryAttempts = 0;
            }
            else if (added)
            {
                _retryAttempts = 0;
                _retryDueUtc = _timeProvider.GetUtcNow() + EmbeddingRetryDelay;
            }
        }
    }

    /// <summary>Retries the missing vectors when an attempt is due (at most <see cref="EmbeddingRetryAttempts"/> times per set of tables).</summary>
    public async Task RetryMissingVectorsAsync(CancellationToken ct = default)
    {
        lock (_retryLock)
        {
            if (_tablesWithoutVector.Count == 0 || _retryAttempts >= EmbeddingRetryAttempts || _timeProvider.GetUtcNow() < _retryDueUtc)
            {
                return;
            }

            _retryAttempts++;
            _retryDueUtc = _timeProvider.GetUtcNow() + (EmbeddingRetryDelay * (_retryAttempts + 1));
        }

        var tables = TablesStillWithoutVector();
        if (tables.Count == 0)
        {
            return;
        }

        try
        {
            await ApplyDeltaAsync(tables, [], ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Catalog search: retry of the missing embeddings failed.");
        }
    }

    /// <summary>Tables that are still indexed from the same metadata and still have no vector (a newer version of a table brings its own).</summary>
    private List<TableMetadata> TablesStillWithoutVector()
    {
        var snapshot = Volatile.Read(ref _currentSnapshot);
        var result = new List<TableMetadata>();
        lock (_retryLock)
        {
            foreach (var (id, table) in _tablesWithoutVector.ToArray())
            {
                if (snapshot is null ||
                    !snapshot.MetadataMap.TryGetValue(id, out var indexed) || !ReferenceEquals(indexed, table) ||
                    snapshot.VectorIndex.TryGetVector(id, out var vector) && !vector.IsEmpty)
                {
                    _tablesWithoutVector.Remove(id);
                    continue;
                }

                result.Add(table);
            }
        }

        return result;
    }
}
