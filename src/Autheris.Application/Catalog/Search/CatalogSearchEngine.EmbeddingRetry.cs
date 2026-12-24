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
    private bool _embeddingRetryRunning;

    /// <summary>
    /// A document whose embedding could not be computed is indexed by keywords only. This notes such tables and retries their vectors
    /// in the background a bounded number of times, so the build itself never waits for the embedding endpoint.
    /// </summary>
    private void ScheduleMissingVectorRetry(PreparedDocument[] docs, ReadOnlyMemory<float>[] vectors)
    {
        if (!IsVectorSearchAvailable())
        {
            return;
        }

        var start = false;
        lock (_retryLock)
        {
            for (var i = 0; i < docs.Length; i++)
            {
                if (vectors[i].IsEmpty)
                {
                    _tablesWithoutVector[docs[i].Table.Identifier] = docs[i].Table;
                }
                else
                {
                    _tablesWithoutVector.Remove(docs[i].Table.Identifier);
                }
            }

            if (_tablesWithoutVector.Count > 0 && !_embeddingRetryRunning)
            {
                _embeddingRetryRunning = true;
                start = true;
            }
        }

        if (start)
        {
            _ = Task.Run(RetryMissingVectorsAsync);
        }
    }

    private async Task RetryMissingVectorsAsync()
    {
        try
        {
            for (var attempt = 1; attempt <= EmbeddingRetryAttempts; attempt++)
            {
                await Task.Delay(EmbeddingRetryDelay * attempt, _timeProvider).ConfigureAwait(false);
                var tables = TablesStillWithoutVector();
                if (tables.Count == 0)
                {
                    return;
                }

                try
                {
                    await ApplyDeltaAsync(tables, [], CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Catalog search: retry {Attempt} of the missing embeddings failed.", attempt);
                }
            }
        }
        finally
        {
            lock (_retryLock)
            {
                _embeddingRetryRunning = false;
            }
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
