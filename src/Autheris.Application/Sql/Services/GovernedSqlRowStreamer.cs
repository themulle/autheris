using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace Autheris.Application.Sql.Services;

/// <summary>
/// Bounded single-producer/single-consumer streaming bridge for governed SQL readers.
/// Ensures producer cancellation and completion are awaited on early consumer exit while
/// propagating non-cancellation producer faults cleanly.
/// </summary>
internal static class GovernedSqlRowStreamer
{
    internal static async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsWithExecutorAsync(
        Func<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>, CancellationToken, Task> executeAsync,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(executeAsync);

        var channel = Channel.CreateBounded<IReadOnlyDictionary<string, object?>>(
            new BoundedChannelOptions(1)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = true,
                AllowSynchronousContinuations = false
            });

        using var producerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var producerToken = producerCts.Token;

        var executionTask = Task.Run(async () =>
        {
            try
            {
                await executeAsync(
                    async (reader, _, token) =>
                    {
                        var columnDescriptions = SqlResultColumns.Describe(reader);
                        var columns = new string[columnDescriptions.Count];
                        for (int i = 0; i < columnDescriptions.Count; i++)
                        {
                            columns[i] = columnDescriptions[i].Name;
                        }

                        while (await reader.ReadAsync(token).ConfigureAwait(false))
                        {
                            var row = new Dictionary<string, object?>(reader.FieldCount, StringComparer.OrdinalIgnoreCase);
                            for (int i = 0; i < reader.FieldCount; i++)
                            {
                                row[columns[i]] = reader.IsDBNull(i) ? null : reader.GetValue(i);
                            }

                            await channel.Writer.WriteAsync(row, token).ConfigureAwait(false);
                        }
                    },
                    producerToken).ConfigureAwait(false);

                channel.Writer.TryComplete();
            }
            catch (Exception ex)
            {
                channel.Writer.TryComplete(ex);
                throw;
            }
        }, CancellationToken.None);

        bool completedEnumerating = false;
        bool consumerFaulted = false;
        await using var enumerator = channel.Reader.ReadAllAsync(ct).GetAsyncEnumerator(ct);
        try
        {
            while (true)
            {
                bool hasNext;
                try
                {
                    hasNext = await enumerator.MoveNextAsync().ConfigureAwait(false);
                }
                catch
                {
                    consumerFaulted = true;
                    throw;
                }

                if (!hasNext)
                {
                    completedEnumerating = true;
                    break;
                }

                yield return enumerator.Current;
            }
        }
        finally
        {
            if (!completedEnumerating)
            {
                await producerCts.CancelAsync().ConfigureAwait(false);
            }

            try
            {
                await executionTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!completedEnumerating && !ct.IsCancellationRequested)
            {
                // Expected when enumeration stops early and we canceled the producer.
            }
            catch (Exception) when (consumerFaulted)
            {
                // Already observed via channel or consumer fault; avoid masking the active exception.
            }
        }
    }
}
