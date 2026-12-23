namespace Autheris.Application.Sql.Federation.KeySet;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// Key batching, distinct key streaming, and bounds clamping.
/// Enforces MaxKeySetKeys <= 2000, MaxKeySetBatches <= 10, SQL Server parameter ceiling <= 2090.
/// </summary>
public static class KeyBatcher
{
    public const int SqlServerParameterLimit = 2090;
    public const int OracleParameterLimit = 1000;
    public const int DefaultMaxKeys = 2000;
    public const int DefaultMaxBatches = 10;
    public const int DefaultBatchSize = 500;

    /// <summary>
    /// Streams distinct, non-null join key values from staged row dictionaries.
    /// Preserves ordinal string comparison semantics and skips nulls/DBNull.
    /// </summary>
    public static IReadOnlyList<object> ExtractDistinctKeys(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        string keyColumn)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyColumn);

        if (rows.Count == 0)
        {
            return Array.Empty<object>();
        }

        var distinctKeys = new List<object>();
        var seenKeys = new HashSet<object>(new KeyEqualityComparer());

        foreach (var row in rows)
        {
            if (!TryGetColumnValue(row, keyColumn, out var val) || val is null or DBNull)
            {
                continue;
            }

            Paging.NumericKeyGuard.EnsureExact(val);
            if (seenKeys.Add(val))
            {
                distinctKeys.Add(val);
            }
        }

        return distinctKeys;
    }

    /// <summary>
    /// Resolves the effective batch size clamped against dialect parameter ceilings.
    /// </summary>
    public static int ResolveBatchSize(DatabaseDialect dialect, int configuredBatchSize, int columnsPerKey = 1)
    {
        int dialectCeiling = dialect switch
        {
            DatabaseDialect.SqlServer => SqlServerParameterLimit,
            DatabaseDialect.Oracle => OracleParameterLimit,
            _ => SqlServerParameterLimit // Safe default ceiling across all dialects
        };

        int cols = Math.Max(1, columnsPerKey);
        int maxKeysForDialect = Math.Max(1, dialectCeiling / cols);
        int requested = configuredBatchSize > 0 ? configuredBatchSize : DefaultBatchSize;

        return Math.Max(1, Math.Min(requested, maxKeysForDialect));
    }

    /// <summary>
    /// Checks whether extracted key count and resulting batch count stay within bounds.
    /// </summary>
    public static bool IsWithinBounds(
        int keyCount,
        int batchCount,
        int maxKeys = DefaultMaxKeys,
        int maxBatches = DefaultMaxBatches)
    {
        return keyCount <= maxKeys && batchCount <= maxBatches;
    }

    /// <summary>
    /// Partitions keys into batches of at most <paramref name="batchSize"/>. Text keys that a case- or trailing-space-insensitive source
    /// could treat as equal (<c>'a'</c>, <c>'A'</c>, <c>'a '</c>) always share a batch: split across batches, such a source would return
    /// the rows of both spellings once per batch. A group larger than <paramref name="batchSize"/> forms one oversized batch, which the
    /// caller must refuse (see <see cref="ExceedsBatchSize"/>).
    /// </summary>
    public static IReadOnlyList<IReadOnlyList<object>> CreateBatches(
        IReadOnlyList<object> keys,
        int batchSize)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (batchSize <= 0) throw new ArgumentOutOfRangeException(nameof(batchSize), "Batch size must be greater than zero.");

        if (keys.Count == 0)
        {
            return Array.Empty<IReadOnlyList<object>>();
        }

        if (TryGroupByTolerantEquality(keys) is { } groups)
        {
            var grouped = new List<IReadOnlyList<object>>();
            var current = new List<object>();
            foreach (var group in groups)
            {
                if (current.Count > 0 && current.Count + group.Count > batchSize)
                {
                    grouped.Add(current);
                    current = new List<object>();
                }

                current.AddRange(group);
            }

            if (current.Count > 0)
            {
                grouped.Add(current);
            }

            return grouped;
        }

        var batches = new List<IReadOnlyList<object>>((keys.Count + batchSize - 1) / batchSize);
        for (int offset = 0; offset < keys.Count; offset += batchSize)
        {
            int count = Math.Min(batchSize, keys.Count - offset);
            var batch = new object[count];
            for (int i = 0; i < count; i++)
            {
                batch[i] = keys[offset + i];
            }
            batches.Add(batch);
        }

        return batches;
    }

    /// <summary>True when a batch holds more keys than <paramref name="batchSize"/> (an inseparable group of tolerant-equal keys).</summary>
    public static bool ExceedsBatchSize(IReadOnlyList<IReadOnlyList<object>> batches, int batchSize) =>
        batches.Any(b => b.Count > batchSize);

    /// <summary>The keys grouped by their tolerant text form, in first-seen order; null when no two keys collide (the plain split applies).</summary>
    private static List<List<object>>? TryGroupByTolerantEquality(IReadOnlyList<object> keys)
    {
        var groups = new List<List<object>>(keys.Count);
        var byText = new Dictionary<string, List<object>>(StringComparer.Ordinal);
        bool collided = false;
        foreach (var key in keys)
        {
            if (key is string text)
            {
                var tolerant = text.TrimEnd().ToUpperInvariant();
                if (byText.TryGetValue(tolerant, out var existing))
                {
                    existing.Add(key);
                    collided = true;
                    continue;
                }

                var group = new List<object> { key };
                byText[tolerant] = group;
                groups.Add(group);
            }
            else
            {
                groups.Add([key]);
            }
        }

        return collided ? groups : null;
    }

    private static bool TryGetColumnValue(IReadOnlyDictionary<string, object?> row, string columnName, out object? value)
    {
        if (row.TryGetValue(columnName, out value))
        {
            return true;
        }

        foreach (var (k, v) in row)
        {
            if (string.Equals(k, columnName, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    private sealed class KeyEqualityComparer : IEqualityComparer<object>
    {
        public new bool Equals(object? x, object? y)
        {
            if (ReferenceEquals(x, y)) return true;
            if (x is null || y is null) return false;

            if (x is string sx && y is string sy)
            {
                return string.Equals(sx, sy, StringComparison.Ordinal);
            }

            return x.Equals(y);
        }

        public int GetHashCode(object obj)
        {
            if (obj is string s)
            {
                return StringComparer.Ordinal.GetHashCode(s);
            }

            return obj.GetHashCode();
        }
    }
}
