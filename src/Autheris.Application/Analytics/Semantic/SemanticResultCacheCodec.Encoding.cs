namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using Autheris.Application.Sql;
using Autheris.Application.Sql.ResultCache;

internal static partial class SemanticResultCacheCodec
{
    private const string MetaRowKind = "meta";
    private const string TotalsRowKind = "totals";
    private const string GroupRowKind = "group";
    private const string GroupKeyPrefix = "k:";
    private const string AggregatePrefix = "a:";
    private const int MetaColumnCount = 10;

    internal static bool TryEncode(
        SemanticBackendResult result,
        ResultCacheLimits limits,
        IResultCacheReservation reservation,
        out CachedWebSqlResult? cached,
        out string? reason)
    {
        cached = null;
        reason = null;

        if (result.Groups.Count > limits.MaxRowsPerEntry)
        {
            reason = WebSqlResultCacheReasons.TooLarge;
            return false;
        }

        var groupKeyNames = CollectDistinctKeys(result.Groups, result.Totals, static r => r.GroupKey);
        var aggNames = CollectDistinctKeys(result.Groups, result.Totals, static r => r.Aggregates);

        int dataColCount = 2 + groupKeyNames.Count + aggNames.Count;
        int colCount = Math.Max(MetaColumnCount, dataColCount);

        var names = new string[colCount];
        var fieldTypes = new Type[colCount];
        var dataTypeNames = new string[colCount];
        names[0] = "__kind";
        names[1] = "__count";
        for (int i = 0; i < groupKeyNames.Count; i++)
        {
            names[2 + i] = GroupKeyPrefix + groupKeyNames[i];
        }

        for (int i = 0; i < aggNames.Count; i++)
        {
            names[2 + groupKeyNames.Count + i] = AggregatePrefix + aggNames[i];
        }

        for (int i = 0; i < colCount; i++)
        {
            names[i] ??= "__pad_" + i;
            fieldTypes[i] = typeof(object);
            dataTypeNames[i] = "object";
        }

        int totalRows = 1 + (result.Totals is not null ? 1 : 0) + result.Groups.Count;
        var rows = new object?[totalRows][];
        long sizeBytes = 0;

        // Row 0: backend and aggregation metadata.
        var metaRow = new object?[colCount];
        metaRow[0] = MetaRowKind;
        metaRow[1] = result.BackendName;
        metaRow[2] = result.EnforcementMode;
        metaRow[3] = result.Metadata.MinimumGroupSize;
        metaRow[4] = (int)result.Metadata.Strategy;
        metaRow[5] = result.Metadata.Suppressed;
        metaRow[6] = result.Metadata.SuppressedGroupsCount;
        metaRow[7] = result.Metadata.SuppressedRowsCount;
        metaRow[8] = result.Metadata.MergedIntoOther;
        metaRow[9] = (int)result.Metadata.MinimumGroupSizeSource;
        if (!TryAccountRow(metaRow, limits.MaxEntryBytes, ref sizeBytes, out reason))
        {
            return false;
        }

        rows[0] = metaRow;
        int nextRow = 1;

        if (result.Totals is not null)
        {
            var totalsRow = BuildDataRow(TotalsRowKind, result.Totals, groupKeyNames, aggNames, colCount);
            if (!TryAccountRow(totalsRow, limits.MaxEntryBytes, ref sizeBytes, out reason))
            {
                return false;
            }

            rows[nextRow++] = totalsRow;
        }

        foreach (var group in result.Groups)
        {
            var groupRow = BuildDataRow(GroupRowKind, group, groupKeyNames, aggNames, colCount);
            if (!TryAccountRow(groupRow, limits.MaxEntryBytes, ref sizeBytes, out reason))
            {
                return false;
            }

            rows[nextRow++] = groupRow;
        }

        if (!reservation.TryGrow(sizeBytes))
        {
            reason = WebSqlResultCacheReasons.TooLarge;
            return false;
        }

        var info = new GovernedResultInfo([], ImmutableArray<bool>.Empty);
        cached = new CachedWebSqlResult(info, names, fieldTypes, dataTypeNames, rows, result.Metadata.Truncated, sizeBytes);
        return true;
    }

    internal static bool TryDecode(CachedWebSqlResult cached, out SemanticBackendResult result)
    {
        result = null!;
        if (cached.Rows.Length == 0 || cached.Rows[0].Length < MetaColumnCount || !Equals(cached.Rows[0][0], MetaRowKind))
        {
            return false;
        }

        var metaRow = cached.Rows[0];
        if (metaRow[1] is not string backendName ||
            metaRow[2] is not string enforcementMode ||
            metaRow[3] is not int minGroupSize ||
            metaRow[4] is not int strategyInt ||
            metaRow[5] is not bool suppressed ||
            metaRow[6] is not int suppressedGroupsCount ||
            metaRow[7] is not long suppressedRowsCount ||
            metaRow[8] is not bool mergedIntoOther ||
            metaRow[9] is not int minGroupSizeSourceInt)
        {
            return false;
        }

        var groupKeyCols = new List<(int Index, string Name)>();
        var aggCols = new List<(int Index, string Name)>();
        for (int i = 2; i < cached.Names.Length; i++)
        {
            var colName = cached.Names[i];
            if (colName.StartsWith(GroupKeyPrefix, StringComparison.Ordinal))
            {
                groupKeyCols.Add((i, colName[GroupKeyPrefix.Length..]));
            }
            else if (colName.StartsWith(AggregatePrefix, StringComparison.Ordinal))
            {
                aggCols.Add((i, colName[AggregatePrefix.Length..]));
            }
        }

        AggregationGroupRow? totals = null;
        var groups = new List<AggregationGroupRow>(Math.Max(0, cached.Rows.Length - 1));

        for (int r = 1; r < cached.Rows.Length; r++)
        {
            var row = cached.Rows[r];
            if (row.Length < 2 || row[1] is not long count)
            {
                return false;
            }

            var groupKey = new Dictionary<string, object?>(groupKeyCols.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var (idx, name) in groupKeyCols)
            {
                var cell = row[idx];
                if (cell is not DBNull)
                {
                    groupKey[name] = CloneIfNeeded(cell);
                }
            }

            var aggregates = new Dictionary<string, object?>(aggCols.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var (idx, name) in aggCols)
            {
                var cell = row[idx];
                if (cell is not DBNull)
                {
                    aggregates[name] = CloneIfNeeded(cell);
                }
            }

            var groupRow = new AggregationGroupRow(groupKey, count, aggregates);
            if (Equals(row[0], TotalsRowKind))
            {
                totals = groupRow;
            }
            else if (Equals(row[0], GroupRowKind))
            {
                groups.Add(groupRow);
            }
            else
            {
                return false;
            }
        }

        var metadata = new AggregationMetadata(
            MinimumGroupSize: minGroupSize,
            Strategy: (SmallGroupStrategy)strategyInt,
            Suppressed: suppressed,
            SuppressedGroupsCount: suppressedGroupsCount,
            SuppressedRowsCount: suppressedRowsCount,
            MergedIntoOther: mergedIntoOther,
            Truncated: cached.Truncated,
            MinimumGroupSizeSource: (MinGroupSizeSource)minGroupSizeSourceInt);

        result = new SemanticBackendResult(groups, totals, metadata, backendName, enforcementMode);
        return true;
    }

    private static List<string> CollectDistinctKeys(
        IReadOnlyList<AggregationGroupRow> groups,
        AggregationGroupRow? totals,
        Func<AggregationGroupRow, IReadOnlyDictionary<string, object?>> selector)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();

        if (totals is not null)
        {
            foreach (var key in selector(totals).Keys)
            {
                if (seen.Add(key))
                {
                    ordered.Add(key);
                }
            }
        }

        foreach (var group in groups)
        {
            foreach (var key in selector(group).Keys)
            {
                if (seen.Add(key))
                {
                    ordered.Add(key);
                }
            }
        }

        return ordered;
    }

    private static object?[] BuildDataRow(
        string kind,
        AggregationGroupRow source,
        IReadOnlyList<string> groupKeyNames,
        IReadOnlyList<string> aggNames,
        int colCount)
    {
        var row = new object?[colCount];
        row[0] = kind;
        row[1] = source.Count;

        for (int i = 0; i < groupKeyNames.Count; i++)
        {
            row[2 + i] = source.GroupKey.TryGetValue(groupKeyNames[i], out var v) ? CloneIfNeeded(v) : DBNull.Value;
        }

        int aggOffset = 2 + groupKeyNames.Count;
        for (int i = 0; i < aggNames.Count; i++)
        {
            row[aggOffset + i] = source.Aggregates.TryGetValue(aggNames[i], out var v) ? CloneIfNeeded(v) : DBNull.Value;
        }

        return row;
    }

    private static bool TryAccountRow(object?[] row, long maxEntryBytes, ref long sizeBytes, out string? reason)
    {
        sizeBytes += ResultCacheSizeEstimator.RowBaseBytes(row.Length);
        if (sizeBytes > maxEntryBytes)
        {
            reason = WebSqlResultCacheReasons.TooLarge;
            return false;
        }

        foreach (var cell in row)
        {
            if (!ResultCacheSizeEstimator.TryAdd(cell, ref sizeBytes))
            {
                reason = WebSqlResultCacheReasons.UnsupportedValueType;
                return false;
            }

            if (sizeBytes > maxEntryBytes)
            {
                reason = WebSqlResultCacheReasons.TooLarge;
                return false;
            }
        }

        reason = null;
        return true;
    }

    private static object? CloneIfNeeded(object? value) =>
        value is byte[] bytes ? (byte[])bytes.Clone() : value;
}
