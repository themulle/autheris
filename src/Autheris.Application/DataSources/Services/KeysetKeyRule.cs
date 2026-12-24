namespace Autheris.Application.DataSources.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;
using TrinoSqlEngine;

/// <summary>
/// The one rule that decides which key keyset paging may seek on. A declared primary key always qualifies; without one, a unique index
/// qualifies only when every column exists, is not discovery-hidden and is not declared nullable (a seek never matches a NULL key). Cursor
/// channels accept a column whose nullability is undeclared (catalog import does not record it) and refuse a NULL key value when one is read;
/// a channel that cannot check (<c>allowUndeclared</c> false, the WebSQL planner) requires a declared non-nullable column.
/// Eligible indexes are ordered by fewest columns, then declared order.
/// </summary>
public static class KeysetKeyRule
{
    /// <summary>True when the column may hold NULL; metadata without a <c>nullable</c> entry counts as nullable.</summary>
    public static bool IsDeclaredNullable(TableColumn column)
    {
        ArgumentNullException.ThrowIfNull(column);
        if (column.Meta is null || !TryGetMetaValue(column.Meta, "nullable", out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var trimmed = raw.Trim();
        return !(string.Equals(trimmed, "false", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "0", StringComparison.Ordinal)
            || string.Equals(trimmed, "no", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// A seek never matches a NULL key, so no cursor can continue past a row whose key is NULL (a presented cursor with one is refused as invalid):
    /// the issuing side names the columns and the remedy instead of handing out a cursor that can never be used.
    /// </summary>
    public static void EnsureNoNullKey(IReadOnlyDictionary<string, object?> keyValues)
    {
        var nullKeys = keyValues.Where(kvp => kvp.Value is null or DBNull).Select(kvp => kvp.Key).ToList();
        if (nullKeys.Count > 0)
        {
            throw new KeysetStreamingUnavailableException(
                $"KEYSET_STREAMING_UNAVAILABLE: The key column(s) {string.Join(", ", nullKeys)} contain NULL. Declare the key columns as not nullable or declare a primary key.");
        }
    }

    /// <summary>True only when the metadata declares the column nullable.</summary>
    public static bool IsExplicitlyNullable(TableColumn column) =>
        column.Meta is not null && TryGetMetaValue(column.Meta, "nullable", out var raw) && IsDeclaredNullable(column) && !string.IsNullOrWhiteSpace(raw);

    /// <summary>The unique indexes of <paramref name="table"/> that keyset paging may seek on, best first.</summary>
    public static IReadOnlyList<TableIndexDefinition> EligibleUniqueIndexes(TableMetadata table, bool allowUndeclared = false)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.Indexes
            .Where(static i => i is { IsUnique: true, Columns.Count: >= 1 and <= KeysetLimits.MaxKeyColumns })
            .Where(i => i.Columns.All(key => table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, key, StringComparison.OrdinalIgnoreCase)) is { DiscoveryHidden: false } column
                && (allowUndeclared ? !IsExplicitlyNullable(column) : !IsDeclaredNullable(column))))
            .OrderBy(static i => i.Columns.Count)
            .ToList();
    }

    private static bool TryGetMetaValue(IReadOnlyDictionary<string, string> meta, string key, out string? value)
    {
        if (meta.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (var entry in meta)
        {
            if (string.Equals(entry.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = entry.Value;
                return true;
            }
        }

        value = null;
        return false;
    }
}
