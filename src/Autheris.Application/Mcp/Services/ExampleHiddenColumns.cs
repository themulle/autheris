namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Model;

/// <summary>
/// The columns an example query must not name for a caller. They come from the catalog metadata, never from the GraphQL mapping, so the rule
/// is the same for tables with and without a mapping. Shared by <c>describe_dataset</c>, <c>get_golden_queries</c> and the examples resource.
/// </summary>
internal static class ExampleHiddenColumns
{
    /// <summary>The columns of a caller-visible table that the visibility filter withheld or that are hidden from discovery, plus <paramref name="hiddenText"/>.</summary>
    public static HashSet<string> Of(TableMetadata visibleTable, IReadOnlySet<string>? hiddenText = null)
    {
        var hidden = new HashSet<string>(visibleTable.WithheldColumns, StringComparer.OrdinalIgnoreCase);
        hidden.UnionWith(visibleTable.Columns.Where(static c => c.DiscoveryHidden).Select(static c => c.ColumnName));
        hidden.UnionWith(hiddenText ?? new HashSet<string>());
        return hidden;
    }

    /// <summary>The columns of a caller-visible table that may be named: its columns without the hidden ones.</summary>
    public static IReadOnlySet<string> ShownColumnsOf(TableMetadata visibleTable)
    {
        var shown = visibleTable.Columns.Select(static c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        shown.ExceptWith(Of(visibleTable));
        return shown;
    }

    /// <summary>
    /// Hidden-text columns plus every column of the full table that the discovery object does not show; <c>null</c> without the full column
    /// list (no example can be proven safe then).
    /// </summary>
    public static HashSet<string>? Of(TableMetadata? fullTable, DiscoveryObject obj, IReadOnlySet<string> hiddenText)
    {
        if (fullTable is null)
        {
            return null;
        }

        var hidden = new HashSet<string>(hiddenText, StringComparer.OrdinalIgnoreCase);
        var shown = DiscoveryColumnVisibility.VisibleColumns(obj).Select(static c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        hidden.UnionWith(fullTable.Columns.Select(static c => c.ColumnName).Where(n => !shown.Contains(n)));
        return hidden;
    }
}
