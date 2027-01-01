namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using Autheris.Domain.Model;

/// <summary>
/// An import that must not show a catalog entry holds it back with a source marker of its own. The entry is hidden while the marker or the setting of
/// an administrator hides it, so neither lifts what the other one set.
/// </summary>
public static class CatalogImportHold
{
    /// <summary>
    /// Source marker holding the import that keeps the entry hidden; blank when that import shows it again. The prefix is reserved: a source cannot set
    /// the key, and it is neither shown nor searchable.
    /// </summary>
    public const string MetaKey = "autheris.discovery_hidden_by";

    public static bool Holds(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.SourceMeta is { } meta && meta.TryGetValue(MetaKey, out var by) && !string.IsNullOrWhiteSpace(by);
    }

    /// <summary>For answers that name the hold only when there is one.</summary>
    public static bool? HoldsOrNull(Table? table) => table is not null && Holds(table) ? true : null;

    /// <summary>The source marker for the next write: the stored one with the hold of <paramref name="origin"/> set or lifted.</summary>
    public static IReadOnlyDictionary<string, string>? Apply(Table? stored, string origin, bool hold)
    {
        if (!hold && (stored is null || !Holds(stored)))
        {
            return stored?.SourceMeta;
        }

        var meta = stored?.SourceMeta is { } current ? new Dictionary<string, string>(current, StringComparer.OrdinalIgnoreCase) : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // A write without the key keeps the stored hold, so lifting it is stated.
        meta[MetaKey] = hold ? origin : string.Empty;
        return meta;
    }
}
