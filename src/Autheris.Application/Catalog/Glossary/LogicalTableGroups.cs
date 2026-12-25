namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// Groups the copies of one logical table. It only ever gets tables the caller may discover, so a copy that is not visible has no influence on which
/// table stands for the group, on the order or on the number of results.
/// </summary>
internal static class LogicalTableGroups
{
    /// <summary>The most copies listed for one table.</summary>
    public const int MaxCopies = 50;

    /// <summary>
    /// One table per logical table, at the place of its best match: the main copy when it matched, else the best match that is not a technical table.
    /// Technical tables follow all others.
    /// </summary>
    public static List<TableMetadata> Collapse(List<TableMetadata> matched)
    {
        if (!matched.Exists(static t => t.Glossary is { } g && (g.GroupKey is not null || g.Role == GlossaryTableRole.Technical)))
        {
            return matched;
        }

        var result = new List<TableMetadata>(matched.Count);
        var places = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var table in matched)
        {
            if (table.Glossary?.GroupKey is not { } key)
            {
                result.Add(table);
            }
            else if (!places.TryGetValue(key, out var place))
            {
                places[key] = result.Count;
                result.Add(table);
            }
            else if (Preference(table) < Preference(result[place]))
            {
                result[place] = table;
            }
        }

        return [.. result.OrderBy(static t => t.Glossary?.Role == GlossaryTableRole.Technical)];
    }

    /// <summary>The other copies of <paramref name="table"/> among <paramref name="visible"/>, the main copy first.</summary>
    public static List<TableMetadata> CopiesOf(TableMetadata table, IEnumerable<TableMetadata> visible) => table.Glossary?.GroupKey is not { } key
        ? []
        :
        [
            .. visible.Where(t => t.Glossary?.GroupKey is { } other && string.Equals(other, key, StringComparison.Ordinal) && t.Identifier != table.Identifier)
                .OrderBy(Preference)
                .ThenBy(static t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase)
                .Take(MaxCopies),
        ];

    private static int Preference(TableMetadata table) => table.Glossary?.Role switch
    {
        GlossaryTableRole.Main => 0,
        GlossaryTableRole.Technical => 2,
        _ => 1,
    };
}
