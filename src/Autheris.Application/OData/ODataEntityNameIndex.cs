namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The catalog tables whose OData entity name can depend on other tables. <see cref="ODataEntityNames"/> only compares the candidate
/// names of a table (its base name and its suffixed name, case-insensitively), so tables that share a candidate name form a group, and
/// the name of a table within any set depends only on which members of its group are in that set. A table outside every group always
/// keeps its base name.
/// <para>
/// The index is built from the whole catalog and is independent of the caller; it only says which tables to check. The name itself is
/// still computed over the members the caller can see, so a table the caller cannot see never changes a visible name.
/// </para>
/// </summary>
public sealed class ODataEntityNameIndex
{
    private readonly Dictionary<TableIdentifier, TableMetadata[]> _groupOf;

    private ODataEntityNameIndex(Dictionary<TableIdentifier, TableMetadata[]> groupOf) => _groupOf = groupOf;

    /// <summary>Number of tables that belong to a group (for cache sizing).</summary>
    public int GroupedTableCount => _groupOf.Count;

    public static ODataEntityNameIndex For(IReadOnlyList<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);

        var members = new List<TableMetadata>(tables.Count);
        var seen = new HashSet<TableIdentifier>();
        foreach (var table in tables)
        {
            if (seen.Add(table.Identifier))
            {
                members.Add(table);
            }
        }

        var parent = new int[members.Count];
        for (var i = 0; i < parent.Length; i++)
        {
            parent[i] = i;
        }

        var owner = new Dictionary<string, int>(members.Count * 2, StringComparer.OrdinalIgnoreCase);
        var grouped = false;
        for (var i = 0; i < members.Count; i++)
        {
            var id = members[i].Identifier;
            grouped |= Link(owner, parent, ODataEntityNames.BaseName(id), i);
            grouped |= Link(owner, parent, ODataEntityNames.SuffixedName(id), i);
        }

        var groupOf = new Dictionary<TableIdentifier, TableMetadata[]>();
        if (!grouped)
        {
            return new ODataEntityNameIndex(groupOf);
        }

        var byRoot = new Dictionary<int, List<TableMetadata>>();
        for (var i = 0; i < members.Count; i++)
        {
            var root = Find(parent, i);
            if (!byRoot.TryGetValue(root, out var group))
            {
                byRoot[root] = group = [];
            }

            group.Add(members[i]);
        }

        foreach (var group in byRoot.Values)
        {
            if (group.Count < 2)
            {
                continue;
            }

            var array = group.ToArray();
            foreach (var member in array)
            {
                groupOf[member.Identifier] = array;
            }
        }

        return new ODataEntityNameIndex(groupOf);
    }

    /// <summary>The group of <paramref name="table"/> (including the table itself); false when its name never depends on another table.</summary>
    public bool TryGetGroup(TableIdentifier table, out IReadOnlyList<TableMetadata> group)
    {
        if (_groupOf.TryGetValue(table, out var members))
        {
            group = members;
            return true;
        }

        group = [];
        return false;
    }

    private static bool Link(Dictionary<string, int> owner, int[] parent, string name, int index)
    {
        if (!owner.TryAdd(name, index))
        {
            var a = Find(parent, owner[name]);
            var b = Find(parent, index);
            if (a != b)
            {
                parent[b] = a;
            }

            return true;
        }

        return false;
    }

    private static int Find(int[] parent, int i)
    {
        while (parent[i] != i)
        {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }

        return i;
    }
}
