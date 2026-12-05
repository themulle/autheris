namespace Autheris.Application.Catalog.External;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

internal enum RelationDirection
{
    Outgoing,
    Incoming
}

/// <summary>One visible relation seen from the subject: <c>Pairs</c> are (column of the subject, column of the target) in key order.</summary>
internal sealed record SelectedRelation(Guid RelationId, TableMetadata Target, IReadOnlyList<(string From, string To)> Pairs, string Kind);

/// <summary>Stable sort position of a relation row: kind rank, display key, target table id, relation id (empty when grouped).</summary>
internal readonly record struct RelationSortKey(int Rank, string DisplayKey, string TableId, string RelationId)
{
    public static int Compare(RelationSortKey a, RelationSortKey b)
    {
        var c = a.Rank.CompareTo(b.Rank);
        if (c != 0)
        {
            return c;
        }

        c = string.CompareOrdinal(a.DisplayKey, b.DisplayKey);
        if (c != 0)
        {
            return c;
        }

        c = string.CompareOrdinal(a.TableId, b.TableId);
        return c != 0 ? c : string.CompareOrdinal(a.RelationId, b.RelationId);
    }
}

internal sealed record RelationRow(
    RelationSortKey Key,
    TableMetadata Target,
    string Kind,
    IReadOnlyList<IReadOnlyList<(string From, string To)>> KeySets);

/// <summary>
/// Pure selection of the relations of one table that a caller may see. A relation is kept only when the other table is
/// active and visible to the caller and every key column is visible on both sides; anything else is dropped (fail closed).
/// </summary>
internal static class ExternalCatalogRelationSelector
{
    internal const int MaxRelationTargets = 1024;
    internal const int DisplayKeyLength = 32;

    public static (IReadOnlyList<SelectedRelation> Outgoing, IReadOnlyList<SelectedRelation> Incoming) Select(
        CatalogSnapshot snapshot,
        TableMetadata subject,
        IReadOnlySet<string> ownVisibleColumns,
        IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>> visibleTargetColumns)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(ownVisibleColumns);
        ArgumentNullException.ThrowIfNull(visibleTargetColumns);

        var outgoing = new List<SelectedRelation>();
        var incoming = new List<SelectedRelation>();
        var subjectId = subject.Table.Id;
        foreach (var relation in NormalizedRelations(snapshot, subjectId))
        {
            if (relation.ChildTableId == subjectId)
            {
                var kept = TryBuild(snapshot, relation, subject, outgoingDirection: true, ownVisibleColumns, visibleTargetColumns);
                if (kept is not null)
                {
                    outgoing.Add(kept);
                }
            }

            if (relation.ParentTableId == subjectId)
            {
                var kept = TryBuild(snapshot, relation, subject, outgoingDirection: false, ownVisibleColumns, visibleTargetColumns);
                if (kept is not null)
                {
                    incoming.Add(kept);
                }
            }
        }

        return (outgoing, incoming);
    }

    /// <summary>The distinct other tables of the subject's relations (never the subject itself), ordered by table id and capped.</summary>
    public static IReadOnlyCollection<TableIdentifier> CandidateTargets(CatalogSnapshot snapshot, TableMetadata subject, int max)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(subject);
        var subjectId = subject.Table.Id;
        var others = new SortedDictionary<Guid, TableIdentifier>();
        foreach (var relation in NormalizedRelations(snapshot, subjectId))
        {
            var otherId = relation.ChildTableId == subjectId ? relation.ParentTableId : relation.ChildTableId;
            if (otherId != subjectId && TryResolveActive(snapshot, otherId) is { } other)
            {
                others[otherId] = other.Identifier;
            }
        }

        return others.Values.Take(Math.Max(0, max)).ToList();
    }

    public static IReadOnlyList<SelectedRelation> Filter(IReadOnlyList<SelectedRelation> relations, string? q)
    {
        var needle = q?.Trim();
        if (string.IsNullOrEmpty(needle))
        {
            return relations;
        }

        return relations.Where(r => Matches(r, needle)).ToList();
    }

    /// <summary>Orders the relations; with <paramref name="groupByTarget"/> one row per target carries every key set.</summary>
    public static IReadOnlyList<RelationRow> ToRows(IReadOnlyList<SelectedRelation> relations, bool groupByTarget)
    {
        var rows = new List<RelationRow>(relations.Count);
        if (groupByTarget)
        {
            foreach (var group in relations.GroupBy(static r => r.Target.Table.Id))
            {
                var ordered = group.OrderBy(static r => r.RelationId.ToString("N"), StringComparer.Ordinal).ToList();
                var first = ordered[0];
                rows.Add(new RelationRow(
                    BuildKey(first, relationId: string.Empty),
                    first.Target,
                    first.Kind,
                    ordered.Select(static r => r.Pairs).ToList()));
            }
        }
        else
        {
            foreach (var r in relations)
            {
                rows.Add(new RelationRow(BuildKey(r, r.RelationId.ToString("N")), r.Target, r.Kind, [r.Pairs]));
            }
        }

        rows.Sort(static (a, b) => RelationSortKey.Compare(a.Key, b.Key));
        return rows;
    }

    public static ExternalCatalogRelationDto ToDto(RelationRow row, bool grouped)
    {
        var id = row.Target.Identifier;
        var display = string.IsNullOrWhiteSpace(row.Target.Table.DisplayName) ? null : row.Target.Table.DisplayName;
        var target = new ExternalCatalogRelationTargetDto(id.ToString(), id.Domain, id.Schema, id.TableName, display);
        var keySets = row.KeySets.Select(static k => (IReadOnlyList<ExternalCatalogRelationColumnPairDto>)k
            .Select(static p => new ExternalCatalogRelationColumnPairDto(p.From, p.To)).ToList()).ToList();
        return new ExternalCatalogRelationDto(target, row.Kind, keySets[0], grouped ? keySets : null);
    }

    private static bool Matches(SelectedRelation r, string needle)
    {
        if (r.Target.Identifier.TableName.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || (r.Target.Table.DisplayName?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false))
        {
            return true;
        }

        foreach (var (from, to) in r.Pairs)
        {
            if (from.Contains(needle, StringComparison.OrdinalIgnoreCase) || to.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static RelationSortKey BuildKey(SelectedRelation r, string relationId)
    {
        var rank = string.Equals(r.Kind, ExternalCatalogRelationKinds.ForeignKey, StringComparison.Ordinal) ? 0 : 1;
        var raw = string.IsNullOrWhiteSpace(r.Target.Table.DisplayName) ? r.Target.Identifier.TableName : r.Target.Table.DisplayName;
        return new RelationSortKey(rank, NormalizeDisplayKey(raw), r.Target.Table.Id.ToString("N"), relationId);
    }

    internal static string NormalizeDisplayKey(string raw)
    {
        var upper = raw.ToUpperInvariant().Replace('\u001f', ' ');
        if (upper.Length <= DisplayKeyLength)
        {
            return upper;
        }

        var length = char.IsHighSurrogate(upper[DisplayKeyLength - 1]) ? DisplayKeyLength - 1 : DisplayKeyLength;
        return upper[..length];
    }

    private static IEnumerable<TableRelation> NormalizedRelations(CatalogSnapshot snapshot, Guid subjectId)
    {
        var seen = new HashSet<Guid>();
        foreach (var map in new[] { snapshot.RelationsByChildTableId, snapshot.RelationsByParentTableId })
        {
            if (!map.TryGetValue(subjectId, out var list))
            {
                continue;
            }

            foreach (var stored in list)
            {
                if (stored is null || !seen.Add(stored.Id))
                {
                    continue;
                }

                yield return stored.Cardinality == RelationCardinality.ManyToOne ? stored.Inverted() : stored;
            }
        }
    }

    private static TableMetadata? TryResolveActive(CatalogSnapshot snapshot, Guid tableId) =>
        snapshot.OrdinalById.TryGetValue(tableId, out var ordinal) && snapshot.Tables[ordinal] is { Table.IsActive: true } table
            ? table
            : null;

    private static SelectedRelation? TryBuild(
        CatalogSnapshot snapshot,
        TableRelation relation,
        TableMetadata subject,
        bool outgoingDirection,
        IReadOnlySet<string> ownVisibleColumns,
        IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>> visibleTargetColumns)
    {
        var ownKeys = outgoingDirection ? relation.JoinKeysChild : relation.JoinKeysParent;
        var otherKeys = outgoingDirection ? relation.JoinKeysParent : relation.JoinKeysChild;
        if (ownKeys is null || otherKeys is null || ownKeys.Count == 0 || ownKeys.Count != otherKeys.Count)
        {
            return null;
        }

        var otherId = outgoingDirection ? relation.ParentTableId : relation.ChildTableId;
        var other = TryResolveActive(snapshot, otherId);
        if (other is null)
        {
            return null;
        }

        IReadOnlySet<string>? otherColumns;
        if (otherId == subject.Table.Id)
        {
            otherColumns = ownVisibleColumns;
        }
        else if (!visibleTargetColumns.TryGetValue(other.Identifier, out otherColumns))
        {
            return null;
        }

        var pairs = new List<(string From, string To)>(ownKeys.Count);
        for (var i = 0; i < ownKeys.Count; i++)
        {
            var from = ownKeys[i];
            var to = otherKeys[i];
            if (string.IsNullOrWhiteSpace(from) || string.IsNullOrWhiteSpace(to)
                || !ownVisibleColumns.Contains(from) || !otherColumns.Contains(to))
            {
                return null;
            }

            pairs.Add((from, to));
        }

        return new SelectedRelation(relation.Id, other, pairs, ExternalCatalogRelationKinds.ForeignKey);
    }
}
