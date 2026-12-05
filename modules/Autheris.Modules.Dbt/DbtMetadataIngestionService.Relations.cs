namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public partial class DbtMetadataIngestionService
{
    private sealed record ResolvedRelation(
        DbtRelationshipDefinition Definition,
        DbtModelDefinition Parent,
        DbtModelDefinition Child,
        TableIdentifier ParentId,
        TableIdentifier ChildId);

    private readonly record struct RelationNaturalKey(
        TableIdentifier ParentId,
        TableIdentifier ChildId,
        string NormalizedRelationName)
    {
        public static RelationNaturalKey From(TableIdentifier parentId, TableIdentifier childId, string relationName) =>
            new(parentId, childId, (relationName ?? string.Empty).ToUpperInvariant());
    }

    private sealed record PreparedRelationWrite(
        ResolvedRelation Entry,
        TableRelation Relation,
        bool NotUnique);

    private sealed record PreparedRelationsPlan(
        IReadOnlyList<PreparedRelationWrite> Writes,
        HashSet<RelationNaturalKey> DesiredKeys,
        HashSet<TableIdentifier> EligibleChildTables);

    private async Task<PreparedRelationsPlan> PrepareRelationsAsync(
        IReadOnlyList<DbtModelDefinition> models,
        IReadOnlyList<DbtRelationshipDefinition> relationships,
        IReadOnlyDictionary<TableIdentifier, TableMetadata> computedMetadataByTable,
        List<string> warnings,
        CancellationToken ct)
    {
        var eligibleChildTables = new HashSet<TableIdentifier>(models.Count);
        foreach (var model in models)
        {
            eligibleChildTables.Add(model.ToTableIdentifier());
        }

        var lookup = new DbtRelationModelLookup(models);

        // 1. Resolve models (UNKNOWN_MODEL, AMBIGUOUS_MODEL); never a first-wins or last-wins pick.
        var resolved = new List<ResolvedRelation>(relationships.Count);
        foreach (var rel in relationships)
        {
            var failure = lookup.TryResolve(rel, out var parent, out var child);
            if (failure is null && parent is not null && child is not null)
            {
                resolved.Add(new ResolvedRelation(rel, parent, child, parent.ToTableIdentifier(), child.ToTableIdentifier()));
            }
            else
            {
                warnings.Add(SkipWarning(rel, failure ?? "UNKNOWN_MODEL"));
            }
        }

        // 2. Natural-key grouping: a group whose key sets differ is skipped as a whole, never last-wins and
        // independent of manifest order. Entries with identical ordered pairs collapse to one.
        var groups = resolved
            .GroupBy(r => $"{r.ParentId}\u0001{r.ChildId}\u0001{r.Definition.Name}", StringComparer.OrdinalIgnoreCase)
            .ToList();

        var metaCache = new Dictionary<TableIdentifier, TableMetadata?>();
        foreach (var (tableId, updatedMeta) in computedMetadataByTable)
        {
            metaCache[tableId] = updatedMeta;
        }

        var writes = new List<PreparedRelationWrite>(groups.Count);
        var desiredKeys = new HashSet<RelationNaturalKey>();

        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            var entries = group.ToList();
            var distinctKeySets = entries
                .Select(e => string.Join('\u0002', e.Definition.ParentColumns.Zip(e.Definition.ChildColumns, (p, c) => $"{p.ToUpperInvariant()}\u0003{c.ToUpperInvariant()}")))
                .Distinct(StringComparer.Ordinal)
                .Count();

            var firstEntry = entries[0];
            desiredKeys.Add(RelationNaturalKey.From(firstEntry.ParentId, firstEntry.ChildId, firstEntry.Definition.Name));

            if (distinctKeySets > 1)
            {
                warnings.Add(SkipWarning(firstEntry.Definition, "DUPLICATE_RELATION"));
                continue;
            }

            var rel = firstEntry.Definition;
            var parentMeta = await GetStoredAsync(metaCache, firstEntry.ParentId, ct).ConfigureAwait(false);
            var childMeta = await GetStoredAsync(metaCache, firstEntry.ChildId, ct).ConfigureAwait(false);
            var parentColumns = ResolveCanonicalColumns(rel.ParentColumns, parentMeta, firstEntry.Parent);
            var childColumns = ResolveCanonicalColumns(rel.ChildColumns, childMeta, firstEntry.Child);
            if (parentColumns is null || childColumns is null)
            {
                warnings.Add(SkipWarning(rel, "UNKNOWN_COLUMN"));
                continue;
            }

            var notUnique = !IsDeclaredUnique(parentColumns, parentMeta, firstEntry.Parent);
            var tableRel = new TableRelation
            {
                Id = Guid.NewGuid(),
                ParentTableIdentifier = firstEntry.ParentId,
                ChildTableIdentifier = firstEntry.ChildId,
                RelationName = rel.Name,
                JoinKeysParent = parentColumns,
                JoinKeysChild = childColumns,
                Cardinality = RelationCardinality.OneToMany,
                Source = RelationSource.Dbt
                // AllowCrossDataSource is never set by the importer.
            };

            writes.Add(new PreparedRelationWrite(firstEntry, tableRel, notUnique));
        }

        return new PreparedRelationsPlan(writes, desiredKeys, eligibleChildTables);
    }

    private async Task<int> DeleteVanishedDbtRelationsAsync(
        HashSet<TableIdentifier> eligibleChildTables,
        HashSet<RelationNaturalKey> desiredKeys,
        int skippedRelationsTotal,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        if (skippedRelationsTotal > 0 || eligibleChildTables.Count == 0 || _relationRepository is null)
        {
            return 0;
        }

        var existingRelations = await _relationRepository.GetAllRelationsAsync(ct).ConfigureAwait(false);
        if (existingRelations is null || existingRelations.Count == 0)
        {
            return 0;
        }

        var candidates = existingRelations
            .Where(r =>
                r.Source == RelationSource.Dbt &&
                eligibleChildTables.Contains(r.ChildTableIdentifier) &&
                !desiredKeys.Contains(RelationNaturalKey.From(r.ParentTableIdentifier, r.ChildTableIdentifier, r.RelationName)))
            .OrderBy(r => r.ChildTableIdentifier.ToString(), StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.ParentTableIdentifier.ToString(), StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.RelationName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var removed = 0;
        foreach (var existing in candidates)
        {
            ct.ThrowIfCancellationRequested();
            if (!dryRun)
            {
                var deleted = await _relationRepository.DeleteRelationAsync(existing.Id, RelationSource.Dbt, ct).ConfigureAwait(false);
                if (!deleted)
                {
                    continue;
                }
            }

            removed++;
            warnings.Add(
                $"Relation '{DbtIdentifierSanitizer.ForLog(existing.RelationName)}' ({existing.ChildTableIdentifier} -> {existing.ParentTableIdentifier}) removed: {DbtSyncReasonCodes.RelationVanishedFromManifest}");
        }

        return removed;
    }

    private static string SkipWarning(DbtRelationshipDefinition rel, string code) =>
        $"Relation '{DbtIdentifierSanitizer.ForLog(rel.Name)}' ({DbtIdentifierSanitizer.ForLog(rel.ChildModelOrTable)} -> {DbtIdentifierSanitizer.ForLog(rel.ParentModelOrTable)}) skipped: {code}";

    private async Task<TableMetadata?> GetStoredAsync(Dictionary<TableIdentifier, TableMetadata?> cache, TableIdentifier id, CancellationToken ct)
    {
        if (!cache.TryGetValue(id, out var meta))
        {
            meta = await _metadataRepository.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
            cache[id] = meta;
        }

        return meta;
    }

    /// <summary>Canonical catalog names of the key columns: stored metadata when the table is stored, the manifest columns otherwise (dry run). Null when any column is unknown.</summary>
    private static List<string>? ResolveCanonicalColumns(IReadOnlyList<string> requested, TableMetadata? stored, DbtModelDefinition model)
    {
        var result = new List<string>(requested.Count);
        foreach (var name in requested)
        {
            string? canonical;
            if (stored is not null)
            {
                canonical = stored.GetColumn(name)?.ColumnName;
            }
            else
            {
                canonical = model.Columns.TryGetValue(name, out var def) ? def.Name : null;
            }

            if (string.IsNullOrEmpty(canonical))
            {
                return null;
            }

            result.Add(canonical);
        }

        return result;
    }

    /// <summary>True when the parent key columns equal (as a set) the primary key or a unique index, stored or declared in the manifest.</summary>
    private static bool IsDeclaredUnique(IReadOnlyList<string> parentColumns, TableMetadata? stored, DbtModelDefinition model)
    {
        if (stored is not null)
        {
            if (SameSet(parentColumns, stored.PrimaryKeyColumns) || stored.Indexes.Any(i => i.IsUnique && SameSet(parentColumns, i.Columns)))
            {
                return true;
            }
        }

        var declared = model.DeclaredKeys;
        return declared is { Invalid: false } &&
            ((declared.PrimaryKey is not null && SameSet(parentColumns, declared.PrimaryKey)) ||
             declared.UniqueConstraints.Any(u => SameSet(parentColumns, u)));
    }

    private static bool SameSet(IReadOnlyList<string> left, IReadOnlyList<string> right) =>
        left.Count > 0 && left.Count == right.Count &&
        new HashSet<string>(left, StringComparer.OrdinalIgnoreCase).SetEquals(right);
}
