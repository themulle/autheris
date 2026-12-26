namespace Autheris.Application.Catalog.Discovery;

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class DiscoveryService
{
    /// <summary>
    /// The index hits and the tables that are not indexed yet, split into matches through direct text and matches through source text only. All of them are
    /// tables the caller may discover; which column texts count is verified afterwards.
    /// </summary>
    private (List<TableMetadata> Direct, List<TableMetadata> SourceOnly) SplitByDirectText(
        IReadOnlyList<CatalogSearchHit> hits, List<TableMetadata> unindexed, Dictionary<TableIdentifier, TableMetadata> visibleById, string text)
    {
        var direct = new List<TableMetadata>(hits.Count + unindexed.Count);
        var sourceOnly = new List<TableMetadata>();
        var seen = new HashSet<TableIdentifier>();
        foreach (var hit in hits)
        {
            if (visibleById.TryGetValue(hit.TableIdentifier, out var table) && seen.Add(table.Identifier) && !MatchedFormerTermsOnly(hit, table, text))
            {
                (IsDirectHit(hit, table, text) ? direct : sourceOnly).Add(table);
            }
        }

        foreach (var table in unindexed.Where(t => seen.Add(t.Identifier)))
        {
            (DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(table, text) ? direct : sourceOnly).Add(table);
        }

        return (direct, sourceOnly);
    }

    /// <summary>
    /// A hit by meaning counts like one by a word: only a hit through the source text alone waits until nothing else is found. A table that hides
    /// something from the caller is kept only for words he can see, whatever its similarity is (<see cref="KeepCallerVisibleMatchesAsync"/>).
    /// </summary>
    private static bool IsDirectHit(CatalogSearchHit hit, TableMetadata table, string text) =>
        hit.VectorScore is not null || DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(table, text);

    // Until the index is rebuilt after a glossary change it still holds the former labels. A hit by words alone then needs a word the table has now.
    private bool MatchedFormerTermsOnly(CatalogSearchHit hit, TableMetadata table, string text) =>
        hit.VectorScore is null
        && _searchEngine!.GlossaryOf(table.Identifier) is { } indexed
        && indexed.Generation != table.Glossary?.Generation
        && !DiscoveryVisibleTextMatcher.MatchesNonHiddenTextTerms(table, text);

    /// <summary>Adds the copies each table has among <paramref name="visible"/>. The objects are the projections of <paramref name="tables"/>, in the same order.</summary>
    private static IReadOnlyList<DiscoveryObject> WithVisibleCopies(
        IReadOnlyList<DiscoveryObject> objects, List<TableMetadata> tables, IReadOnlyList<TableMetadata> visible) =>
        tables.TrueForAll(static t => t.Glossary is null)
            ? objects
            : [.. objects.Select((o, i) => GlossaryView.WithCopies(o, tables[i], LogicalTableGroups.CopiesOf(tables[i], visible)))];

    /// <summary>The object with the copies of its logical table that the caller may discover, decided like every other table of the catalog.</summary>
    private async Task<DiscoveryObject> WithVisibleCopiesAsync(DiscoveryObject projected, TableMetadata table, CatalogCaller caller, Sid sid, CancellationToken ct)
    {
        if (table.Glossary is null)
        {
            return projected;
        }

        IReadOnlyList<TableMetadata> visible = [];
        if (table.Glossary.GroupKey is not null && _snapshotProvider is not null)
        {
            var snapshot = await _snapshotProvider.GetSnapshotAsync(ct).ConfigureAwait(false);
            var copies = snapshot.Tables.Where(t => t.Table.IsActive && t.Glossary?.GroupKey == table.Glossary.GroupKey && t.Identifier != table.Identifier).ToList();
            var candidates = Autheris.Application.DataSources.TransportDiscoveryFilter.ApplyEnablement(_sourceResolver, DiscoveryScope.DropForeignVirtualTables(copies));
            var scoped = _containerVisibility is null
                ? await LoadScopedLegacyAsync(candidates, caller, ct).ConfigureAwait(false)
                : await ScopeCandidatesWithContainersAsync(candidates, caller, sid, ct).ConfigureAwait(false);
            visible = scoped.VisibleTables;
        }

        return GlossaryView.WithCopies(projected, table, LogicalTableGroups.CopiesOf(table, visible));
    }
}
