namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class DiscoveryService
{
    /// <summary>
    /// Issue #978: shared catalog search matching and optional relevance ranking across REST list, keyset, facets, and the MCP search_catalog listing.
    /// Uses <see cref="_searchEngine"/> (BM25 / hybrid / semantic) when the index is ready, and term-based matching otherwise,
    /// always followed by per-caller visible-text verification so hidden or denied columns never match.
    /// </summary>
    private async Task<List<TableMetadata>> FilterAndRankBySearchAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> candidates,
        string searchText,
        string? domainFilter,
        string? mode,
        string? language,
        bool orderByRelevance,
        CancellationToken ct,
        bool allowSourceOnly = true)
    {
        if (candidates.Count == 0)
        {
            return candidates;
        }

        if (IsSearchIndexUsable)
        {
            var (directCandidates, sourceOnlyCandidates) = await SplitIndexHitsAsync(candidates, searchText, domainFilter, mode, language, ct)
                .ConfigureAwait(false);

            if (directCandidates.Count > 0)
            {
                var restrictedScores = orderByRelevance ? new Dictionary<TableIdentifier, int>() : null;
                var verifiedDirect = await KeepCallerVisibleMatchesAsync(
                    caller,
                    sid,
                    scopeKey,
                    directCandidates,
                    language,
                    (table, projected) => DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, projected, searchText),
                    ct,
                    restrictedScores,
                    orderByRelevance ? (table, projected) => DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, projected, searchText) : null,
                    alwaysVisibleTableMatch: !orderByRelevance ? table => DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(table, searchText, includeSourceText: false) : null)
                    .ConfigureAwait(false);

                if (verifiedDirect.Count > 0)
                {
                    return SortRestrictedLastIfOrdered(verifiedDirect, orderByRelevance, restrictedScores);
                }
            }

            if (sourceOnlyCandidates.Count == 0 || !allowSourceOnly)
            {
                return [];
            }

            var sourceRestrictedScores = orderByRelevance ? new Dictionary<TableIdentifier, int>() : null;
            var verifiedSource = await KeepCallerVisibleMatchesAsync(
                caller,
                sid,
                scopeKey,
                sourceOnlyCandidates,
                language,
                (table, projected) => DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, projected, searchText),
                ct,
                sourceRestrictedScores,
                orderByRelevance ? (table, projected) => DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, projected, searchText) : null,
                alwaysVisibleTableMatch: !orderByRelevance ? table => DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(table, searchText, includeSourceText: true) : null)
                .ConfigureAwait(false);

            return SortRestrictedLastIfOrdered(verifiedSource, orderByRelevance, sourceRestrictedScores);
        }

        var directFallback = new List<TableMetadata>(candidates.Count);
        var sourceOnlyFallback = new List<TableMetadata>();
        foreach (var table in candidates)
        {
            if (DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(table, searchText))
            {
                directFallback.Add(table);
            }
            else if (DiscoveryTextSanitizer.MatchesSourceText(table.Table.SourceDescription, table.Table.SourceMeta, searchText))
            {
                sourceOnlyFallback.Add(table);
            }
        }

        if (directFallback.Count > 0)
        {
            var fallbackRestricted = orderByRelevance ? new Dictionary<TableIdentifier, int>() : null;
            var verifiedDirectFallback = await KeepCallerVisibleMatchesAsync(
                caller,
                sid,
                scopeKey,
                directFallback,
                language,
                (table, projected) => DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, projected, searchText),
                ct,
                fallbackRestricted,
                orderByRelevance ? (table, projected) => DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, projected, searchText) : null,
                alwaysVisibleTableMatch: !orderByRelevance ? table => DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(table, searchText, includeSourceText: false) : null)
                .ConfigureAwait(false);

            if (verifiedDirectFallback.Count > 0)
            {
                return OrderFallbackByRelevance(verifiedDirectFallback, orderByRelevance, fallbackRestricted, t => DiscoveryVisibleTextMatcher.DirectNonHiddenTermMatchCount(t, searchText));
            }
        }

        if (sourceOnlyFallback.Count == 0 || !allowSourceOnly)
        {
            return [];
        }

        var sourceFallbackRestricted = orderByRelevance ? new Dictionary<TableIdentifier, int>() : null;
        var verifiedSourceFallback = await KeepCallerVisibleMatchesAsync(
            caller,
            sid,
            scopeKey,
            sourceOnlyFallback,
            language,
            (table, projected) => DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, projected, searchText),
            ct,
            sourceFallbackRestricted,
            orderByRelevance ? (table, projected) => DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, projected, searchText) : null,
            alwaysVisibleTableMatch: !orderByRelevance ? table => DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(table, searchText, includeSourceText: true) : null)
            .ConfigureAwait(false);

        return OrderFallbackByRelevance(verifiedSourceFallback, orderByRelevance, sourceFallbackRestricted, t => DiscoveryVisibleTextMatcher.NonHiddenTermMatchCount(t, searchText));
    }

    private bool IsSearchIndexUsable => _searchEngine?.IsIndexReady == true && _searchEngine.IndexedTableCount > 0;

    /// <summary>
    /// The index hits among <paramref name="candidates"/> in index order, split into direct matches (table or non-hidden column text) and
    /// matches through source text only; a candidate the index does not hold yet is matched on its non-hidden text and follows the hits.
    /// </summary>
    private async Task<(List<TableMetadata> Direct, List<TableMetadata> SourceOnly)> SplitIndexHitsAsync(
        List<TableMetadata> candidates,
        string searchText,
        string? domainFilter,
        string? mode,
        string? language,
        CancellationToken ct)
    {
        var candidateById = candidates.ToDictionary(static t => t.Identifier);
        var trimmedDomain = string.IsNullOrWhiteSpace(domainFilter) ? null : domainFilter.Trim();
        var indexDomainFilter = trimmedDomain is not null
            && candidates.Any(t => !string.Equals(t.Identifier.Domain, trimmedDomain, StringComparison.OrdinalIgnoreCase))
            ? null
            : domainFilter;
        var hits = await _searchEngine!.SearchAsync(
            new CatalogSearchQuery(
                QueryText: searchText,
                DomainFilter: indexDomainFilter,
                Limit: candidates.Count,
                Mode: ParseSearchMode(mode),
                Language: language),
            id => candidateById.ContainsKey(id),
            isColumnRestricted: null,
            ct).ConfigureAwait(false);

        var directCandidates = new List<TableMetadata>(hits.Count);
        var sourceOnlyCandidates = new List<TableMetadata>();
        foreach (var hit in hits)
        {
            if (!candidateById.TryGetValue(hit.TableIdentifier, out var meta))
            {
                continue;
            }

            if (DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(meta, searchText))
            {
                directCandidates.Add(meta);
            }
            else
            {
                sourceOnlyCandidates.Add(meta);
            }
        }

        foreach (var table in candidates)
        {
            if (_searchEngine.ContainsTable(table.Identifier))
            {
                continue;
            }

            if (DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(table, searchText))
            {
                directCandidates.Add(table);
            }
            else if (DiscoveryTextSanitizer.MatchesSourceText(table.Table.SourceDescription, table.Table.SourceMeta, searchText))
            {
                sourceOnlyCandidates.Add(table);
            }
        }

        return (directCandidates, sourceOnlyCandidates);
    }

    private static List<TableMetadata> SortRestrictedLastIfOrdered(
        List<TableMetadata> verified,
        bool orderByRelevance,
        Dictionary<TableIdentifier, int>? restrictedScores)
    {
        if (!orderByRelevance || restrictedScores is not { Count: > 0 })
        {
            return verified;
        }

        var unrestricted = verified.Where(t => !restrictedScores.ContainsKey(t.Identifier));
        var restrictedOrdered = verified
            .Where(t => restrictedScores.ContainsKey(t.Identifier))
            .OrderByDescending(t => restrictedScores[t.Identifier])
            .ThenBy(t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase);
        return unrestricted.Concat(restrictedOrdered).ToList();
    }

    private static List<TableMetadata> OrderFallbackByRelevance(
        List<TableMetadata> verified,
        bool orderByRelevance,
        Dictionary<TableIdentifier, int>? restrictedScores,
        Func<TableMetadata, int> nonHiddenScore)
    {
        if (!orderByRelevance || verified.Count <= 1)
        {
            return verified;
        }

        return verified
            .OrderByDescending(t => restrictedScores is not null && restrictedScores.TryGetValue(t.Identifier, out var s)
                ? s
                : nonHiddenScore(t))
            .ThenBy(t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.ToString(), StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// Keeps the candidates a search may return for this caller: a table with nothing hidden from the caller passes as is; a
    /// column-restricted table (a denied column, a withheld column text, or no access at all) passes only when
    /// <paramref name="matchesVisibleText"/> holds for the caller's search view (<see cref="ResolveSearchViewsAsync"/>). When
    /// <paramref name="visibleScore"/> is not needed and <paramref name="alwaysVisibleTableMatch"/> holds, table-level matches pass
    /// without deciding anything.
    /// </summary>
    private async Task<List<TableMetadata>> KeepCallerVisibleMatchesAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> candidates,
        string? language,
        Func<TableMetadata, DiscoveryObject, bool> matchesVisibleText,
        CancellationToken ct,
        Dictionary<TableIdentifier, int>? restrictedScores = null,
        Func<TableMetadata, DiscoveryObject, int>? visibleScore = null,
        Func<TableMetadata, bool>? alwaysVisibleTableMatch = null)
    {
        if (candidates.Count == 0)
        {
            return candidates;
        }

        if (alwaysVisibleTableMatch is not null && visibleScore is null)
        {
            var isAlwaysVisible = new bool[candidates.Count];
            var needsProjection = new List<TableMetadata>();
            for (var i = 0; i < candidates.Count; i++)
            {
                if (alwaysVisibleTableMatch(candidates[i]))
                {
                    isAlwaysVisible[i] = true;
                }
                else
                {
                    needsProjection.Add(candidates[i]);
                }
            }

            if (needsProjection.Count == 0)
            {
                return candidates;
            }

            var verifiedSet = (await KeepCallerVisibleMatchesAsync(
                caller, sid, scopeKey, needsProjection, language, matchesVisibleText, ct, restrictedScores, visibleScore: null, alwaysVisibleTableMatch: null)
                .ConfigureAwait(false))
                .Select(static t => t.Identifier)
                .ToHashSet();

            var merged = new List<TableMetadata>(candidates.Count);
            for (var i = 0; i < candidates.Count; i++)
            {
                if (isAlwaysVisible[i] || verifiedSet.Contains(candidates[i].Identifier))
                {
                    merged.Add(candidates[i]);
                }
            }

            return merged;
        }

        var projected = await ResolveSearchViewsAsync(caller, scopeKey, candidates, language, ct).ConfigureAwait(false);
        if (projected.Count != candidates.Count)
        {
            throw new InvalidOperationException("Discovery projection returned a mismatched object count.");
        }

        var kept = new List<TableMetadata>(candidates.Count);
        for (var i = 0; i < candidates.Count; i++)
        {
            var restricted = DiscoveryVisibleTextMatcher.IsRestricted(candidates[i], projected[i]);
            if (!restricted || matchesVisibleText(candidates[i], projected[i]))
            {
                kept.Add(candidates[i]);
                if (restricted)
                {
                    restrictedScores?[candidates[i].Identifier] = visibleScore?.Invoke(candidates[i], projected[i]) ?? 0;
                }
            }
        }

        return kept;
    }

    /// <summary>
    /// The caller's search view of <paramref name="tables"/>: everything a search reads from the caller projection (which columns are
    /// visible, which column texts are withheld, the table and column texts in <paramref name="language"/>, tags and source text), built
    /// by <see cref="DiscoveryAccessMapper.MapSearchView"/> from one set-based Discover decision. It is what <see cref="ResolveObjectsBatchAsync"/>
    /// returns for those fields, without the write decisions, owners, artifacts, classifications, protections, document links and origins
    /// that only a listed object needs. A full projection memoized for the request is used as is. A failing decision throws, so the
    /// listing fails closed.
    /// </summary>
    private async Task<IReadOnlyList<DiscoveryObject>> ResolveSearchViewsAsync(
        CatalogCaller caller,
        ScopeMemoKey scopeKey,
        IReadOnlyList<TableMetadata> tables,
        string? language,
        CancellationToken ct)
    {
        if (tables.Count == 0)
        {
            return [];
        }

        var langKey = string.IsNullOrWhiteSpace(language) ? string.Empty : language.Trim().ToLowerInvariant();
        var results = new DiscoveryObject[tables.Count];
        List<int>? undecided = null;
        lock (_memoLock)
        {
            for (var i = 0; i < tables.Count; i++)
            {
                var key = new ObjectMemoKey(scopeKey, DiscoveryObjectKind.Table, tables[i].Identifier, langKey);
                if (_objectMemo.TryGetValue(key, out var full))
                {
                    results[i] = full;
                }
                else if (_searchViewMemo.TryGetValue(key, out var view))
                {
                    results[i] = view;
                }
                else
                {
                    (undecided ??= new List<int>(tables.Count)).Add(i);
                }
            }
        }

        if (undecided is null)
        {
            return results;
        }

        var undecidedTables = new List<TableMetadata>(undecided.Count);
        foreach (var index in undecided)
        {
            undecidedTables.Add(tables[index]);
        }

        var subject = SecurityPrincipalContext.FromPrincipal(caller.Principal!, caller.Tenant);
        var decisions = await _decisionPoint!.DecideManyAsync(
            subject, undecidedTables, AccessOperation.Discover, AccessTransport.Discovery, ct).ConfigureAwait(false);
        if (decisions is null || decisions.Count != undecidedTables.Count)
        {
            throw new InvalidOperationException("AccessDecisionPoint returned mismatched decision count.");
        }

        var tenant = caller.Tenant.Value;
        var definitions = ClassificationAccessResolver.BuiltInCatalog(tenant).Definitions;
        var hideMaskedText = _discoveryOptions.Discovery?.HideMaskedColumnCatalogTextForRestrictedScopes == true;
        var views = new DiscoveryObject[undecidedTables.Count];
        for (var i = 0; i < undecidedTables.Count; i++)
        {
            var table = undecidedTables[i];
            var view = DiscoveryAccessMapper.MapSearchView(table, decisions[i], language, tenant, hideMaskedText, definitions);
            views[i] = ProcedureProductMetadataResolver.ApplyTo(view, table, caller.Tenant, _procedureRegistry);
        }

        lock (_memoLock)
        {
            for (var i = 0; i < undecided.Count; i++)
            {
                results[undecided[i]] = views[i];
                _searchViewMemo[new ObjectMemoKey(scopeKey, DiscoveryObjectKind.Table, undecidedTables[i].Identifier, langKey)] = views[i];
            }
        }

        return results;
    }
}
