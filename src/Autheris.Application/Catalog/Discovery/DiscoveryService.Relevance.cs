namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class DiscoveryService
{
    /// <summary>
    /// The relevance order of a keyset search (<c>sort=relevance</c>) over the caller-visible <paramref name="candidates"/>.
    /// <list type="number">
    /// <item>Tables whose name or display name starts with the query come first (an exact name before a longer one), ordered by
    /// caller-visible text only. Not in the semantic mode, which ranks by meaning.</item>
    /// <item>The other matches follow in index order, every table with nothing hidden from the caller before every column-restricted one;
    /// the restricted ones are ordered by their caller-visible match count, so a hidden text never moves a table forward.</item>
    /// </list>
    /// Membership and count are exact: a table-level match is always visible, a match through column text only is verified against the
    /// caller's search view (one Discover decision, <see cref="ResolveSearchViewsAsync"/>). The restricted state that only orders the
    /// second group is resolved lazily from the same view, so only the page is projected in full and not every match.
    /// </summary>
    private async Task<RelevanceRanking> RankBySearchRelevanceAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> candidates,
        string searchText,
        string? domainFilter,
        string? mode,
        string? language,
        CancellationToken ct)
    {
        if (candidates.Count == 0)
        {
            return RelevanceRanking.Complete([]);
        }

        var leading = ParseSearchMode(mode) == CatalogSearchMode.SemanticVector
            ? []
            : SelectNamePrefixMatches(candidates, searchText);
        var rest = candidates;
        if (leading.Count > 0)
        {
            var leadingIds = leading.Select(static t => t.Identifier).ToHashSet();
            rest = candidates.FindAll(t => !leadingIds.Contains(t.Identifier));
        }

        if (!IsSearchIndexUsable)
        {
            // Without the index the order interleaves restricted and unrestricted tables by score, which needs the search view of every
            // match; only the page is projected in full.
            var ordered = await FilterAndRankBySearchAsync(
                caller, sid, scopeKey, rest, searchText, domainFilter, mode, language, orderByRelevance: true, ct, allowSourceOnly: leading.Count == 0)
                .ConfigureAwait(false);
            return RelevanceRanking.Complete(leading.Count == 0 ? ordered : [.. leading, .. ordered]);
        }

        List<TableMetadata> direct = [];
        List<TableMetadata> sourceOnly = [];
        if (rest.Count > 0)
        {
            (direct, sourceOnly) = await SplitIndexHitsAsync(rest, searchText, domainFilter, mode, language, ct).ConfigureAwait(false);
        }

        if (direct.Count > 0)
        {
            var directRanking = await BuildLazyRankingAsync(
                caller, sid, scopeKey, leading, direct, searchText, language, includeSourceText: false, ct).ConfigureAwait(false);
            if (directRanking.Count > 0)
            {
                return directRanking;
            }
        }

        if (leading.Count > 0 || sourceOnly.Count == 0)
        {
            return RelevanceRanking.Complete(leading);
        }

        return await BuildLazyRankingAsync(
            caller, sid, scopeKey, leading, sourceOnly, searchText, language, includeSourceText: true, ct).ConfigureAwait(false);
    }

    /// <summary>Tables whose name or display name starts with the query: exact matches first, then shorter names, then the table key.</summary>
    internal static List<TableMetadata> SelectNamePrefixMatches(IReadOnlyList<TableMetadata> candidates, string searchText)
    {
        List<(TableMetadata Table, bool Exact)>? matches = null;
        foreach (var table in candidates)
        {
            var name = table.Identifier.TableName;
            var displayName = table.Table.DisplayName;
            var nameMatch = name.StartsWith(searchText, StringComparison.OrdinalIgnoreCase);
            var displayMatch = !string.IsNullOrWhiteSpace(displayName) && displayName.StartsWith(searchText, StringComparison.OrdinalIgnoreCase);
            if (nameMatch || displayMatch)
            {
                var exact = (nameMatch && name.Length == searchText.Length) || (displayMatch && displayName!.Length == searchText.Length);
                (matches ??= []).Add((table, exact));
            }
        }

        if (matches is null)
        {
            return [];
        }

        matches.Sort(static (a, b) =>
        {
            var cmp = b.Exact.CompareTo(a.Exact);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = a.Table.Identifier.TableName.Length.CompareTo(b.Table.Identifier.TableName.Length);
            return cmp != 0 ? cmp : CompareTableKeys(a.Table.Identifier, b.Table.Identifier);
        });
        return matches.ConvertAll(static m => m.Table);
    }

    private async Task<RelevanceRanking> BuildLazyRankingAsync(
        CatalogCaller caller,
        Sid sid,
        ScopeMemoKey scopeKey,
        List<TableMetadata> leading,
        List<TableMetadata> group,
        string searchText,
        string? language,
        bool includeSourceText,
        CancellationToken ct)
    {
        // A match on the table name, schema, domain or table description is visible to every caller who sees the table; only a match
        // through column text needs the caller's search view to decide membership.
        var tableLevel = new bool[group.Count];
        var columnOnly = new List<TableMetadata>();
        for (var i = 0; i < group.Count; i++)
        {
            if (DiscoveryVisibleTextMatcher.MatchesAlwaysVisibleTableLevel(group[i], searchText, includeSourceText))
            {
                tableLevel[i] = true;
            }
            else
            {
                columnOnly.Add(group[i]);
            }
        }

        Func<TableMetadata, DiscoveryObject, int> visibleScore = includeSourceText
            ? (table, projected) => DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, projected, searchText)
            : (table, projected) => DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, projected, searchText);
        var restrictedScores = new Dictionary<TableIdentifier, int>();
        var knownUnrestricted = new HashSet<TableIdentifier>();
        HashSet<TableIdentifier>? verifiedColumnOnly = null;
        if (columnOnly.Count > 0)
        {
            Func<TableMetadata, DiscoveryObject, bool> matchesVisibleText = includeSourceText
                ? (table, projected) => DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, projected, searchText)
                : (table, projected) => DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, projected, searchText);
            var verified = await KeepCallerVisibleMatchesAsync(
                caller, sid, scopeKey, columnOnly, language, matchesVisibleText, ct, restrictedScores, visibleScore).ConfigureAwait(false);
            verifiedColumnOnly = verified.Select(static t => t.Identifier).ToHashSet();
            foreach (var id in verifiedColumnOnly)
            {
                if (!restrictedScores.ContainsKey(id))
                {
                    knownUnrestricted.Add(id);
                }
            }
        }

        var ranked = new List<TableMetadata>(group.Count);
        for (var i = 0; i < group.Count; i++)
        {
            if (tableLevel[i] || verifiedColumnOnly?.Contains(group[i].Identifier) == true)
            {
                ranked.Add(group[i]);
            }
        }

        return new RelevanceRanking(
            leading,
            ranked,
            restrictedScores,
            knownUnrestricted,
            (tables, token) => ResolveSearchViewsAsync(caller, scopeKey, tables, language, token),
            visibleScore);
    }

    /// <summary>
    /// A relevance order whose prefix is resolved on demand: <c>leading</c> first, then the unrestricted tables of <c>ranked</c> in their
    /// order, then its restricted tables by caller-visible score. Every prefix it returns equals the same prefix of the full order.
    /// </summary>
    private sealed class RelevanceRanking
    {
        private const int MinWindow = 32;

        private readonly List<TableMetadata> _leading;
        private readonly List<TableMetadata> _ranked;
        private readonly Dictionary<TableIdentifier, int> _restrictedScores;
        private readonly HashSet<TableIdentifier> _knownUnrestricted;
        private readonly Func<IReadOnlyList<TableMetadata>, CancellationToken, Task<IReadOnlyList<DiscoveryObject>>>? _project;
        private readonly Func<TableMetadata, DiscoveryObject, int>? _visibleScore;
        private readonly List<TableMetadata> _unrestricted = [];
        private List<TableMetadata>? _complete;
        private int _resolved;

        public RelevanceRanking(
            List<TableMetadata> leading,
            List<TableMetadata> ranked,
            Dictionary<TableIdentifier, int> restrictedScores,
            HashSet<TableIdentifier> knownUnrestricted,
            Func<IReadOnlyList<TableMetadata>, CancellationToken, Task<IReadOnlyList<DiscoveryObject>>>? project,
            Func<TableMetadata, DiscoveryObject, int>? visibleScore)
        {
            _leading = leading;
            _ranked = ranked;
            _restrictedScores = restrictedScores;
            _knownUnrestricted = knownUnrestricted;
            _project = project;
            _visibleScore = visibleScore;
        }

        /// <summary>The number of matches (exact, independent of how much of the order is resolved).</summary>
        public int Count => _leading.Count + _ranked.Count;

        public static RelevanceRanking Complete(List<TableMetadata> ordered) =>
            new(ordered, [], [], [], project: null, visibleScore: null);

        /// <summary>True when <paramref name="key"/> names one of the matches.</summary>
        public bool Contains(ReadOnlySpan<char> key)
        {
            foreach (var table in _leading)
            {
                if (EqualsTableKey(table.Identifier, key))
                {
                    return true;
                }
            }

            foreach (var table in _ranked)
            {
                if (EqualsTableKey(table.Identifier, key))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>A correct prefix of the full order holding at least <paramref name="length"/> tables, or the whole order.</summary>
        public async Task<List<TableMetadata>> GetPrefixAsync(int length, CancellationToken ct)
        {
            while (_complete is null && _leading.Count + _unrestricted.Count < length)
            {
                if (_resolved == _ranked.Count)
                {
                    _complete = BuildCompleteOrder();
                    break;
                }

                var window = new List<TableMetadata>();
                var windowSize = Math.Clamp(length - _leading.Count - _unrestricted.Count, MinWindow, MaxPageSize);
                var scanEnd = _resolved;
                while (scanEnd < _ranked.Count && window.Count < windowSize)
                {
                    var table = _ranked[scanEnd++];
                    if (!_knownUnrestricted.Contains(table.Identifier) && !_restrictedScores.ContainsKey(table.Identifier))
                    {
                        window.Add(table);
                    }
                }

                if (window.Count > 0)
                {
                    var projected = await _project!(window, ct).ConfigureAwait(false);
                    if (projected.Count != window.Count)
                    {
                        throw new InvalidOperationException("Discovery projection returned a mismatched object count.");
                    }

                    for (var i = 0; i < window.Count; i++)
                    {
                        if (DiscoveryVisibleTextMatcher.IsRestricted(window[i], projected[i]))
                        {
                            _restrictedScores[window[i].Identifier] = _visibleScore!(window[i], projected[i]);
                        }
                        else
                        {
                            _knownUnrestricted.Add(window[i].Identifier);
                        }
                    }
                }

                for (; _resolved < scanEnd; _resolved++)
                {
                    if (_knownUnrestricted.Contains(_ranked[_resolved].Identifier))
                    {
                        _unrestricted.Add(_ranked[_resolved]);
                    }
                }
            }

            if (_complete is not null)
            {
                return _complete;
            }

            var prefix = new List<TableMetadata>(_leading.Count + _unrestricted.Count);
            prefix.AddRange(_leading);
            prefix.AddRange(_unrestricted);
            return prefix;
        }

        /// <summary>The full order; resolves every remaining restricted state.</summary>
        public Task<List<TableMetadata>> GetAllAsync(CancellationToken ct) => GetPrefixAsync(int.MaxValue, ct);

        private List<TableMetadata> BuildCompleteOrder()
        {
            var ordered = new List<TableMetadata>(Count);
            ordered.AddRange(_leading);
            ordered.AddRange(_unrestricted);
            ordered.AddRange(_ranked
                .Where(t => _restrictedScores.ContainsKey(t.Identifier))
                .OrderByDescending(t => _restrictedScores[t.Identifier])
                .ThenBy(t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase));
            return ordered;
        }
    }
}
