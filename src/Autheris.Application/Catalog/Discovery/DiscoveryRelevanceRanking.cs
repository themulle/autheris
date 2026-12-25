namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// A relevance order whose prefix is resolved on demand: <c>leading</c> first, then the unrestricted tables of <c>ranked</c> in their
/// order, then its restricted tables by caller-visible score. Every prefix it returns equals the same prefix of the full order.
/// </summary>
internal sealed class DiscoveryRelevanceRanking
{
    private const int MinWindow = 32;

    private readonly List<TableMetadata> _leading;
    private readonly List<TableMetadata> _ranked;
    private readonly Dictionary<TableIdentifier, int> _restrictedScores;
    private readonly HashSet<TableIdentifier> _knownUnrestricted;
    private readonly Func<IReadOnlyList<TableMetadata>, CancellationToken, Task<IReadOnlyList<DiscoverySearchView>>>? _project;
    private readonly Func<TableMetadata, DiscoverySearchView, int>? _visibleScore;
    private readonly List<TableMetadata> _unrestricted = [];
    private List<TableMetadata>? _complete;
    private int _resolved;

    public DiscoveryRelevanceRanking(
        List<TableMetadata> leading,
        List<TableMetadata> ranked,
        Dictionary<TableIdentifier, int> restrictedScores,
        HashSet<TableIdentifier> knownUnrestricted,
        Func<IReadOnlyList<TableMetadata>, CancellationToken, Task<IReadOnlyList<DiscoverySearchView>>>? project,
        Func<TableMetadata, DiscoverySearchView, int>? visibleScore)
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

    public static DiscoveryRelevanceRanking Complete(List<TableMetadata> ordered) =>
        new(ordered, [], [], [], project: null, visibleScore: null);

    /// <summary>True when <paramref name="key"/> names one of the matches.</summary>
    public bool Contains(ReadOnlySpan<char> key)
    {
        foreach (var table in _leading)
        {
            if (DiscoveryService.EqualsTableKey(table.Identifier, key))
            {
                return true;
            }
        }

        foreach (var table in _ranked)
        {
            if (DiscoveryService.EqualsTableKey(table.Identifier, key))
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
            var windowSize = Math.Clamp(length - _leading.Count - _unrestricted.Count, MinWindow, DiscoveryService.MaxPageSize);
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
                    if (projected[i].IsRestricted)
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
