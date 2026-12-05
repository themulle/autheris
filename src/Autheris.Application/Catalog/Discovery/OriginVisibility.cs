namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Per-caller predicate that decides which base objects (view bases, procedure sources, referenced tables) a caller may
/// see in origin metadata. Set-based: one probe per resolver call. Fail closed: there is deliberately no allow-all member.
/// </summary>
public sealed class OriginVisibility
{
    private readonly Func<IReadOnlyCollection<TableIdentifier>, CancellationToken, ValueTask<IReadOnlySet<TableIdentifier>>>? _probe;

    private OriginVisibility(Func<IReadOnlyCollection<TableIdentifier>, CancellationToken, ValueTask<IReadOnlySet<TableIdentifier>>>? probe) =>
        _probe = probe;

    /// <summary>Nothing is visible.</summary>
    public static OriginVisibility None { get; } = new(null);

    /// <summary>Visible are exactly the identifiers of the supplied tables.</summary>
    public static OriginVisibility FromTables(IEnumerable<TableMetadata> visibleTables)
    {
        ArgumentNullException.ThrowIfNull(visibleTables);
        var set = new HashSet<TableIdentifier>();
        foreach (var t in visibleTables)
        {
            set.Add(t.Identifier);
        }

        return new OriginVisibility((candidates, _) => ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(set));
    }

    /// <summary>Visible are the identifiers the probe returns for a candidate set (always intersected with the candidates).</summary>
    public static OriginVisibility FromProbe(
        Func<IReadOnlyCollection<TableIdentifier>, CancellationToken, ValueTask<IReadOnlySet<TableIdentifier>>> probe)
    {
        ArgumentNullException.ThrowIfNull(probe);
        return new OriginVisibility(probe);
    }

    public async ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(
        IReadOnlyCollection<TableIdentifier> candidates,
        CancellationToken ct)
    {
        if (candidates.Count == 0 || _probe is null)
        {
            return EmptySet;
        }

        IReadOnlySet<TableIdentifier>? raw;
        try
        {
            raw = await _probe(candidates, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
#pragma warning disable CA1031 // Fail closed: any probe failure hides all origins.
        catch (Exception)
#pragma warning restore CA1031
        {
            return EmptySet;
        }

        if (raw is null || raw.Count == 0)
        {
            return EmptySet;
        }

        var result = new HashSet<TableIdentifier>();
        foreach (var c in candidates)
        {
            if (raw.Contains(c))
            {
                result.Add(c);
            }
        }

        return result;
    }

    private static readonly IReadOnlySet<TableIdentifier> EmptySet = System.Collections.Frozen.FrozenSet<TableIdentifier>.Empty;
}
