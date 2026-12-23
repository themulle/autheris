namespace Autheris.Application.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.VirtualFilters.Federation;

/// <summary>
/// A SQL filter is only enforced while every table it references is still in the governance container recorded when it was saved. A
/// filter whose referenced table moved (or whose owner group changed, or that recorded nothing) is dropped from the snapshot, so a
/// profile binding it denies (fail closed) until the filter is saved again.
/// </summary>
public static class StaleSqlFilterGuard
{
    /// <summary>The snapshot without its stale SQL filters; the same instance when none is stale (and no ownership read happens without SQL filters).</summary>
    public static async ValueTask<VirtualFilterSnapshot> ApplyAsync(VirtualFilterSnapshot snapshot, IContainerOwnership ownership, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(ownership);
        List<VirtualFilter>? kept = null;
        for (var i = 0; i < snapshot.Filters.Count; i++)
        {
            var filter = snapshot.Filters[i];
            var stale = filter.Sql != null && await IsStaleAsync(filter, ownership, ct).ConfigureAwait(false);
            if (stale && kept is null)
            {
                kept = [.. snapshot.Filters.Take(i)];
            }

            if (!stale)
            {
                kept?.Add(filter);
            }
        }

        return kept is null ? snapshot : snapshot with { Filters = kept };
    }

    private static async ValueTask<bool> IsStaleAsync(VirtualFilter filter, IContainerOwnership ownership, CancellationToken ct)
    {
        try
        {
            var recorded = filter.ReferencedContainers.ToDictionary(r => r.Table, r => r.Container, StringComparer.OrdinalIgnoreCase);
            var referenced = SqlFilterCompiler.ReferencedTables(filter);
            var stale = referenced.Count == 0 || recorded.Count == 0;
            foreach (var table in referenced)
            {
                if (stale)
                {
                    break;
                }

                var current = await ownership.GetContainerKeyForTableAsync(table, ct).ConfigureAwait(false) ?? ReferencedContainerKeys.Unassigned;
                stale = !recorded.TryGetValue(table.ToString(), out var was) || !string.Equals(was, current, StringComparison.Ordinal);
            }

            return stale;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return true;   // cannot be checked: fail closed
        }
    }
}
