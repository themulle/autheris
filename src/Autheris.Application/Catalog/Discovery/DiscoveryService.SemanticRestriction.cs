namespace Autheris.Application.Catalog.Discovery;

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class DiscoveryService
{
    /// <summary>
    /// The semantic block of one object as the caller may read it: the base objects are limited to the objects the caller can discover
    /// (as the origin of the same object is), and the metric expressions and filters stay with administrators.
    /// </summary>
    private async ValueTask<DiscoverySemanticInfo> RestrictSemanticForCallerAsync(
        DiscoverySemanticInfo info, CatalogCaller caller, Sid sid, ScopeMemoKey scopeKey, CancellationToken ct)
    {
        if (CallerScopeResolver.IsAdminView(CallerScopeResolver.Resolve(caller.Principal)))
        {
            return info;
        }

        IReadOnlyList<string>? bases = null;
        if (info.BaseObjects is { Count: > 0 } declared)
        {
            var parsed = declared
                .Select(static b => TableIdentifier.TryParse(b, out var id) ? (TableIdentifier?)id : null)
                .ToList();
            var candidates = parsed.OfType<TableIdentifier>().ToHashSet();
            var visible = await CreateOriginVisibility(caller, sid, scopeKey).FilterVisibleAsync(candidates, ct).ConfigureAwait(false);
            var kept = declared.Where((_, i) => parsed[i] is { } id && visible.Contains(id)).ToList();
            bases = kept.Count > 0 ? kept : null;
        }

        return info with
        {
            BaseObjects = bases,
            Metrics = info.Metrics?.Select(static m => m with { Expression = null, FilterText = null }).ToList()
        };
    }
}
