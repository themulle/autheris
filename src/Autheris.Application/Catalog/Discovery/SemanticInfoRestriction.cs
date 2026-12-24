namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The semantic block of one object as the caller may read it. Base objects are limited to the objects the caller can discover; a metric
/// expression is kept only when it names nothing but metrics of the same model (otherwise it is withheld); dimensions on columns the caller
/// cannot see are dropped. The author's texts (descriptions, filter text) are never withheld.
/// </summary>
internal static partial class SemanticInfoRestriction
{
    [GeneratedRegex(@"[A-Za-z_][A-Za-z0-9_]*", RegexOptions.None, 1000)]
    private static partial Regex IdentifierRegex();

    internal static async ValueTask<DiscoverySemanticInfo> ApplyAsync(
        DiscoverySemanticInfo info, ClaimsPrincipal? principal, TableMetadata table, DiscoveryObject mapped, OriginVisibility visibility, CancellationToken ct)
    {
        if (CallerScopeResolver.IsAdminView(CallerScopeResolver.Resolve(principal)))
        {
            return info;
        }

        IReadOnlyList<string>? bases = null;
        if (info.BaseObjects is { Count: > 0 } declared)
        {
            var parsed = declared.Select(static b => TableIdentifier.TryParse(b, out var id) ? (TableIdentifier?)id : null).ToList();
            var visible = await visibility.FilterVisibleAsync(parsed.OfType<TableIdentifier>().ToHashSet(), ct).ConfigureAwait(false);
            var kept = declared.Where((_, i) => parsed[i] is { } id && visible.Contains(id)).ToList();
            bases = kept.Count > 0 ? kept : null;
        }

        var metricNames = new HashSet<string>(info.Metrics?.Select(static m => m.Name) ?? [], StringComparer.OrdinalIgnoreCase);
        var visibleColumns = new HashSet<string>(mapped.Columns.Select(static c => c.Name), StringComparer.OrdinalIgnoreCase);
        var unseenColumns = new HashSet<string>(
            table.Columns.Select(static c => c.ColumnName).Where(n => !visibleColumns.Contains(n)), StringComparer.OrdinalIgnoreCase);
        var dimensions = info.Dimensions?.Where(d => !unseenColumns.Contains(d.Name)).ToList();
        return info with
        {
            BaseObjects = bases,
            Dimensions = dimensions,
            Metrics = info.Metrics?.Select(m => m.Expression is { } e && !NamesOnlyMetrics(e, metricNames) ? m with { Expression = null } : m).ToList()
        };
    }

    private static bool NamesOnlyMetrics(string expression, HashSet<string> metricNames) =>
        IdentifierRegex().Matches(expression).All(m => metricNames.Contains(m.Value));
}
