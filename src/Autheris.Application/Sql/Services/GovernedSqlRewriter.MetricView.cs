namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

public sealed partial class GovernedSqlRewriter
{
    [Autheris.Application.Policy.Explain.TracesMechanism(Autheris.Domain.Model.DecisionTraceMechanism.MinimumGroupSize)]
    private async Task<(string Sql, MetricViewGuardResult Guard)> EnforceMetricViewGuardAsync(
        string rawSql,
        IReadOnlyDictionary<TableIdentity, TableMetadata> decidedTableMetadata,
        IReadOnlyDictionary<TableIdentity, TableAccessDecision> decisions,
        DatabaseDialect targetDatabaseDialect,
        CancellationToken ct,
        int? plannedMinGroupSize = null,
        bool plannedMetricViewRowReadEquivalent = false,
        bool plannedSmallGroupsReturned = false)
    {
        int minGroupSize = 0;
        var metricViews = decidedTableMetadata.Values.Where(static t => t.Table.ObjectKind == DiscoveryObjectKind.MetricView).ToList();
        if (metricViews.Count == 1)
        {
            var mv = metricViews[0];
            if (plannedMetricViewRowReadEquivalent &&
                plannedMinGroupSize == 1 &&
                mv.EffectiveNonPersonal &&
                !ClassificationMetadata.IsTableSensitive(mv) &&
                mv.EffectiveMinGroupSize is null or <= 1)
            {
                minGroupSize = 1;
            }
            else
            {
                minGroupSize = await ResolveMetricViewMinGroupSizeAsync(mv, ct).ConfigureAwait(false);
                if (plannedMinGroupSize is > 0)
                {
                    minGroupSize = Math.Max(minGroupSize, plannedMinGroupSize.Value);
                }
            }
        }

        var guard = MetricViewStatementGuard.Enforce(
            rawSql,
            decidedTableMetadata,
            decisions,
            targetDatabaseDialect,
            minGroupSize,
            _analyticsOptions.Privacy.RestrictNegatedFilters,
            callerEnforcedGroupSize: plannedSmallGroupsReturned && plannedMinGroupSize is { } planned ? planned : 0);
        return (guard.AugmentedSql ?? rawSql, guard);
    }

    /// <summary>Resolves the minimum group size of a metric view exactly like the governed aggregation path (no request override).</summary>
    internal Task<int> ResolveMetricViewMinGroupSizeAsync(TableMetadata metricView, CancellationToken ct) =>
        MetricViewMinGroupSize.ResolveAsync(metricView, _analyticsOptions, _protectionProvider, _logger, ct);

    private static IReadOnlySet<string> ApplyMetricViewAllowedFunctions(
        IReadOnlySet<string> allowedFunctions,
        TargetSqlDialect targetSqlDialect,
        IReadOnlyDictionary<TableIdentity, TableMetadata> decidedTableMetadata)
    {
        if (targetSqlDialect != TargetSqlDialect.Databricks ||
            !decidedTableMetadata.Values.Any(static t => t.Table.ObjectKind == DiscoveryObjectKind.MetricView))
        {
            return allowedFunctions;
        }

        return new HashSet<string>(allowedFunctions, StringComparer.OrdinalIgnoreCase) { "measure" };
    }
}
