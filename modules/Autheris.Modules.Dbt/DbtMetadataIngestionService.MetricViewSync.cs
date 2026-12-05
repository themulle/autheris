namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class DbtMetadataIngestionService
{
    private readonly ISemanticCatalogService? _semanticCatalog;
    private const int MaxMetricViewSyncWarnings = 100;

    private sealed record CachedTenantSemanticState(
        IReadOnlyList<DbtSemanticModel> AllModels,
        IReadOnlyList<(DbtSemanticModel Model, List<DbtMetric> Metrics, IReadOnlyList<string> DeclaredTargets)> ModelsWithMetrics);

    private sealed class MetricViewSyncContext
    {
        public Dictionary<string, CachedTenantSemanticState> ByTenant { get; } = new(StringComparer.Ordinal);
        public int EmittedWarnings { get; set; }
        public int SuppressedWarnings { get; set; }

        public void AppendTruncationWarning(List<string> warnings, ILogger logger)
        {
            if (SuppressedWarnings <= 0)
            {
                return;
            }

            warnings.Add($"Metric view consistency warnings during dbt sync were capped at {MaxMetricViewSyncWarnings} entries ({SuppressedWarnings} additional warning(s) omitted).");
            logger.LogWarning(
                "dbt sync capped metric view divergence warnings at {MaxWarnings} entries ({SuppressedCount} omitted).",
                MaxMetricViewSyncWarnings,
                SuppressedWarnings);
        }
    }

    private async Task CheckMetricViewSyncConsistencyAsync(
        TableMetadata mvTable,
        TenantId tenant,
        List<string> warnings,
        MetricViewSyncContext syncContext,
        CancellationToken ct)
    {
        if (_semanticCatalog is null || mvTable.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return;
        }

        var tenantKey = tenant.Value ?? string.Empty;
        if (!syncContext.ByTenant.TryGetValue(tenantKey, out var tenantState))
        {
            var allModels = await _semanticCatalog.ListSemanticModelsAsync(tenant, ct).ConfigureAwait(false);
            if (allModels.Count == 0)
            {
                tenantState = new CachedTenantSemanticState([], []);
            }
            else
            {
                var allMetrics = await _semanticCatalog.ListMetricsAsync(null, tenant, ct).ConfigureAwait(false);
                var precomputed = new List<(DbtSemanticModel Model, List<DbtMetric> Metrics, IReadOnlyList<string> DeclaredTargets)>(allModels.Count);
                foreach (var model in allModels)
                {
                    var modelMetrics = allMetrics
                        .Where(m =>
                            string.Equals(m.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) ||
                            m.Measures.Any(ms => model.Measures.Any(mm => string.Equals(mm.Name, ms, StringComparison.OrdinalIgnoreCase))) ||
                            (m.Meta.TryGetValue("model", out var mm1) && string.Equals(mm1, model.Name, StringComparison.OrdinalIgnoreCase)) ||
                            (m.Meta.TryGetValue("semantic_model", out var sm1) && string.Equals(sm1, model.Name, StringComparison.OrdinalIgnoreCase)))
                        .ToList();
                    var declaredTargets = MetricViewConsistencyChecker.ExtractDeclaredMetricViewNames(model, modelMetrics);
                    precomputed.Add((model, modelMetrics, declaredTargets));
                }

                tenantState = new CachedTenantSemanticState(allModels, precomputed);
            }

            syncContext.ByTenant[tenantKey] = tenantState;
        }

        if (tenantState.AllModels.Count == 0)
        {
            return;
        }

        var reverseTargets = MetricViewConsistencyChecker.ReadViewTargetSemanticModels(mvTable);

        foreach (var (model, modelMetrics, declaredTargets) in tenantState.ModelsWithMetrics)
        {
            bool matchesModel =
                reverseTargets.Any(t => string.Equals(t, model.Name, StringComparison.OrdinalIgnoreCase)) ||
                declaredTargets.Any(t => MetricViewConsistencyChecker.MatchesTableTarget(mvTable.Identifier, t));

            if (!matchesModel)
            {
                continue;
            }

            if (!MetricViewConsistencyChecker.ValidateConsistency(
                    model,
                    tenantState.AllModels,
                    modelMetrics,
                    mvTable,
                    out var diagnostics))
            {
                foreach (var diag in diagnostics)
                {
                    if (syncContext.EmittedWarnings < MaxMetricViewSyncWarnings)
                    {
                        syncContext.EmittedWarnings++;
                        _logger.LogWarning(
                            "dbt sync detected metric view divergence on {MetricView} for semantic model {Model} ({Code}); pushdown disabled.",
                            mvTable.Identifier,
                            model.Name,
                            diag.Code);
                        warnings.Add($"Metric view '{DbtIdentifierSanitizer.ForLog(mvTable.Identifier.ToString())}' diverges from semantic model '{DbtIdentifierSanitizer.ForLog(model.Name)}' ({diag.Code}).");
                    }
                    else
                    {
                        syncContext.SuppressedWarnings++;
                    }
                }
            }
        }
    }
}
