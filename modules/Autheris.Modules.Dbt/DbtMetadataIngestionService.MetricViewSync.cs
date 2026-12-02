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

    private async Task CheckMetricViewSyncConsistencyAsync(
        TableMetadata mvTable,
        TenantId tenant,
        List<string> warnings,
        CancellationToken ct)
    {
        if (_semanticCatalog is null || mvTable.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return;
        }

        var allModels = await _semanticCatalog.ListSemanticModelsAsync(tenant, ct).ConfigureAwait(false);
        if (allModels.Count == 0)
        {
            return;
        }

        var allMetrics = await _semanticCatalog.ListMetricsAsync(null, tenant, ct).ConfigureAwait(false);
        var reverseTargets = MetricViewConsistencyChecker.ReadViewTargetSemanticModels(mvTable);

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
            bool matchesModel =
                reverseTargets.Any(t => string.Equals(t, model.Name, StringComparison.OrdinalIgnoreCase)) ||
                declaredTargets.Any(t => MetricViewConsistencyChecker.MatchesTableTarget(mvTable.Identifier, t));

            if (!matchesModel)
            {
                continue;
            }

            if (!MetricViewConsistencyChecker.ValidateConsistency(
                    model,
                    allModels,
                    modelMetrics,
                    mvTable,
                    out var diagnostics))
            {
                foreach (var diag in diagnostics)
                {
                    _logger.LogWarning(
                        "dbt sync detected metric view divergence on {MetricView} for semantic model {Model} ({Code}); pushdown disabled.",
                        mvTable.Identifier,
                        model.Name,
                        diag.Code);
                    warnings.Add($"Metric view '{DbtIdentifierSanitizer.ForLog(mvTable.Identifier.ToString())}' diverges from semantic model '{DbtIdentifierSanitizer.ForLog(model.Name)}' ({diag.Code}).");
                }
            }
        }
    }
}
