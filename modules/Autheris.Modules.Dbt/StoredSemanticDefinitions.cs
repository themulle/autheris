namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Model;

/// <summary>What an import keeps of the stored semantic catalog.</summary>
internal static class StoredSemanticDefinitions
{
    public static bool IsMetricOf(DbtMetric metric, DbtSemanticModel model) =>
        string.Equals(metric.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) ||
        metric.Measures.Any(name => model.Measures.Any(measure => string.Equals(measure.Name, name, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// A model whose product change was refused keeps its stored definition and the stored metrics over its measures: the grants on the model
    /// and its metrics were given for the base table of that definition. A refused model that was never stored has no product and stays hidden.
    /// </summary>
    public static async Task<DbtSemanticManifest> KeepRefusedAsync(
        ISemanticMetricImport import, DbtSemanticManifest manifest, IReadOnlyList<SemanticImportDiagnostic> refusals, CancellationToken ct)
    {
        if (refusals.Count == 0 || import is not ISemanticCatalogService catalog)
        {
            return manifest;
        }

        var refused = refusals.Select(static r => r.ModelName).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var kept = (await catalog.ListSemanticModelsAsync(ct).ConfigureAwait(false)).Where(m => refused.Contains(m.Name)).ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);
        if (kept.Count == 0)
        {
            return manifest;
        }

        var replaced = manifest.SemanticModels.Where(m => kept.ContainsKey(m.Name)).Concat(kept.Values).ToList();
        var keptMetrics = (await catalog.ListMetricsAsync(modelOrDataset: null, ct).ConfigureAwait(false)).Where(metric => kept.Values.Any(model => IsMetricOf(metric, model))).ToList();
        var keptNames = keptMetrics.Select(static m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return manifest with
        {
            SemanticModels = [.. manifest.SemanticModels.Select(m => kept.GetValueOrDefault(m.Name, m))],
            Metrics = [.. manifest.Metrics.Where(metric => !keptNames.Contains(metric.Name) && !replaced.Any(model => IsMetricOf(metric, model))), .. keptMetrics],
        };
    }
}
