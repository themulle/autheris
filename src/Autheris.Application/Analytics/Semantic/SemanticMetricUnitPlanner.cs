namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

public sealed record SemanticAtomicMetricUnit(
    string SlotKey,
    string MeasureAlias,
    DbtSemanticModel OwnerModel,
    DbtMeasure Measure,
    DbtMetric? SourceMetric,
    IReadOnlyList<string> EffectiveFilters);

public sealed record SemanticFilterExecutionGroup(
    string FilterKey,
    IReadOnlyList<string> RawFilters,
    IReadOnlyList<SemanticAtomicMetricUnit> Units,
    IReadOnlyList<string> FilterDimensionRefs,
    string? TimeDimension = null);

public enum SemanticEvaluationKind
{
    Simple,
    Cumulative,
    Ratio,
    Derived
}

public sealed record SemanticMetricInputBinding(
    string SlotKey,
    string? OffsetWindow = null,
    string? OffsetToGrain = null)
{
    public bool HasOffset => !string.IsNullOrWhiteSpace(OffsetWindow) || !string.IsNullOrWhiteSpace(OffsetToGrain);
}

public sealed record SemanticMetricEvaluationStep(
    string TargetKey,
    SemanticEvaluationKind Kind,
    DbtMetric Metric,
    string? SourceSlotKey = null,
    string? NumeratorSlotKey = null,
    string? DenominatorSlotKey = null,
    IReadOnlyDictionary<string, string>? AliasToSlotKey = null,
    IReadOnlyDictionary<string, SemanticMetricInputBinding>? InputBindings = null,
    SemanticMetricInputBinding? NumeratorBinding = null,
    SemanticMetricInputBinding? DenominatorBinding = null);

public sealed record SemanticMetricEvaluationPlan(
    IReadOnlyList<SemanticFilterExecutionGroup> FilterGroups,
    IReadOnlyList<SemanticMetricEvaluationStep> Evaluations,
    IReadOnlyDictionary<string, DbtMetric> AllDependencyMetrics,
    IReadOnlyDictionary<string, ResolvedSemanticMeasure> AllRequiredMeasures,
    IReadOnlyList<(DbtSemanticModel AnchorModel, string RawFilter)> FilterValidations)
{
    public bool HasCumulativeMetrics =>
        Evaluations.Any(static e => e.Kind == SemanticEvaluationKind.Cumulative);

    public bool HasOffsetInputs =>
        Evaluations.Any(static e =>
            (e.NumeratorBinding?.HasOffset == true) ||
            (e.DenominatorBinding?.HasOffset == true) ||
            (e.InputBindings is { Count: > 0 } && e.InputBindings.Values.Any(static b => b.HasOffset)));
}

/// <summary>
/// Compiles a set of requested dbt metrics into filter-scoped atomic execution units and topologically ordered
/// evaluation steps so every metric (and every ratio/derived input) keeps its own filters without global ANDing.
/// </summary>
public static class SemanticMetricUnitPlanner
{
    public static SemanticMetricEvaluationPlan Plan(
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        bool splitByTimeDimension = false)
    {
        ArgumentNullException.ThrowIfNull(requestedMetrics);
        ArgumentNullException.ThrowIfNull(allModels);
        ArgumentNullException.ThrowIfNull(catalogMetrics);

        if (allModels.Count == 0)
        {
            throw new InvalidOperationException("Cannot plan a semantic query because no semantic models are registered in the catalog.");
        }

        if (requestedMetrics.Count == 0)
        {
            throw new ArgumentException("At least one metric must be requested.", nameof(requestedMetrics));
        }

        var builder = new PlanBuilder(allModels, catalogMetrics);
        foreach (var metric in requestedMetrics)
        {
            builder.ResolveMetric(metric, inheritedFilters: [], isTopLevel: true);
        }

        return builder.Build(requestedMetrics, splitByTimeDimension);
    }

    internal static (DbtSemanticModel Model, DbtMeasure Measure) ResolveMeasureForSimpleMetric(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (metric.AggregationParams is { } ap)
        {
            var owner = allModels.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException($"Metric '{metric.Name}' references unknown semantic model '{ap.SemanticModel}'.");
            var synthetic = new DbtMeasure(
                Name: metric.Name,
                Aggregation: ap.Aggregation,
                Expr: ap.Expr,
                Description: metric.Description,
                Unit: metric.Unit,
                MinGroupSize: metric.MinGroupSize);
            return (owner, synthetic);
        }

        var explicitModel = ResolveExplicitModel(metric, allModels);
        if (metric.Measures.Count > 0)
        {
            return ResolveNamedMeasure(metric.Name, metric.Measures[0], explicitModel, allModels);
        }

        throw new ArgumentException($"Requested metrics '{metric.Name}' do not reference any resolvable measure.");
    }

    private static DbtSemanticModel? ResolveExplicitModel(DbtMetric metric, IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (metric.AggregationParams is { } ap && !string.IsNullOrWhiteSpace(ap.SemanticModel))
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Meta.TryGetValue("model", out var metaModel) || metric.Meta.TryGetValue("semantic_model", out metaModel))
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, metaModel, StringComparison.OrdinalIgnoreCase));
        }

        return null;
    }

    private static (DbtSemanticModel Model, DbtMeasure Measure) ResolveNamedMeasure(
        string metricName,
        string measureName,
        DbtSemanticModel? explicitModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (explicitModel is not null)
        {
            var onExplicit = explicitModel.Measures.FirstOrDefault(ms => string.Equals(ms.Name, measureName, StringComparison.OrdinalIgnoreCase));
            if (onExplicit is not null)
            {
                return (explicitModel, onExplicit);
            }
        }

        foreach (var model in allModels)
        {
            var found = model.Measures.FirstOrDefault(ms => string.Equals(ms.Name, measureName, StringComparison.OrdinalIgnoreCase));
            if (found is not null)
            {
                return (model, found);
            }
        }

        throw new ArgumentException($"Metric '{metricName}' references unknown measure '{measureName}'.");
    }

    private sealed class PlanBuilder(
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics)
    {
        private readonly Dictionary<string, DbtMetric> _dependencyMetrics = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _visiting = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<SemanticAtomicMetricUnit> _atomicUnits = [];
        private readonly Dictionary<string, SemanticAtomicMetricUnit> _atomicDedupe = new(StringComparer.Ordinal);
        private readonly List<SemanticMetricEvaluationStep> _evaluations = [];
        private readonly Dictionary<string, string> _resolvedEvaluations = new(StringComparer.Ordinal);
        private readonly List<(DbtSemanticModel AnchorModel, string RawFilter)> _filterValidations = [];
        private readonly HashSet<string> _filterValidationDedupe = new(StringComparer.Ordinal);
        private int _nextSlotId;

        public string ResolveMetric(DbtMetric metric, IReadOnlyList<string> inheritedFilters, bool isTopLevel)
        {
            var effectiveFilters = CombineFilters(inheritedFilters, metric.Filter);
            var filterKey = CanonicalFilterKey(effectiveFilters);
            var evalCacheKey = $"{metric.Name.ToLowerInvariant()}|{filterKey}";

            if (_resolvedEvaluations.TryGetValue(evalCacheKey, out var existingSlot))
            {
                // If previously resolved under an internal slot and now also requested at top level without inherited filters, ensure top-level alias exists.
                if (isTopLevel && !string.Equals(existingSlot, metric.Name, StringComparison.OrdinalIgnoreCase) &&
                    !_evaluations.Any(e => string.Equals(e.TargetKey, metric.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    _evaluations.Add(new SemanticMetricEvaluationStep(metric.Name, SemanticEvaluationKind.Simple, metric, SourceSlotKey: existingSlot));
                }

                return existingSlot;
            }

            if (!_visiting.Add(metric.Name))
            {
                throw new ArgumentException($"Circular metric dependency detected involving '{metric.Name}'.");
            }

            try
            {
                _dependencyMetrics[metric.Name] = metric;
                var metricType = (metric.Type ?? "simple").Trim().ToLowerInvariant();
                var targetKey = isTopLevel || inheritedFilters.Count == 0
                    ? metric.Name
                    : $"__eval_{_nextSlotId++}__{metric.Name}";

                string resultSlot = metricType switch
                {
                    "ratio" => ResolveRatioMetric(metric, effectiveFilters, targetKey),
                    "derived" => ResolveDerivedMetric(metric, effectiveFilters, targetKey),
                    "cumulative" => ResolveAtomicMetric(metric, effectiveFilters, targetKey, SemanticEvaluationKind.Cumulative),
                    _ => ResolveAtomicMetric(metric, effectiveFilters, targetKey, SemanticEvaluationKind.Simple)
                };

                _resolvedEvaluations[evalCacheKey] = resultSlot;
                return resultSlot;
            }
            finally
            {
                _visiting.Remove(metric.Name);
            }
        }

        private string ResolveAtomicMetric(
            DbtMetric metric,
            IReadOnlyList<string> effectiveFilters,
            string targetKey,
            SemanticEvaluationKind kind)
        {
            var (owner, measure) = ResolveMeasureForSimpleMetric(metric, allModels);
            var atomicSlot = RegisterAtomicUnit(owner, measure, metric, effectiveFilters);
            _evaluations.Add(new SemanticMetricEvaluationStep(targetKey, kind, metric, SourceSlotKey: atomicSlot));
            return targetKey;
        }

        private string ResolveRatioMetric(DbtMetric metric, IReadOnlyList<string> parentFilters, string targetKey)
        {
            // dbt 1.12 structured numerator / denominator metric inputs (with fallback to measure names for legacy manifests).
            if (metric.Numerator is not null && metric.Denominator is not null)
            {
                var numSlot = ResolveMetricInput(metric, metric.Numerator, parentFilters);
                var denSlot = ResolveMetricInput(metric, metric.Denominator, parentFilters);
                _evaluations.Add(new SemanticMetricEvaluationStep(
                    TargetKey: targetKey,
                    Kind: SemanticEvaluationKind.Ratio,
                    Metric: metric,
                    NumeratorSlotKey: numSlot,
                    DenominatorSlotKey: denSlot,
                    NumeratorBinding: new SemanticMetricInputBinding(numSlot, metric.Numerator.OffsetWindow, metric.Numerator.OffsetToGrain),
                    DenominatorBinding: new SemanticMetricInputBinding(denSlot, metric.Denominator.OffsetWindow, metric.Denominator.OffsetToGrain)));
                return targetKey;
            }

            // Legacy ratio using Measures[0] / Measures[1].
            if (metric.Measures.Count >= 2)
            {
                var numSlot = ResolveReferenceName(metric, metric.Measures[0], parentFilters, preferMetric: false);
                var denSlot = ResolveReferenceName(metric, metric.Measures[1], parentFilters, preferMetric: false);
                _evaluations.Add(new SemanticMetricEvaluationStep(
                    TargetKey: targetKey,
                    Kind: SemanticEvaluationKind.Ratio,
                    Metric: metric,
                    NumeratorSlotKey: numSlot,
                    DenominatorSlotKey: denSlot));
                return targetKey;
            }

            if (!string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                return ResolveDerivedMetric(metric, parentFilters, targetKey);
            }

            throw new ArgumentException($"Ratio metric '{metric.Name}' does not define numerator and denominator inputs.");
        }

        private string ResolveDerivedMetric(DbtMetric metric, IReadOnlyList<string> parentFilters, string targetKey)
        {
            var aliasMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var bindings = new Dictionary<string, SemanticMetricInputBinding>(StringComparer.OrdinalIgnoreCase);

            if (metric.InputMetrics is { Count: > 0 })
            {
                foreach (var input in metric.InputMetrics)
                {
                    var childSlot = ResolveMetricInput(metric, input, parentFilters);
                    var binding = new SemanticMetricInputBinding(childSlot, input.OffsetWindow, input.OffsetToGrain);
                    aliasMap[input.EffectiveAlias] = childSlot;
                    bindings[input.EffectiveAlias] = binding;
                    if (!string.Equals(input.EffectiveAlias, input.Name, StringComparison.OrdinalIgnoreCase) &&
                        !aliasMap.ContainsKey(input.Name))
                    {
                        aliasMap[input.Name] = childSlot;
                        bindings[input.Name] = binding;
                    }
                }
            }

            // Also resolve legacy derived metrics that reference catalog metrics or measures directly in TypeParams or Measures.
            if (!string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                var ast = SemanticMetricExpressionParser.Parse(metric.TypeParams);
                var identifiers = SemanticMetricExpressionParser.CollectIdentifiers(ast);
                foreach (var ident in identifiers)
                {
                    if (aliasMap.ContainsKey(ident))
                    {
                        continue;
                    }

                    var slot = ResolveReferenceName(metric, ident, parentFilters, preferMetric: true);
                    aliasMap[ident] = slot;
                    bindings[ident] = new SemanticMetricInputBinding(slot);
                }
            }
            else if (metric.Measures.Count >= 2)
            {
                var firstSlot = ResolveReferenceName(metric, metric.Measures[0], parentFilters, preferMetric: false);
                var secondSlot = ResolveReferenceName(metric, metric.Measures[1], parentFilters, preferMetric: false);
                aliasMap[metric.Measures[0]] = firstSlot;
                aliasMap[metric.Measures[1]] = secondSlot;
                bindings[metric.Measures[0]] = new SemanticMetricInputBinding(firstSlot);
                bindings[metric.Measures[1]] = new SemanticMetricInputBinding(secondSlot);
            }

            if (aliasMap.Count == 0 && _atomicUnits.Count == 0)
            {
                throw new ArgumentException($"Derived metric '{metric.Name}' does not reference any resolvable metric or measure.");
            }

            _evaluations.Add(new SemanticMetricEvaluationStep(
                TargetKey: targetKey,
                Kind: SemanticEvaluationKind.Derived,
                Metric: metric,
                AliasToSlotKey: aliasMap,
                InputBindings: bindings));
            return targetKey;
        }

        private string ResolveMetricInput(DbtMetric parentMetric, DbtMetricInput input, IReadOnlyList<string> parentFilters)
        {
            var inputFilters = CombineFilters(parentFilters, input.Filter);
            return ResolveReferenceName(parentMetric, input.Name, inputFilters, preferMetric: true);
        }

        private string ResolveReferenceName(
            DbtMetric parentMetric,
            string refName,
            IReadOnlyList<string> effectiveFilters,
            bool preferMetric)
        {
            if (preferMetric &&
                !string.Equals(refName, parentMetric.Name, StringComparison.OrdinalIgnoreCase) &&
                catalogMetrics.TryGetValue(refName, out var subMetric))
            {
                return ResolveMetric(subMetric, effectiveFilters, isTopLevel: false);
            }

            var explicitModel = ResolveExplicitModel(parentMetric, allModels);
            // Check if refName is a declared measure on explicitModel or any model.
            if (explicitModel is not null &&
                explicitModel.Measures.FirstOrDefault(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase)) is { } expMs)
            {
                return RegisterAtomicUnit(explicitModel, expMs, sourceMetric: null, effectiveFilters);
            }

            foreach (var model in allModels)
            {
                var found = model.Measures.FirstOrDefault(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase));
                if (found is not null)
                {
                    return RegisterAtomicUnit(model, found, sourceMetric: null, effectiveFilters);
                }
            }

            if (!preferMetric &&
                !string.Equals(refName, parentMetric.Name, StringComparison.OrdinalIgnoreCase) &&
                catalogMetrics.TryGetValue(refName, out var fallbackMetric))
            {
                return ResolveMetric(fallbackMetric, effectiveFilters, isTopLevel: false);
            }

            throw new ArgumentException($"Metric '{parentMetric.Name}' references unknown measure or metric '{refName}'.");
        }

        private string RegisterAtomicUnit(
            DbtSemanticModel owner,
            DbtMeasure measure,
            DbtMetric? sourceMetric,
            IReadOnlyList<string> effectiveFilters)
        {
            foreach (var rawFilter in effectiveFilters)
            {
                var dedupeKey = $"{owner.Name.ToLowerInvariant()}|{rawFilter}";
                if (_filterValidationDedupe.Add(dedupeKey))
                {
                    _filterValidations.Add((owner, rawFilter));
                }
            }

            var filterKey = CanonicalFilterKey(effectiveFilters);
            var atomicKey = $"{owner.Name.ToLowerInvariant()}|{measure.Name.ToLowerInvariant()}|{filterKey}";
            if (_atomicDedupe.TryGetValue(atomicKey, out var existing))
            {
                return existing.SlotKey;
            }

            // When unfiltered or single-use without collision, use clean measure name; slot keys prevent collisions across filter sets.
            var slotKey = $"__slot_{_nextSlotId++}__{measure.Name}";
            var unit = new SemanticAtomicMetricUnit(slotKey, measure.Name, owner, measure, sourceMetric, effectiveFilters);
            _atomicDedupe[atomicKey] = unit;
            _atomicUnits.Add(unit);
            return slotKey;
        }

        public SemanticMetricEvaluationPlan Build(IReadOnlyList<DbtMetric> requestedMetrics, bool splitByTimeDimension)
        {
            if (_atomicUnits.Count == 0)
            {
                throw new ArgumentException(
                    $"Requested metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' do not reference any resolvable measure.");
            }

            var filterGroups = new List<SemanticFilterExecutionGroup>();
            // Measures of one model can be bucketed by different time dimensions. When a query groups or filters by metric_time and such
            // measures meet, each time dimension gets its own leg (an own filter group); the legs are merged by group key.
            var splitModels = splitByTimeDimension ? ModelsWithSeveralTimeDimensions() : [];
            string TimeKeyOf(SemanticAtomicMetricUnit u) =>
                splitModels.Contains(u.OwnerModel.Name)
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForMeasure(u.OwnerModel, u.Measure, u.SourceMetric)?.Name ?? string.Empty
                    : string.Empty;

            foreach (var grp in _atomicUnits.GroupBy(u => CanonicalFilterKey(u.EffectiveFilters) + (TimeKeyOf(u) is { Length: > 0 } t ? "\u001etime=" + t : string.Empty), StringComparer.Ordinal))
            {
                var units = grp.ToList();
                var rawFilters = units
                    .SelectMany(u => u.EffectiveFilters)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();

                var dimRefs = new List<string>();
                foreach (var rf in rawFilters)
                {
                    foreach (var tRef in SemanticDbtFilterTemplate.ExtractReferences(rf))
                    {
                        if (!dimRefs.Contains(tRef.RawQualifiedName, StringComparer.OrdinalIgnoreCase))
                        {
                            dimRefs.Add(tRef.RawQualifiedName);
                        }
                    }
                }

                var legTime = TimeKeyOf(units[0]);
                filterGroups.Add(new SemanticFilterExecutionGroup(grp.Key, rawFilters, units, dimRefs, legTime.Length > 0 ? legTime : null));
            }

            var allRequiredMeasures = new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase);
            foreach (var unit in _atomicUnits)
            {
                allRequiredMeasures[unit.Measure.Name] = new ResolvedSemanticMeasure(unit.OwnerModel, unit.Measure);
            }

            return new SemanticMetricEvaluationPlan(
                FilterGroups: filterGroups,
                Evaluations: _evaluations,
                AllDependencyMetrics: _dependencyMetrics,
                AllRequiredMeasures: allRequiredMeasures,
                FilterValidations: _filterValidations);
        }

        private HashSet<string> ModelsWithSeveralTimeDimensions()
        {
            var timeDimensionsByModel = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var unit in _atomicUnits)
            {
                var name = SemanticTimeGrainHelper.ResolveTimeDimensionForMeasure(unit.OwnerModel, unit.Measure, unit.SourceMetric)?.Name ?? string.Empty;
                if (!timeDimensionsByModel.TryGetValue(unit.OwnerModel.Name, out var set))
                {
                    timeDimensionsByModel[unit.OwnerModel.Name] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }

                set.Add(name);
            }

            return timeDimensionsByModel.Where(kv => kv.Value.Count > 1).Select(kv => kv.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        private static List<string> CombineFilters(IReadOnlyList<string> inherited, string? additional)
        {
            if (string.IsNullOrWhiteSpace(additional))
            {
                return inherited.Count == 0 ? [] : [.. inherited];
            }

            var list = new List<string>(inherited.Count + 1);
            list.AddRange(inherited);
            var trimmed = additional.Trim();
            if (!list.Contains(trimmed, StringComparer.Ordinal))
            {
                list.Add(trimmed);
            }

            return list;
        }

        private static string CanonicalFilterKey(IReadOnlyList<string> filters)
        {
            if (filters.Count == 0)
            {
                return string.Empty;
            }

            return string.Join(" && ", filters
                .Where(f => !string.IsNullOrWhiteSpace(f))
                .Select(f => f.Trim())
                .Distinct(StringComparer.Ordinal)
                .OrderBy(f => f, StringComparer.Ordinal));
        }
    }
}
