namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// Result of resolving semantic models, measures, dimensions, and entity join paths for a metric query.
/// </summary>
public sealed record SemanticJoinPlan(
    DbtSemanticModel AnchorModel,
    IReadOnlyList<DbtSemanticModel> InvolvedModels,
    IReadOnlyList<SemanticModelJoin> Joins,
    IReadOnlyDictionary<string, ResolvedSemanticMeasure> RequiredMeasures,
    IReadOnlyDictionary<string, string> DimensionToModel,
    IReadOnlyDictionary<string, DbtMetric> AllDependencyMetrics);

/// <summary>
/// Resolves cross-model entity join paths and recursive metric dependencies across dbt semantic models.
/// Joins follow declared entity relationships (<c>primary</c>/<c>unique</c> to <c>foreign</c>/<c>primary</c>/<c>unique</c>)
/// so callers only name metrics, dimensions, and filters.
/// </summary>
public static class SemanticEntityJoinPlanner
{
    public static SemanticJoinPlan BuildPlan(
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        IReadOnlyList<string>? groupByDimensions = null,
        IReadOnlyCollection<string>? filterColumns = null,
        string? explicitModelName = null)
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

        // 1. Expand metric dependencies recursively (a ratio or derived metric may reference other metrics or raw measures).
        var dependencyMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
        var visiting = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var requiredMeasures = new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase);
        var measureModels = new List<DbtSemanticModel>();

        foreach (var metric in requestedMetrics)
        {
            CollectMetricDependencies(metric, allModels, catalogMetrics, dependencyMetrics, visiting, requiredMeasures, measureModels);
        }

        if (requiredMeasures.Count == 0)
        {
            throw new ArgumentException($"Requested metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' do not reference any resolvable measure.");
        }

        return BuildPlanFromMeasures(
            requestedMetrics,
            allModels,
            dependencyMetrics,
            requiredMeasures,
            measureModels,
            groupByDimensions,
            filterColumns,
            explicitModelName);
    }

    internal static SemanticJoinPlan BuildPlanForFilterGroup(
        SemanticFilterExecutionGroup filterGroup,
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> allDependencyMetrics,
        IReadOnlyList<string>? groupByDimensions = null,
        IReadOnlyCollection<string>? requestFilterColumns = null,
        string? explicitModelName = null)
    {
        var requiredMeasures = new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase);
        var measureModels = new List<DbtSemanticModel>();
        foreach (var unit in filterGroup.Units)
        {
            requiredMeasures[unit.Measure.Name] = new ResolvedSemanticMeasure(unit.OwnerModel, unit.Measure);
            measureModels.Add(unit.OwnerModel);
        }

        var combinedFilterCols = new List<string>();
        if (requestFilterColumns is not null)
        {
            combinedFilterCols.AddRange(requestFilterColumns);
        }

        combinedFilterCols.AddRange(filterGroup.FilterDimensionRefs);

        return BuildPlanFromMeasures(
            requestedMetrics,
            allModels,
            allDependencyMetrics,
            requiredMeasures,
            measureModels,
            groupByDimensions,
            combinedFilterCols,
            explicitModelName);
    }

    private static SemanticJoinPlan BuildPlanFromMeasures(
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> dependencyMetrics,
        Dictionary<string, ResolvedSemanticMeasure> requiredMeasures,
        List<DbtSemanticModel> measureModels,
        IReadOnlyList<string>? groupByDimensions,
        IReadOnlyCollection<string>? filterColumns,
        string? explicitModelName)
    {
        // 2. Choose the anchor model (explicitly named model, or the model owning the most required measures).
        DbtSemanticModel anchorModel;
        if (!string.IsNullOrWhiteSpace(explicitModelName) &&
            allModels.FirstOrDefault(m => string.Equals(m.Name, explicitModelName, StringComparison.OrdinalIgnoreCase)) is { } explicitModel)
        {
            anchorModel = explicitModel;
        }
        else
        {
            anchorModel = measureModels
                .GroupBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count())
                .First()
                .First();
        }

        var factModels = requiredMeasures.Values
            .Select(rm => rm.Model)
            .GroupBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
        var factModelNames = new HashSet<string>(factModels.Select(m => m.Name), StringComparer.OrdinalIgnoreCase);

        // 3. Resolve which model owns each requested dimension (groupBy + filter columns).
        var dimensionToModel = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var targetModels = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase)
        {
            [anchorModel.Name] = anchorModel
        };
        var dimensionOnlyTargets = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase);

        foreach (var rm in requiredMeasures.Values)
        {
            targetModels[rm.Model.Name] = rm.Model;
        }

        var allRequestedDims = new List<string>();
        if (groupByDimensions is not null)
        {
            allRequestedDims.AddRange(groupByDimensions);
        }

        if (filterColumns is not null)
        {
            allRequestedDims.AddRange(filterColumns);
        }

        foreach (var rawDim in allRequestedDims)
        {
            if (string.IsNullOrWhiteSpace(rawDim))
            {
                continue;
            }

            if (SemanticTimeGrainHelper.TryParseDimensionRef(rawDim, allModels, out var timeRef) && timeRef is not null)
            {
                if (timeRef.IsMetricTime)
                {
                    dimensionToModel[rawDim] = anchorModel.Name;
                    dimensionToModel.TryAdd("metric_time", anchorModel.Name);
                    continue;
                }

                var timeDimOwner = ResolveDimensionOwner(timeRef.QualifiedBaseName, timeRef.BaseDimensionName, anchorModel, targetModels.Values, allModels);
                if (timeDimOwner is not null)
                {
                    dimensionToModel[rawDim] = timeDimOwner.Name;
                    dimensionToModel.TryAdd(timeRef.BaseDimensionName, timeDimOwner.Name);
                    targetModels[timeDimOwner.Name] = timeDimOwner;
                    if (!factModelNames.Contains(timeDimOwner.Name))
                    {
                        dimensionOnlyTargets[timeDimOwner.Name] = timeDimOwner;
                    }
                }
                else
                {
                    dimensionToModel.TryAdd(rawDim, anchorModel.Name);
                }

                continue;
            }

            var dimName = StripEntityPrefix(rawDim);
            var owner = ResolveDimensionOwner(rawDim, dimName, anchorModel, targetModels.Values, allModels);
            if (owner is not null)
            {
                if (rawDim.Contains("__", StringComparison.Ordinal))
                {
                    dimensionToModel[rawDim] = owner.Name;
                }

                if (!dimensionToModel.ContainsKey(dimName))
                {
                    dimensionToModel[dimName] = owner.Name;
                }

                targetModels[owner.Name] = owner;
                if (!factModelNames.Contains(owner.Name))
                {
                    dimensionOnlyTargets[owner.Name] = owner;
                }
            }
            else if (rawDim.Contains("__", StringComparison.Ordinal) && allModels.Any(m => HasDimensionOrEntity(m, dimName)))
            {
                throw new ArgumentException($"Dimension '{rawDim}' references unknown entity prefix for dimension '{dimName}'.");
            }
            else if (!dimensionToModel.ContainsKey(dimName))
            {
                // Fallback to anchor model for physical columns that are not explicitly listed as semantic dimensions.
                dimensionToModel[dimName] = anchorModel.Name;
            }
        }

        // 4. Plan entity join paths without allowing measure fan-out (primary/unique -> foreign).
        var involvedModels = new List<DbtSemanticModel> { anchorModel };
        var involvedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { anchorModel.Name };
        var joins = new List<SemanticModelJoin>();

        // 4a. First join dimension-only targets from anchorModel strictly via fan-out-free paths (right side must be primary/unique).
        foreach (var dimTarget in dimensionOnlyTargets.Values)
        {
            if (involvedNames.Contains(dimTarget.Name))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(dimTarget.NodeRelation) &&
                involvedModels.Any(m => string.Equals(m.NodeRelation, dimTarget.NodeRelation, StringComparison.OrdinalIgnoreCase)))
            {
                involvedModels.Add(dimTarget);
                involvedNames.Add(dimTarget.Name);
                continue;
            }

            // In a multi-fact query, a dimension target may be reachable from one of the other fact models directly.
            var startForDim = factModels.Count > 1
                ? involvedModels.Concat(factModels).DistinctBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList()
                : involvedModels;

            var safePath = FindShortestEntityJoinPath(startForDim, dimTarget, allModels, allowFanOut: false);
            if (safePath is null)
            {
                // Check if only a fan-out path exists to give an explicit diagnostic.
                var fanOutPath = FindShortestEntityJoinPath(startForDim, dimTarget, allModels, allowFanOut: true);
                if (fanOutPath is not null)
                {
                    throw new ArgumentException(
                        $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' cannot join semantic model '{anchorModel.Name}' to '{dimTarget.Name}' because joining from a primary/unique entity to a foreign entity would cause measure fan-out.");
                }

                throw new ArgumentException(
                    $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' span semantic models ('{anchorModel.Name}' and '{dimTarget.Name}') with no declared entity join path.");
            }

            foreach (var step in safePath)
            {
                AddJoinStep(step, joins, involvedModels, involvedNames, allModels);
            }
        }

        // 4b. For multi-fact queries, verify each fact model is connected via a valid entity bridge AND can reach every required dimension without fan-out.
        foreach (var factTarget in factModels)
        {
            if (!involvedNames.Contains(factTarget.Name))
            {
                if (!string.IsNullOrWhiteSpace(factTarget.NodeRelation) &&
                    involvedModels.Any(m => string.Equals(m.NodeRelation, factTarget.NodeRelation, StringComparison.OrdinalIgnoreCase)))
                {
                    involvedModels.Add(factTarget);
                    involvedNames.Add(factTarget.Name);
                }
                else
                {
                    // Multi-fact models are evaluated independently per fact model and merged by group key,
                    // so connecting two fact models through a shared primary/unique bridge model OR aligning them on metric_time is valid.
                    var bridgePath = FindShortestEntityJoinPath(involvedModels, factTarget, allModels, allowFanOut: true);
                    if (bridgePath is null)
                    {
                        if (CanAlignFactsOnTimeAxis(anchorModel, factTarget, groupByDimensions, filterColumns, allModels))
                        {
                            involvedModels.Add(factTarget);
                            involvedNames.Add(factTarget.Name);
                        }
                        else
                        {
                            throw new ArgumentException(
                                $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' span semantic models ('{anchorModel.Name}' and '{factTarget.Name}') with no declared entity join path.");
                        }
                    }
                    else
                    {
                        foreach (var step in bridgePath)
                        {
                            AddJoinStep(step, joins, involvedModels, involvedNames, allModels);
                        }
                    }
                }
            }

            // Ensure this fact model can reach every GroupBy dimension and semantic filter dimension without measure fan-out.
            EnsureFactReachesDimensions(factTarget, groupByDimensions, onlyDeclaredDimensions: false, requestedMetrics, allModels, dimensionToModel, joins, involvedModels, involvedNames);
            EnsureFactReachesDimensions(factTarget, filterColumns, onlyDeclaredDimensions: true, requestedMetrics, allModels, dimensionToModel, joins, involvedModels, involvedNames);
        }

        return new SemanticJoinPlan(
            AnchorModel: anchorModel,
            InvolvedModels: involvedModels,
            Joins: joins,
            RequiredMeasures: requiredMeasures,
            DimensionToModel: dimensionToModel,
            AllDependencyMetrics: dependencyMetrics);
    }

    private static void EnsureFactReachesDimensions(
        DbtSemanticModel factTarget,
        IEnumerable<string>? rawDims,
        bool onlyDeclaredDimensions,
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, string> dimensionToModel,
        List<SemanticModelJoin> joins,
        List<DbtSemanticModel> involvedModels,
        HashSet<string> involvedNames)
    {
        if (rawDims is null)
        {
            return;
        }

        foreach (var rawDim in rawDims)
        {
            if (string.IsNullOrWhiteSpace(rawDim))
            {
                continue;
            }

            if (SemanticTimeGrainHelper.TryParseDimensionRef(rawDim, allModels, out var timeRef) && timeRef is not null)
            {
                if (timeRef.IsMetricTime)
                {
                    if (SemanticTimeGrainHelper.ResolveTimeDimensionForModel(factTarget) is null)
                    {
                        throw new ArgumentException(
                            $"Semantic model '{factTarget.Name}' does not declare a time dimension for '{rawDim}'.");
                    }

                    continue;
                }

                var timeLeaf = timeRef.BaseDimensionName;
                if (HasDimensionOrEntity(factTarget, timeLeaf))
                {
                    continue;
                }

                var reachableTimeModel = ResolveReachableDimensionOwnerForFact(timeRef.QualifiedBaseName, timeLeaf, factTarget, allModels);
                if (reachableTimeModel is null)
                {
                    var timeOwnerName = dimensionToModel.TryGetValue(rawDim, out var tqm) ? tqm
                        : dimensionToModel.TryGetValue(timeLeaf, out var tlm) ? tlm
                        : null;
                    var timeOwner = timeOwnerName is not null
                        ? allModels.FirstOrDefault(m => string.Equals(m.Name, timeOwnerName, StringComparison.OrdinalIgnoreCase))
                        : null;
                    if (timeOwner is not null && !string.Equals(timeOwner.Name, factTarget.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new ArgumentException(
                            $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' span semantic models ('{factTarget.Name}' and '{timeOwner.Name}') with no declared entity join path.");
                    }
                }
                else if (!string.Equals(reachableTimeModel.Name, factTarget.Name, StringComparison.OrdinalIgnoreCase))
                {
                    var safeTimePath = FindShortestEntityJoinPath([factTarget], reachableTimeModel, allModels, allowFanOut: false);
                    if (safeTimePath is not null)
                    {
                        foreach (var step in safeTimePath)
                        {
                            AddJoinStep(step, joins, involvedModels, involvedNames, allModels);
                        }
                    }
                }

                continue;
            }

            var leaf = StripEntityPrefix(rawDim);
            if (onlyDeclaredDimensions && !allModels.Any(m => HasDimensionOrEntity(m, leaf)))
            {
                continue;
            }

            if (HasDimensionOrEntity(factTarget, leaf))
            {
                continue;
            }

            var reachableDimModel = ResolveReachableDimensionOwnerForFact(rawDim, leaf, factTarget, allModels);
            if (reachableDimModel is null)
            {
                var dimOwnerName = dimensionToModel.TryGetValue(rawDim, out var qm) ? qm
                    : dimensionToModel.TryGetValue(leaf, out var lm) ? lm
                    : null;
                var dimOwner = dimOwnerName is not null
                    ? allModels.FirstOrDefault(m => string.Equals(m.Name, dimOwnerName, StringComparison.OrdinalIgnoreCase))
                    : null;

                if (dimOwner is not null && !string.Equals(dimOwner.Name, factTarget.Name, StringComparison.OrdinalIgnoreCase))
                {
                    if (FindShortestEntityJoinPath([factTarget], dimOwner, allModels, allowFanOut: true) is not null)
                    {
                        throw new ArgumentException(
                            $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' cannot join semantic model '{factTarget.Name}' to '{dimOwner.Name}' because joining from a primary/unique entity to a foreign entity would cause measure fan-out.");
                    }

                    throw new ArgumentException(
                        $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' span semantic models ('{factTarget.Name}' and '{dimOwner.Name}') with no declared entity join path.");
                }
            }
            else if (!string.Equals(reachableDimModel.Name, factTarget.Name, StringComparison.OrdinalIgnoreCase))
            {
                var safeDimPath = FindShortestEntityJoinPath([factTarget], reachableDimModel, allModels, allowFanOut: false);
                if (safeDimPath is not null)
                {
                    foreach (var step in safeDimPath)
                    {
                        AddJoinStep(step, joins, involvedModels, involvedNames, allModels);
                    }
                }
            }
        }
    }

    private static void AddJoinStep(
        SemanticModelJoin step,
        List<SemanticModelJoin> joins,
        List<DbtSemanticModel> involvedModels,
        HashSet<string> involvedNames,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (!joins.Any(j =>
            string.Equals(j.LeftModel, step.LeftModel, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(j.RightModel, step.RightModel, StringComparison.OrdinalIgnoreCase)))
        {
            joins.Add(step);
        }

        if (involvedNames.Add(step.RightModel))
        {
            var rightModel = allModels.First(m => string.Equals(m.Name, step.RightModel, StringComparison.OrdinalIgnoreCase));
            involvedModels.Add(rightModel);
        }
    }

    /// <summary>
    /// Returns true if <paramref name="target"/> is <paramref name="from"/>, shares its physical <c>NodeRelation</c>,
    /// or is reachable via entity joins whose right side is <c>primary</c> or <c>unique</c> (zero measure fan-out).
    /// </summary>
    public static bool CanReachModelWithoutFanOut(
        DbtSemanticModel from,
        DbtSemanticModel target,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (string.Equals(from.Name, target.Name, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(from.NodeRelation) &&
            string.Equals(from.NodeRelation, target.NodeRelation, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return FindShortestEntityJoinPath([from], target, allModels, allowFanOut: false) is not null;
    }

    private static DbtSemanticModel? ResolveReachableDimensionOwnerForFact(
        string rawDim,
        string leaf,
        DbtSemanticModel factModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (HasDimensionOrEntity(factModel, leaf))
        {
            return factModel;
        }

        int dunderIdx = rawDim.IndexOf("__", StringComparison.Ordinal);
        if (dunderIdx > 0)
        {
            var entityPrefix = rawDim[..dunderIdx];
            var byEntity = allModels
                .Where(m => m.Entities.Any(e => IsPrimaryOrUnique(e) && MatchesEntityKey(e, entityPrefix)) && HasDimensionOrEntity(m, leaf))
                .ToList();
            if (byEntity.Count > 1)
            {
                throw BuildAmbiguousDimensionException(rawDim, leaf, byEntity);
            }

            return byEntity.Count == 1 && CanReachModelWithoutFanOut(factModel, byEntity[0], allModels)
                ? byEntity[0]
                : null;
        }

        var reachable = allModels
            .Where(m => HasDimensionOrEntity(m, leaf) && CanReachModelWithoutFanOut(factModel, m, allModels))
            .ToList();
        if (reachable.Count > 1)
        {
            throw BuildAmbiguousDimensionException(rawDim, leaf, reachable);
        }

        return reachable.Count == 1 ? reachable[0] : null;
    }

    private static void CollectMetricDependencies(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        Dictionary<string, DbtMetric> dependencyMetrics,
        HashSet<string> visiting,
        Dictionary<string, ResolvedSemanticMeasure> requiredMeasures,
        List<DbtSemanticModel> measureModels)
    {
        if (!visiting.Add(metric.Name))
        {
            throw new ArgumentException($"Circular metric dependency detected involving '{metric.Name}'.");
        }

        try
        {
            dependencyMetrics[metric.Name] = metric;

            if (metric.AggregationParams is { } aggParams)
            {
                var aggOwner = allModels.FirstOrDefault(m => string.Equals(m.Name, aggParams.SemanticModel, StringComparison.OrdinalIgnoreCase))
                    ?? throw new ArgumentException($"Metric '{metric.Name}' references unknown semantic model '{aggParams.SemanticModel}'.");
                var syntheticMeasure = new DbtMeasure(metric.Name, aggParams.Aggregation, aggParams.Expr, metric.Description, metric.Unit, metric.MinGroupSize);
                requiredMeasures[syntheticMeasure.Name] = new ResolvedSemanticMeasure(aggOwner, syntheticMeasure);
                measureModels.Add(aggOwner);
                return;
            }

            var explicitModel = ResolveExplicitModel(metric, allModels);
            var referencedNames = new List<string>(metric.Measures);

            if (metric.Numerator is not null && !referencedNames.Contains(metric.Numerator.Name, StringComparer.OrdinalIgnoreCase))
            {
                referencedNames.Add(metric.Numerator.Name);
            }

            if (metric.Denominator is not null && !referencedNames.Contains(metric.Denominator.Name, StringComparer.OrdinalIgnoreCase))
            {
                referencedNames.Add(metric.Denominator.Name);
            }

            if (metric.InputMetrics is { Count: > 0 })
            {
                foreach (var input in metric.InputMetrics)
                {
                    if (!referencedNames.Contains(input.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        referencedNames.Add(input.Name);
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                // Tokenize TypeParams once and extract identifiers matching catalog metrics, model measures, or derived inputs.
                var typeParamTokens = ExtractWordTokens(metric.TypeParams);

                foreach (var catMetric in catalogMetrics.Values)
                {
                    if (!string.Equals(catMetric.Name, metric.Name, StringComparison.OrdinalIgnoreCase) &&
                        typeParamTokens.Contains(catMetric.Name) &&
                        !referencedNames.Contains(catMetric.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        referencedNames.Add(catMetric.Name);
                    }
                }

                foreach (var model in allModels)
                {
                    foreach (var ms in model.Measures)
                    {
                        if (typeParamTokens.Contains(ms.Name) &&
                            !referencedNames.Contains(ms.Name, StringComparer.OrdinalIgnoreCase))
                        {
                            referencedNames.Add(ms.Name);
                        }
                    }
                }

                if (string.Equals(metric.Type, "derived", StringComparison.OrdinalIgnoreCase) &&
                    !metric.TypeParams.TrimStart().StartsWith('{', StringComparison.Ordinal))
                {
                    var inputAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (metric.InputMetrics is { Count: > 0 })
                    {
                        foreach (var input in metric.InputMetrics)
                        {
                            inputAliases.Add(input.EffectiveAlias);
                            inputAliases.Add(input.Name);
                        }
                    }

                    var ast = SemanticMetricExpressionParser.Parse(metric.TypeParams);
                    foreach (var ident in SemanticMetricExpressionParser.CollectIdentifiers(ast))
                    {
                        if (!inputAliases.Contains(ident) &&
                            !referencedNames.Contains(ident, StringComparer.OrdinalIgnoreCase))
                        {
                            referencedNames.Add(ident);
                        }
                    }
                }
            }

            bool prefersMetrics = metric.Numerator is not null || metric.Denominator is not null || metric.InputMetrics is { Count: > 0 };

            foreach (var refName in referencedNames)
            {
                // For dbt 1.12 structured ratio/derived inputs, metric references take precedence over measure names.
                if (!string.Equals(refName, metric.Name, StringComparison.OrdinalIgnoreCase) &&
                    catalogMetrics.TryGetValue(refName, out var subMetric) &&
                    (prefersMetrics ||
                     (!HasMeasureNamed(explicitModel, refName) &&
                      !allModels.Any(m => m.Measures.Any(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase))))))
                {
                    CollectMetricDependencies(subMetric, allModels, catalogMetrics, dependencyMetrics, visiting, requiredMeasures, measureModels);
                    continue;
                }

                // Resolve measure ownership.
                DbtSemanticModel? owner = null;
                DbtMeasure? measure = null;

                if (explicitModel is not null)
                {
                    measure = explicitModel.Measures.FirstOrDefault(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase));
                    if (measure is not null)
                    {
                        owner = explicitModel;
                    }
                }

                if (owner is null)
                {
                    foreach (var m in allModels)
                    {
                        var found = m.Measures.FirstOrDefault(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase));
                        if (found is not null)
                        {
                            owner = m;
                            measure = found;
                            break;
                        }
                    }
                }

                if (owner is null && catalogMetrics.TryGetValue(refName, out var fallbackSubMetric) &&
                    !string.Equals(refName, metric.Name, StringComparison.OrdinalIgnoreCase))
                {
                    CollectMetricDependencies(fallbackSubMetric, allModels, catalogMetrics, dependencyMetrics, visiting, requiredMeasures, measureModels);
                    continue;
                }

                if (owner is not null && measure is not null)
                {
                    requiredMeasures[measure.Name] = new ResolvedSemanticMeasure(owner, measure);
                    measureModels.Add(owner);
                }
                else
                {
                    throw new ArgumentException($"Metric '{metric.Name}' references unknown measure or metric '{refName}'.");
                }
            }
        }
        finally
        {
            visiting.Remove(metric.Name);
        }
    }

    private static DbtSemanticModel? ResolveExplicitModel(DbtMetric metric, IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (metric.Meta.TryGetValue("model", out var metaModel) || metric.Meta.TryGetValue("semantic_model", out metaModel))
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, metaModel, StringComparison.OrdinalIgnoreCase));
        }

        return null;
    }

    private static bool HasMeasureNamed(DbtSemanticModel? model, string name) =>
        model is not null && model.Measures.Any(ms => string.Equals(ms.Name, name, StringComparison.OrdinalIgnoreCase));

    private static DbtSemanticModel? ResolveDimensionOwner(
        string rawDim,
        string dimName,
        DbtSemanticModel anchorModel,
        IEnumerable<DbtSemanticModel> currentTargets,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        // If qualified as entity__dimension, resolve strictly via the matching primary/unique entity.
        int dunderIdx = rawDim.IndexOf("__", StringComparison.Ordinal);
        if (dunderIdx > 0)
        {
            var entityPrefix = rawDim[..dunderIdx];
            var byEntity = allModels
                .Where(m => m.Entities.Any(e => IsPrimaryOrUnique(e) && MatchesEntityKey(e, entityPrefix)) && HasDimensionOrEntity(m, dimName))
                .ToList();
            if (byEntity.Count > 1)
            {
                throw BuildAmbiguousDimensionException(rawDim, dimName, byEntity);
            }

            if (byEntity.Count == 1)
            {
                return byEntity[0];
            }

            return anchorModel.Entities.Any(e => MatchesEntityKey(e, entityPrefix)) && HasDimensionOrEntity(anchorModel, dimName)
                ? anchorModel
                : null;
        }

        if (HasDimensionOrEntity(anchorModel, dimName))
        {
            return anchorModel;
        }

        var reachable = allModels
            .Where(m => HasDimensionOrEntity(m, dimName) && CanReachModelWithoutFanOut(anchorModel, m, allModels))
            .ToList();
        if (reachable.Count > 1)
        {
            throw BuildAmbiguousDimensionException(rawDim, dimName, reachable);
        }

        if (reachable.Count == 1)
        {
            return reachable[0];
        }

        var allMatching = allModels
            .Where(m => HasDimensionOrEntity(m, dimName))
            .ToList();
        if (allMatching.Count > 1)
        {
            throw BuildAmbiguousDimensionException(rawDim, dimName, allMatching);
        }

        return allMatching.Count == 1 ? allMatching[0] : null;
    }

    private static ArgumentException BuildAmbiguousDimensionException(
        string rawDim,
        string dimName,
        IReadOnlyList<DbtSemanticModel> candidates)
    {
        var examples = candidates.Select(m =>
        {
            var primary = m.Entities.FirstOrDefault(IsPrimaryOrUnique);
            var prefix = primary is not null
                ? (!string.IsNullOrWhiteSpace(primary.Role) ? primary.Role! : primary.Name)
                : m.Name;
            return $"'{prefix}__{dimName}'";
        });
        return new ArgumentException(
            $"Dimension '{rawDim}' is ambiguous across multiple semantic models ({string.Join(", ", candidates.Select(m => m.Name))}). Qualify it using entity__dimension (for example: {string.Join(" or ", examples)}).");
    }

    private static bool HasDimensionOrEntity(DbtSemanticModel model, string name) =>
        model.Dimensions.Any(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)) ||
        model.Entities.Any(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));

    internal static List<SemanticModelJoin>? FindShortestEntityJoinPath(
        IReadOnlyList<DbtSemanticModel> startModels,
        DbtSemanticModel target,
        IReadOnlyList<DbtSemanticModel> allModels,
        bool allowFanOut)
    {
        var visited = new HashSet<string>(startModels.Select(m => m.Name), StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(DbtSemanticModel Model, List<SemanticModelJoin> Path)>();
        foreach (var start in startModels)
        {
            queue.Enqueue((start, []));
        }

        while (queue.Count > 0)
        {
            var (current, path) = queue.Dequeue();
            foreach (var candidate in allModels)
            {
                if (visited.Contains(candidate.Name))
                {
                    continue;
                }

                if (TryMatchEntityJoin(current, candidate, allowFanOut, out var join))
                {
                    var nextPath = new List<SemanticModelJoin>(path) { join };
                    if (string.Equals(candidate.Name, target.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        return nextPath;
                    }

                    visited.Add(candidate.Name);
                    queue.Enqueue((candidate, nextPath));
                }
            }
        }

        return null;
    }

    private static bool TryMatchEntityJoin(
        DbtSemanticModel left,
        DbtSemanticModel right,
        bool allowFanOut,
        out SemanticModelJoin join)
    {
        foreach (var le in left.Entities)
        {
            foreach (var re in right.Entities)
            {
                if (!EntitiesMatch(le, re))
                {
                    continue;
                }

                // Prevent many-to-many fanout: at least one side must be primary or unique.
                if (!IsPrimaryOrUnique(le) && !IsPrimaryOrUnique(re))
                {
                    continue;
                }

                // Prevent one-to-many measure fan-out: joining from primary/unique to foreign multiplies rows on the left side.
                if (!allowFanOut && !IsPrimaryOrUnique(re))
                {
                    continue;
                }

                var joinType = IsPrimaryOrUnique(re) ? "LEFT" : "INNER";
                var entityKey = !string.IsNullOrWhiteSpace(le.Role) ? le.Role! : le.Name;
                join = new SemanticModelJoin(
                    LeftModel: left.Name,
                    RightModel: right.Name,
                    EntityName: entityKey,
                    LeftColumn: le.ColumnExpr,
                    RightColumn: re.ColumnExpr,
                    JoinType: joinType);
                return true;
            }
        }

        join = default!;
        return false;
    }

    private static bool EntitiesMatch(DbtEntity a, DbtEntity b) =>
        string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrWhiteSpace(a.Role) && string.Equals(a.Role, b.Name, StringComparison.OrdinalIgnoreCase)) ||
        (!string.IsNullOrWhiteSpace(b.Role) && string.Equals(a.Name, b.Role, StringComparison.OrdinalIgnoreCase)) ||
        (!string.IsNullOrWhiteSpace(a.Role) && !string.IsNullOrWhiteSpace(b.Role) && string.Equals(a.Role, b.Role, StringComparison.OrdinalIgnoreCase));

    private static bool MatchesEntityKey(DbtEntity entity, string key) =>
        string.Equals(entity.Name, key, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrWhiteSpace(entity.Role) && string.Equals(entity.Role, key, StringComparison.OrdinalIgnoreCase));

    private static bool IsPrimaryOrUnique(DbtEntity entity) =>
        string.Equals(entity.Type, "primary", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(entity.Type, "unique", StringComparison.OrdinalIgnoreCase);

    internal static string StripEntityPrefix(string dim)
    {
        int idx = dim.IndexOf("__", StringComparison.Ordinal);
        return idx >= 0 && idx + 2 < dim.Length ? dim[(idx + 2)..] : dim;
    }

    private static bool CanAlignFactsOnTimeAxis(
        DbtSemanticModel anchorModel,
        DbtSemanticModel factTarget,
        IReadOnlyList<string>? groupByDimensions,
        IReadOnlyCollection<string>? filterColumns,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (groupByDimensions is not { Count: > 0 })
        {
            return false;
        }

        bool hasMetricTime = groupByDimensions.Any(d =>
            SemanticTimeGrainHelper.TryParseDimensionRef(d, allModels, out var tr) && tr is { IsMetricTime: true });
        if (!hasMetricTime)
        {
            return false;
        }

        if (SemanticTimeGrainHelper.ResolveTimeDimensionForModel(anchorModel) is null ||
            SemanticTimeGrainHelper.ResolveTimeDimensionForModel(factTarget) is null)
        {
            return false;
        }

        // Verify any other requested dimension or filter column is independently satisfiable on both models.
        var allDims = groupByDimensions.Concat(filterColumns ?? Array.Empty<string>());
        foreach (var rawDim in allDims)
        {
            if (string.IsNullOrWhiteSpace(rawDim))
            {
                continue;
            }

            if (SemanticTimeGrainHelper.TryParseDimensionRef(rawDim, allModels, out var tr) && tr is not null)
            {
                if (tr.IsMetricTime)
                {
                    continue;
                }

                if (ResolveReachableDimensionOwnerForFact(tr.QualifiedBaseName, tr.BaseDimensionName, anchorModel, allModels) is null ||
                    ResolveReachableDimensionOwnerForFact(tr.QualifiedBaseName, tr.BaseDimensionName, factTarget, allModels) is null)
                {
                    return false;
                }

                continue;
            }

            var leaf = StripEntityPrefix(rawDim);
            if (ResolveReachableDimensionOwnerForFact(rawDim, leaf, anchorModel, allModels) is null ||
                ResolveReachableDimensionOwnerForFact(rawDim, leaf, factTarget, allModels) is null)
            {
                return false;
            }
        }

        return true;
    }

    private static HashSet<string> ExtractWordTokens(string expr)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int i = 0;
        while (i < expr.Length)
        {
            char c = expr[i];
            if (char.IsLetterOrDigit(c) || c == '_')
            {
                int start = i;
                while (i < expr.Length && (char.IsLetterOrDigit(expr[i]) || expr[i] == '_'))
                {
                    i++;
                }

                tokens.Add(expr[start..i]);
            }
            else
            {
                i++;
            }
        }

        return tokens;
    }
}
