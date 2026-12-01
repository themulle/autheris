namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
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

        // 3. Resolve which model owns each requested dimension (groupBy + filter columns).
        var dimensionToModel = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var targetModels = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase)
        {
            [anchorModel.Name] = anchorModel
        };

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

            var dimName = StripEntityPrefix(rawDim);
            if (dimensionToModel.ContainsKey(dimName))
            {
                continue;
            }

            var owner = ResolveDimensionOwner(rawDim, dimName, anchorModel, targetModels.Values, allModels);
            if (owner is not null)
            {
                dimensionToModel[dimName] = owner.Name;
                targetModels[owner.Name] = owner;
            }
            else
            {
                // Fallback to anchor model for physical columns that are not explicitly listed as semantic dimensions.
                dimensionToModel[dimName] = anchorModel.Name;
            }
        }

        // 4. Plan entity join paths from anchorModel to every other required model via BFS.
        var involvedModels = new List<DbtSemanticModel> { anchorModel };
        var involvedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { anchorModel.Name };
        var joins = new List<SemanticModelJoin>();

        foreach (var target in targetModels.Values)
        {
            if (involvedNames.Contains(target.Name))
            {
                continue;
            }

            // If target shares the exact same physical NodeRelation as an already-involved model, no join is needed.
            if (!string.IsNullOrWhiteSpace(target.NodeRelation) &&
                involvedModels.Any(m => string.Equals(m.NodeRelation, target.NodeRelation, StringComparison.OrdinalIgnoreCase)))
            {
                involvedModels.Add(target);
                involvedNames.Add(target.Name);
                continue;
            }

            var path = FindShortestEntityJoinPath(involvedModels, target, allModels);
            if (path is null)
            {
                throw new ArgumentException(
                    $"Metrics '{string.Join(", ", requestedMetrics.Select(m => m.Name))}' span semantic models ('{anchorModel.Name}' and '{target.Name}') with no declared entity join path.");
            }

            foreach (var step in path)
            {
                joins.Add(step);
                if (involvedNames.Add(step.RightModel))
                {
                    var rightModel = allModels.First(m => string.Equals(m.Name, step.RightModel, StringComparison.OrdinalIgnoreCase));
                    involvedModels.Add(rightModel);
                }
            }
        }

        return new SemanticJoinPlan(
            AnchorModel: anchorModel,
            InvolvedModels: involvedModels,
            Joins: joins,
            RequiredMeasures: requiredMeasures,
            DimensionToModel: dimensionToModel,
            AllDependencyMetrics: dependencyMetrics);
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

            var explicitModel = ResolveExplicitModel(metric, allModels);
            var referencedNames = new List<string>(metric.Measures);

            if (!string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                // Extract identifiers from TypeParams that match either another catalog metric or a model measure.
                foreach (var catMetric in catalogMetrics.Values)
                {
                    if (!string.Equals(catMetric.Name, metric.Name, StringComparison.OrdinalIgnoreCase) &&
                        ContainsIdentifier(metric.TypeParams, catMetric.Name) &&
                        !referencedNames.Contains(catMetric.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        referencedNames.Add(catMetric.Name);
                    }
                }

                foreach (var model in allModels)
                {
                    foreach (var ms in model.Measures)
                    {
                        if (ContainsIdentifier(metric.TypeParams, ms.Name) &&
                            !referencedNames.Contains(ms.Name, StringComparer.OrdinalIgnoreCase))
                        {
                            referencedNames.Add(ms.Name);
                        }
                    }
                }
            }

            foreach (var refName in referencedNames)
            {
                // If refName refers to another metric (and not directly to a measure of the same name on explicitModel), recurse.
                if (!string.Equals(refName, metric.Name, StringComparison.OrdinalIgnoreCase) &&
                    catalogMetrics.TryGetValue(refName, out var subMetric) &&
                    !HasMeasureNamed(explicitModel, refName) &&
                    !allModels.Any(m => m.Measures.Any(ms => string.Equals(ms.Name, refName, StringComparison.OrdinalIgnoreCase))))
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
                    var fallbackModel = explicitModel ?? allModels[0];
                    requiredMeasures[refName] = new ResolvedSemanticMeasure(fallbackModel, new DbtMeasure(refName, "sum", refName, null));
                    measureModels.Add(fallbackModel);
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
        // If qualified as entity__dimension, prefer the model with primary/unique entity matching prefix.
        int dunderIdx = rawDim.IndexOf("__", StringComparison.Ordinal);
        if (dunderIdx > 0)
        {
            var entityPrefix = rawDim[..dunderIdx];
            var byEntity = allModels.FirstOrDefault(m =>
                m.Entities.Any(e => IsPrimaryOrUnique(e) && MatchesEntityKey(e, entityPrefix)) &&
                HasDimensionOrEntity(m, dimName));
            if (byEntity is not null)
            {
                return byEntity;
            }
        }

        if (HasDimensionOrEntity(anchorModel, dimName))
        {
            return anchorModel;
        }

        foreach (var target in currentTargets)
        {
            if (HasDimensionOrEntity(target, dimName))
            {
                return target;
            }
        }

        return allModels.FirstOrDefault(m => HasDimensionOrEntity(m, dimName));
    }

    private static bool HasDimensionOrEntity(DbtSemanticModel model, string name) =>
        model.Dimensions.Any(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)) ||
        model.Entities.Any(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));

    private static List<SemanticModelJoin>? FindShortestEntityJoinPath(
        IReadOnlyList<DbtSemanticModel> startModels,
        DbtSemanticModel target,
        IReadOnlyList<DbtSemanticModel> allModels)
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

                if (TryMatchEntityJoin(current, candidate, out var join))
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

                var joinType = IsPrimaryOrUnique(re) ? "LEFT" : "INNER";
                var entityKey = !string.IsNullOrWhiteSpace(le.Role) ? le.Role! : le.Name;
                join = new SemanticModelJoin(
                    LeftModel: left.Name,
                    RightModel: right.Name,
                    EntityName: entityKey,
                    LeftColumn: le.Name,
                    RightColumn: re.Name,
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

    private static bool ContainsIdentifier(string expr, string identifier) =>
        Regex.IsMatch(expr, $@"\b{Regex.Escape(identifier)}\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
}
