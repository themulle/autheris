namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Builds the canonical <see cref="DiscoverySemanticInfo"/> cube representation shared across the Catalog API,
/// Discovery service, and MCP <c>describe_dataset</c> for both dbt semantic models and Databricks metric views.
/// </summary>
public static partial class SemanticCubeBuilder
{
    private static readonly string[] OrderedStandardGrains = ["hour", "day", "week", "month", "quarter", "year"];

    public static DiscoverySemanticInfo ToCompact(DiscoverySemanticInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        var counts = info.Counts ?? new DiscoverySemanticCounts(
            info.Metrics?.Count ?? 0,
            info.Dimensions?.Count ?? 0,
            info.Facts?.Count ?? 0);
        return new DiscoverySemanticInfo(
            Backend: info.Backend,
            Enforcement: info.Enforcement,
            Metrics: null,
            Dimensions: null,
            Counts: counts);
    }

    public static async Task<DiscoverySemanticInfo?> BuildForDbtModelAsync(
        DbtSemanticModel model,
        TenantId tenantId,
        ISemanticCatalogService semanticCatalog,
        ITableMetadataRepository? metadataRepository,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(semanticCatalog);

        var allModels = await semanticCatalog.ListSemanticModelsAsync(tenantId, ct).ConfigureAwait(false);
        if (allModels.Count == 0)
        {
            allModels = [model];
        }

        var allMetrics = await semanticCatalog.ListMetricsAsync(modelOrDataset: null, tenantId, ct).ConfigureAwait(false);
        var savedQueries = await semanticCatalog.ListSavedQueriesAsync(tenantId, ct).ConfigureAwait(false);

        var baseTableByModel = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        if (metadataRepository is not null)
        {
            var resolver = new SemanticBaseTableResolver(metadataRepository);
            bool IsTenantAccessible(TableMetadata meta) => !Autheris.Application.Catalog.CatalogTenantOwnership.IsOwnedByAnotherTenant(meta, tenantId);
            var primaryBase = await resolver.TryResolveAsync(model, isVisible: IsTenantAccessible, ct).ConfigureAwait(false);
            if (primaryBase is not null)
            {
                baseTableByModel[model.Name] = primaryBase;
            }

            if (allModels.Count > 1)
            {
                foreach (var other in allModels)
                {
                    if (!baseTableByModel.ContainsKey(other.Name) &&
                        SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(model, other, allModels))
                    {
                        var resolvedOther = await resolver.TryResolveAsync(other, isVisible: IsTenantAccessible, ct).ConfigureAwait(false);
                        if (resolvedOther is not null)
                        {
                            baseTableByModel[other.Name] = resolvedOther;
                        }
                    }
                }
            }
        }

        baseTableByModel.TryGetValue(model.Name, out var baseTable);
        var descriptor = SemanticBackendResolver.Resolve(model, baseTable);
        var modelMetrics = SelectModelMetrics(model, allModels, allMetrics);

        return BuildCubeForDbtModel(model, allModels, allMetrics, modelMetrics, savedQueries, baseTableByModel, descriptor);
    }

    public static DiscoverySemanticInfo BuildCubeForDbtModel(
        DbtSemanticModel model,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<DbtMetric> allMetrics,
        IReadOnlyList<DbtMetric> modelMetrics,
        IReadOnlyList<DbtSavedQuery>? savedQueries,
        IReadOnlyDictionary<string, TableMetadata> baseTableByModel,
        SemanticBackendDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(model);
        var metricLookup = allMetrics.ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);
        var measureLookup = model.Measures.ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);

        var facts = BuildDbtFacts(model, modelMetrics);
        var dimensions = model.Dimensions.Select(BuildDbtDimension).ToList();
        var hierarchies = SemanticMetaReader.BuildHierarchies(dimensions);
        var entities = model.Entities.Select(BuildDbtEntity).ToList();

        var metrics = modelMetrics
            .Select(m => BuildDbtMetric(m, model, allModels, metricLookup, measureLookup))
            .ToList();

        var modelMetricNames = new HashSet<string>(metrics.Select(static m => m.Name), StringComparer.OrdinalIgnoreCase);
        var examples = BuildSavedQueryExamples(savedQueries, modelMetricNames);

        var primaryEntity = entities.FirstOrDefault(static e => string.Equals(e.Kind, "primary", StringComparison.OrdinalIgnoreCase))?.Name
            ?? entities.FirstOrDefault(static e => string.Equals(e.Kind, "unique", StringComparison.OrdinalIgnoreCase))?.Name;

        var defaultTimeDim = !string.IsNullOrWhiteSpace(model.DefaultAggTimeDimension)
            ? model.DefaultAggTimeDimension
            : dimensions.FirstOrDefault(static d => string.Equals(d.Kind, "time", StringComparison.OrdinalIgnoreCase))?.Name;

        var baseObjects = new List<string>();
        if (baseTableByModel.TryGetValue(model.Name, out var anchorBase))
        {
            baseObjects.Add(anchorBase.Identifier.ToString());
        }

        foreach (var kv in baseTableByModel.OrderBy(static x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            var idStr = kv.Value.Identifier.ToString();
            if (!baseObjects.Contains(idStr, StringComparer.OrdinalIgnoreCase))
            {
                baseObjects.Add(idStr);
            }
        }

        return new DiscoverySemanticInfo(
            Backend: descriptor.Backend,
            Enforcement: descriptor.Enforcement,
            Metrics: metrics,
            Dimensions: dimensions,
            PrimaryEntity: primaryEntity,
            DefaultTimeDimension: defaultTimeDim,
            BaseObjects: baseObjects.Count > 0 ? baseObjects : null,
            Counts: new DiscoverySemanticCounts(metrics.Count, dimensions.Count, facts.Count),
            Hierarchies: hierarchies,
            Facts: facts.Count > 0 ? facts : null,
            Entities: entities.Count > 0 ? entities : null,
            Examples: examples);
    }

    internal static List<DbtMetric> SelectModelMetrics(
        DbtSemanticModel model,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<DbtMetric> allMetrics)
    {
        var metricLookup = allMetrics.ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);
        var selected = new List<DbtMetric>();

        foreach (var metric in allMetrics)
        {
            if (IsDirectModelMetric(model, metric))
            {
                selected.Add(metric);
                continue;
            }

            if (string.Equals(ResolvePrimaryModelName(metric, allModels, metricLookup, new HashSet<string>(StringComparer.OrdinalIgnoreCase)),
                model.Name, StringComparison.OrdinalIgnoreCase))
            {
                selected.Add(metric);
            }
        }

        return selected.OrderBy(static m => m.Name, StringComparer.Ordinal).ToList();
    }

    private static bool IsDirectModelMetric(DbtSemanticModel model, DbtMetric metric)
    {
        if (string.Equals(metric.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (metric.Meta.TryGetValue("model", out var mm) && string.Equals(mm, model.Name, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (metric.Meta.TryGetValue("semantic_model", out var sm) && string.Equals(sm, model.Name, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return metric.Measures.Any(ms => model.Measures.Any(m => string.Equals(m.Name, ms, StringComparison.OrdinalIgnoreCase)));
    }

    private static string? ResolvePrimaryModelName(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        HashSet<string> visiting)
    {
        if (!visiting.Add(metric.Name))
        {
            return null;
        }

        try
        {
            if (!string.IsNullOrWhiteSpace(metric.AggregationParams?.SemanticModel))
            {
                return metric.AggregationParams.SemanticModel;
            }

            if (metric.Meta.TryGetValue("model", out var mm) && !string.IsNullOrWhiteSpace(mm))
            {
                return mm;
            }

            if (metric.Meta.TryGetValue("semantic_model", out var sm) && !string.IsNullOrWhiteSpace(sm))
            {
                return sm;
            }

            foreach (var msName in metric.Measures)
            {
                var owner = allModels.FirstOrDefault(m => m.Measures.Any(ms => string.Equals(ms.Name, msName, StringComparison.OrdinalIgnoreCase)));
                if (owner is not null)
                {
                    return owner.Name;
                }
            }

            if (metric.Numerator is not null && catalogMetrics.TryGetValue(metric.Numerator.Name, out var numMetric))
            {
                return ResolvePrimaryModelName(numMetric, allModels, catalogMetrics, visiting);
            }

            if (metric.InputMetrics is { Count: > 0 })
            {
                foreach (var inp in metric.InputMetrics)
                {
                    if (catalogMetrics.TryGetValue(inp.Name, out var sub))
                    {
                        var resolved = ResolvePrimaryModelName(sub, allModels, catalogMetrics, visiting);
                        if (resolved is not null)
                        {
                            return resolved;
                        }
                    }
                }
            }

            if (metric.Denominator is not null && catalogMetrics.TryGetValue(metric.Denominator.Name, out var denMetric))
            {
                return ResolvePrimaryModelName(denMetric, allModels, catalogMetrics, visiting);
            }

            return null;
        }
        finally
        {
            visiting.Remove(metric.Name);
        }
    }

    private static DiscoverySemanticMetric BuildDbtMetric(
        DbtMetric metric,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> metricLookup,
        IReadOnlyDictionary<string, DbtMeasure> measureLookup)
    {
        var kind = NormalizeMetricKind(metric.Type);
        var measureName = metric.Measures.FirstOrDefault();
        DbtMeasure? resolvedMeasure = measureName is not null && measureLookup.TryGetValue(measureName, out var localMs)
            ? localMs
            : FindMeasureAcrossModels(measureName, allModels);

        string? aggregation = kind is "simple" or "cumulative"
            ? metric.AggregationParams?.Aggregation?.Trim().ToLowerInvariant() ?? resolvedMeasure?.Aggregation?.Trim().ToLowerInvariant()
            : null;
        string? fact = kind is "simple" or "cumulative"
            ? measureName ?? (metric.AggregationParams is not null ? metric.Name : null)
            : null;

        var unit = metric.Unit ?? resolvedMeasure?.Unit;
        var format = ResolveMetricFormat(metric, resolvedMeasure);
        var group = metric.Group ?? (metric.Meta.TryGetValue("group", out var rawGrp) && SemanticMetaReader.TryParseGroupString(rawGrp, out var pg) ? pg : null);
        var shortLabel = metric.ShortLabel ?? (metric.Meta.TryGetValue("short_label", out var sl) && !string.IsNullOrWhiteSpace(sl) ? sl.Trim() : null);
        var filterText = metric.FilterText ?? (metric.Meta.TryGetValue("filter_text", out var ft) && !string.IsNullOrWhiteSpace(ft) ? ft.Trim() : null);
        var synonyms = metric.Synonyms ?? (metric.Meta.TryGetValue("synonyms", out var rawSyn) && SemanticMetaReader.TryParseSynonymsString(rawSyn, out var ps, out _) ? ps : null);

        var inputs = BuildMetricInputs(metric, kind);
        var expression = kind is "ratio" or "derived" or "conversion" ? metric.TypeParams : null;

        var factModels = ResolveFactModelsForMetric(metric, anchorModel, allModels, metricLookup, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        var queryableDimensions = ComputeQueryableDimensions(metric, anchorModel, factModels, allModels);
        var granularities = ComputeAllowedMetricGranularities(metric, anchorModel, factModels, allModels, metricLookup, new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        return new DiscoverySemanticMetric(
            Name: metric.Name,
            Type: metric.Type,
            Description: metric.Description,
            Unit: unit,
            AllowedTimeGranularities: granularities,
            Label: metric.Label ?? metric.Name,
            ShortLabel: shortLabel,
            Kind: kind,
            Group: group,
            Format: format,
            Aggregation: aggregation,
            Fact: fact,
            Inputs: inputs,
            Expression: expression,
            FilterText: filterText,
            Dimensions: queryableDimensions,
            Granularities: granularities,
            Synonyms: synonyms);
    }

    private static DbtMeasure? FindMeasureAcrossModels(string? measureName, IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (string.IsNullOrWhiteSpace(measureName))
        {
            return null;
        }

        foreach (var m in allModels)
        {
            var found = m.Measures.FirstOrDefault(ms => string.Equals(ms.Name, measureName, StringComparison.OrdinalIgnoreCase));
            if (found is not null)
            {
                return found;
            }
        }

        return null;
    }

    private static DiscoverySemanticFormat? ResolveMetricFormat(DbtMetric metric, DbtMeasure? measure)
    {
        if (metric.StructuredFormat is not null)
        {
            return SemanticMetaReader.ToDiscoveryFormat(metric.StructuredFormat);
        }

        if (metric.Meta.TryGetValue("format", out var metaFmt) && SemanticMetaReader.TryParseFormatString(metaFmt, out var mf))
        {
            return SemanticMetaReader.ToDiscoveryFormat(mf);
        }

        if (!string.IsNullOrWhiteSpace(metric.Format) && SemanticMetaReader.TryParseFormatString(metric.Format, out var pf))
        {
            return SemanticMetaReader.ToDiscoveryFormat(pf);
        }

        if (measure?.StructuredFormat is not null)
        {
            return SemanticMetaReader.ToDiscoveryFormat(measure.StructuredFormat);
        }

        return null;
    }

    private static IReadOnlyList<DiscoverySemanticMetricInput>? BuildMetricInputs(DbtMetric metric, string kind)
    {
        var inputs = new List<DiscoverySemanticMetricInput>();
        if (metric.Numerator is not null)
        {
            inputs.Add(ToInputDto(metric.Numerator, "numerator"));
        }

        if (metric.Denominator is not null)
        {
            inputs.Add(ToInputDto(metric.Denominator, "denominator"));
        }

        if (metric.InputMetrics is { Count: > 0 })
        {
            for (var i = 0; i < metric.InputMetrics.Count; i++)
            {
                var role = kind == "ratio" && i == 0 && metric.Numerator is null
                    ? "numerator"
                    : kind == "ratio" && i == 1 && metric.Denominator is null
                        ? "denominator"
                        : "input";
                inputs.Add(ToInputDto(metric.InputMetrics[i], role));
            }
        }

        if (inputs.Count == 0 && kind == "ratio" && metric.Measures.Count >= 2)
        {
            inputs.Add(new DiscoverySemanticMetricInput(metric.Measures[0], Role: "numerator"));
            inputs.Add(new DiscoverySemanticMetricInput(metric.Measures[1], Role: "denominator"));
        }
        else if (inputs.Count == 0 && kind is "derived" or "conversion" && metric.Measures.Count > 0)
        {
            foreach (var ms in metric.Measures)
            {
                inputs.Add(new DiscoverySemanticMetricInput(ms, Role: "input"));
            }
        }

        return inputs.Count > 0 ? inputs : null;
    }

    private static DiscoverySemanticMetricInput ToInputDto(DbtMetricInput input, string role) =>
        new(
            Metric: input.Name,
            Role: role,
            Alias: input.Alias,
            OffsetWindow: input.OffsetWindow,
            OffsetGrain: input.OffsetToGrain);

    private static List<DbtSemanticModel> ResolveFactModelsForMetric(
        DbtMetric metric,
        DbtSemanticModel fallbackAnchor,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        HashSet<string> visiting)
    {
        var result = new List<DbtSemanticModel>();
        if (!visiting.Add(metric.Name))
        {
            return result;
        }

        try
        {
            void AddModel(DbtSemanticModel? model)
            {
                if (model is not null && !result.Any(m => string.Equals(m.Name, model.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    result.Add(model);
                }
            }

            if (metric.AggregationParams is { } agg)
            {
                AddModel(allModels.FirstOrDefault(m => string.Equals(m.Name, agg.SemanticModel, StringComparison.OrdinalIgnoreCase)));
            }

            foreach (var msName in metric.Measures)
            {
                AddModel(allModels.FirstOrDefault(m => m.Measures.Any(ms => string.Equals(ms.Name, msName, StringComparison.OrdinalIgnoreCase))));
            }

            if (metric.Numerator is not null && catalogMetrics.TryGetValue(metric.Numerator.Name, out var num))
            {
                foreach (var rm in ResolveFactModelsForMetric(num, fallbackAnchor, allModels, catalogMetrics, visiting))
                {
                    AddModel(rm);
                }
            }

            if (metric.Denominator is not null && catalogMetrics.TryGetValue(metric.Denominator.Name, out var den))
            {
                foreach (var rm in ResolveFactModelsForMetric(den, fallbackAnchor, allModels, catalogMetrics, visiting))
                {
                    AddModel(rm);
                }
            }

            if (metric.InputMetrics is { Count: > 0 })
            {
                foreach (var input in metric.InputMetrics)
                {
                    if (catalogMetrics.TryGetValue(input.Name, out var sub))
                    {
                        foreach (var rm in ResolveFactModelsForMetric(sub, fallbackAnchor, allModels, catalogMetrics, visiting))
                        {
                            AddModel(rm);
                        }
                    }
                }
            }

            if (result.Count == 0)
            {
                var explicitModelName = ResolvePrimaryModelName(metric, allModels, catalogMetrics, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                AddModel(allModels.FirstOrDefault(m => string.Equals(m.Name, explicitModelName, StringComparison.OrdinalIgnoreCase)) ?? fallbackAnchor);
            }

            return result;
        }
        finally
        {
            visiting.Remove(metric.Name);
        }
    }

    private static IReadOnlyList<string> ComputeQueryableDimensions(
        DbtMetric metric,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> factModels,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        var reachableModels = allModels
            .Where(target => factModels.All(fm => SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(fm, target, allModels)))
            .ToList();

        if (reachableModels.Count == 0)
        {
            reachableModels.Add(anchorModel);
        }

        if (metric.Dimensions.Count > 0)
        {
            // Keep declared dimensions whose owner is reachable from the metric's fact models.
            var filtered = new List<string>(metric.Dimensions.Count);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawDim in metric.Dimensions)
            {
                if (string.IsNullOrWhiteSpace(rawDim))
                {
                    continue;
                }

                var dunderIdx = rawDim.IndexOf("__", StringComparison.Ordinal);
                var leaf = dunderIdx >= 0 ? rawDim[(dunderIdx + 2)..] : rawDim;
                if (reachableModels.Any(rm => rm.Dimensions.Any(d => string.Equals(d.Name, leaf, StringComparison.OrdinalIgnoreCase))) &&
                    seen.Add(rawDim))
                {
                    filtered.Add(rawDim);
                }
            }

            return filtered;
        }

        // Count duplicate dimension names across reachable models so cross-model collisions use entity prefixes cleanly.
        var nameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var rm in reachableModels)
        {
            foreach (var d in rm.Dimensions)
            {
                nameCounts[d.Name] = nameCounts.TryGetValue(d.Name, out var cnt) ? cnt + 1 : 1;
            }
        }

        var queryable = new List<string>();
        var queryableSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var d in anchorModel.Dimensions)
        {
            if (queryableSeen.Add(d.Name))
            {
                queryable.Add(d.Name);
            }
        }

        foreach (var rm in reachableModels)
        {
            if (string.Equals(rm.Name, anchorModel.Name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var joinPrefix = rm.Entities.FirstOrDefault(static e =>
                string.Equals(e.Type, "primary", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(e.Type, "unique", StringComparison.OrdinalIgnoreCase))?.Name;

            foreach (var d in rm.Dimensions)
            {
                var emittedName = nameCounts.GetValueOrDefault(d.Name) > 1 && !string.IsNullOrWhiteSpace(joinPrefix)
                    ? $"{joinPrefix}__{d.Name}"
                    : d.Name;
                if (queryableSeen.Add(emittedName))
                {
                    queryable.Add(emittedName);
                }
            }
        }

        return queryable;
    }

    private static IReadOnlyList<string>? ComputeAllowedMetricGranularities(
        DbtMetric metric,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> factModels,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        HashSet<string> visiting)
    {
        if (!visiting.Add(metric.Name))
        {
            return null;
        }

        try
        {
            var effectiveModel = factModels.FirstOrDefault() ?? anchorModel;
            var timeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(effectiveModel, metric);

            List<string>? candidates = null;
            if (metric.AllowedTimeGranularities is { Count: > 0 } ||
                timeDim is not null)
            {
                candidates = [];
                foreach (var grain in OrderedStandardGrains)
                {
                    if (metric.AllowedTimeGranularities is { Count: > 0 } mAllowed &&
                        !mAllowed.Any(g => string.Equals(g?.Trim(), grain, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    if (timeDim?.AllowedTimeGranularities is { Count: > 0 } dAllowed &&
                        !dAllowed.Any(g => string.Equals(g?.Trim(), grain, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    if (timeDim is not null && !string.IsNullOrWhiteSpace(timeDim.TimeGranularity) &&
                        !SemanticTimeGrainHelper.CanRollUp(timeDim.TimeGranularity, grain))
                    {
                        continue;
                    }

                    candidates.Add(grain);
                }
            }

            var subMetrics = CollectInputSubMetrics(metric, catalogMetrics);
            foreach (var sub in subMetrics)
            {
                var subFactModels = ResolveFactModelsForMetric(sub, effectiveModel, allModels, catalogMetrics, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                var subGrains = ComputeAllowedMetricGranularities(sub, effectiveModel, subFactModels, allModels, catalogMetrics, visiting);
                if (subGrains is not null)
                {
                    candidates = candidates is null
                        ? [.. subGrains]
                        : candidates.Where(g => subGrains.Contains(g, StringComparer.OrdinalIgnoreCase)).ToList();
                }
            }

            return candidates;
        }
        finally
        {
            visiting.Remove(metric.Name);
        }
    }

    private static IEnumerable<DbtMetric> CollectInputSubMetrics(
        DbtMetric metric,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics)
    {
        if (metric.Numerator is not null && catalogMetrics.TryGetValue(metric.Numerator.Name, out var num))
        {
            yield return num;
        }

        if (metric.Denominator is not null && catalogMetrics.TryGetValue(metric.Denominator.Name, out var den))
        {
            yield return den;
        }

        if (metric.InputMetrics is not null)
        {
            foreach (var inp in metric.InputMetrics)
            {
                if (catalogMetrics.TryGetValue(inp.Name, out var sub))
                {
                    yield return sub;
                }
            }
        }
    }

    private static DiscoverySemanticDimension BuildDbtDimension(DbtDimension dim)
    {
        var isTime = string.Equals(dim.Type, "time", StringComparison.OrdinalIgnoreCase);
        var kind = isTime ? "time" : "categorical";
        IReadOnlyList<string>? granularities = null;
        if (isTime)
        {
            granularities = ComputeDimensionGranularities(dim.TimeGranularity, dim.AllowedTimeGranularities);
        }

        var group = dim.Group;
        var hierarchy = dim.Hierarchy;
        var level = dim.Level;
        var synonyms = dim.Synonyms;

        return new DiscoverySemanticDimension(
            Name: dim.Name,
            Type: dim.Type,
            Description: dim.Description,
            TimeGranularity: dim.TimeGranularity,
            AllowedTimeGranularities: granularities,
            Label: dim.Label ?? dim.Name,
            Kind: kind,
            Group: group,
            Granularity: isTime ? dim.TimeGranularity : null,
            Granularities: granularities,
            Hierarchy: hierarchy,
            Level: level,
            Synonyms: synonyms);
    }

    private static IReadOnlyList<string> ComputeDimensionGranularities(
        string? baseGranularity,
        IReadOnlyList<string>? explicitAllowed)
    {
        var allowed = new List<string>();
        foreach (var grain in OrderedStandardGrains)
        {
            if (explicitAllowed is { Count: > 0 } &&
                !explicitAllowed.Any(g => string.Equals(g?.Trim(), grain, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(baseGranularity) &&
                !SemanticTimeGrainHelper.CanRollUp(baseGranularity, grain))
            {
                continue;
            }

            allowed.Add(grain);
        }

        return allowed;
    }

    private static List<DiscoverySemanticFact> BuildDbtFacts(
        DbtSemanticModel model,
        IReadOnlyList<DbtMetric> modelMetrics)
    {
        var facts = new List<DiscoverySemanticFact>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ms in model.Measures)
        {
            if (seen.Add(ms.Name))
            {
                facts.Add(new DiscoverySemanticFact(
                    Name: ms.Name,
                    Label: ms.Label ?? ms.Name,
                    Aggregation: ms.Aggregation?.Trim().ToLowerInvariant(),
                    Column: ms.Expr,
                    Unit: ms.Unit,
                    Format: SemanticMetaReader.ToDiscoveryFormat(ms.StructuredFormat),
                    Group: ms.Group));
            }
        }

        foreach (var metric in modelMetrics)
        {
            if (metric.AggregationParams is { } ap &&
                string.Equals(ap.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) &&
                metric.Measures.Count == 0 &&
                seen.Add(metric.Name))
            {
                var format = ResolveMetricFormat(metric, measure: null);
                var group = metric.Group ?? (metric.Meta.TryGetValue("group", out var rawGrp) && SemanticMetaReader.TryParseGroupString(rawGrp, out var pg) ? pg : null);
                facts.Add(new DiscoverySemanticFact(
                    Name: metric.Name,
                    Label: metric.Label ?? metric.Name,
                    Aggregation: ap.Aggregation?.Trim().ToLowerInvariant(),
                    Column: ap.Expr,
                    Unit: metric.Unit,
                    Format: format,
                    Group: group));
            }
        }

        return facts;
    }

    private static DiscoverySemanticEntity BuildDbtEntity(DbtEntity entity) =>
        new(
            Name: entity.Name,
            Label: entity.Label ?? entity.Name,
            Kind: string.IsNullOrWhiteSpace(entity.Type) ? "primary" : entity.Type.Trim().ToLowerInvariant());

    private static IReadOnlyList<DiscoverySemanticExample>? BuildSavedQueryExamples(
        IReadOnlyList<DbtSavedQuery>? savedQueries,
        HashSet<string> modelMetricNames)
    {
        if (savedQueries is not { Count: > 0 } || modelMetricNames.Count == 0)
        {
            return null;
        }

        var examples = new List<DiscoverySemanticExample>();
        foreach (var sq in savedQueries)
        {
            if (sq.Metrics is { Count: > 0 } &&
                sq.Metrics.Any(m => modelMetricNames.Contains(m)))
            {
                examples.Add(new DiscoverySemanticExample(
                    Name: sq.Name,
                    Label: sq.Label ?? sq.Name,
                    Description: sq.Description,
                    Metrics: sq.Metrics,
                    GroupBy: sq.GroupBy));
            }
        }

        return examples.Count > 0 ? examples : null;
    }

    private static string NormalizeMetricKind(string? type) =>
        (type ?? "simple").Trim().ToLowerInvariant() switch
        {
            "ratio" => "ratio",
            "derived" => "derived",
            "cumulative" => "cumulative",
            "conversion" => "conversion",
            _ => "simple"
        };
}
