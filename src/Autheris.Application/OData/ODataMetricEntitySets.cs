namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Model;

/// <summary>One dimension property of a metric entity set.</summary>
public sealed record ODataMetricDimension(string Name, string EdmType, string? Description, bool IsTime);

/// <summary>
/// The read-only OData entity set of one semantic metric as one caller sees it: the dimensions the caller may group by and the metric
/// value as a property named like the metric.
/// </summary>
public sealed record ODataMetricEntitySet(
    string EntitySetName,
    string MetricName,
    string? Description,
    string ValueEdmType,
    IReadOnlyList<ODataMetricDimension> Dimensions)
{
    /// <summary>The dimension of that property name (case-insensitive), or <c>null</c>.</summary>
    public ODataMetricDimension? FindDimension(string name)
    {
        foreach (var dimension in Dimensions)
        {
            if (string.Equals(dimension.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return dimension;
            }
        }

        return null;
    }

    /// <summary>True when <paramref name="name"/> is the metric value property.</summary>
    public bool IsValueProperty(string name) => string.Equals(name, MetricName, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Query options of a metric entity set request.</summary>
public sealed record ODataMetricQueryOptions(int? Top, string? Select, string? Filter, string? OrderBy);

/// <summary>Resolves and queries semantic metric entity sets. Implemented by the OData handler when the semantic layer is available.</summary>
public interface IODataMetricEntitySetHandler
{
    /// <summary>
    /// The metric entity set of that name the caller can see, or <c>null</c> (unknown, hidden, shadowed by a table, or the semantic layer
    /// is not available): the same answer for each case.
    /// </summary>
    Task<ODataMetricEntitySet?> ResolveMetricEntitySetAsync(ClaimsPrincipal? principal, string entitySetName, CancellationToken ct = default);

    Task<ODataQueryResult> ExecuteMetricEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        ODataMetricEntitySet entitySet,
        ODataMetricQueryOptions options,
        CancellationToken ct = default);
}

/// <summary>
/// Naming and shape rules of the metric entity sets. A metric set is named <c>metric__{metric}</c>; the metric name must be an OData
/// SimpleIdentifier. A table entity set of the caller with the same name wins: the metric set is then left out.
/// </summary>
public static class ODataMetricEntitySets
{
    /// <summary>Reserved entity set name prefix of metric entity sets.</summary>
    public const string Prefix = "metric__";

    /// <summary>OData SimpleIdentifier length limit.</summary>
    public const int MaxNameLength = 128;

    /// <summary>
    /// The owner models of a metric, every model its evaluation reads (owners plus the models its stored filters join), the EDM type
    /// of its value, and its declared dimensions as the query planner resolves them (<c>null</c> when the metric declares none).
    /// </summary>
    public sealed record MetricPlan(
        IReadOnlyList<DbtSemanticModel> Owners,
        IReadOnlyList<DbtSemanticModel> Required,
        string ValueEdmType,
        IReadOnlyList<PlannedDimension>? DeclaredDimensions = null);

    /// <summary>
    /// A declared dimension resolved like a metric query that groups by it: <paramref name="Involved"/> is every model the query joins,
    /// <paramref name="Sources"/> the model dimensions whose columns it reads (for <c>metric_time</c> the time dimension of every fact model).
    /// </summary>
    public sealed record PlannedDimension(string Name, bool IsTime, IReadOnlyList<DbtSemanticModel> Involved, IReadOnlyList<DimensionSource> Sources);

    /// <summary>One model dimension a declared dimension reads.</summary>
    public sealed record DimensionSource(DbtSemanticModel Model, DbtDimension Dimension);

    public static bool HasPrefix(string? entitySetName) =>
        entitySetName is not null &&
        entitySetName.Length > Prefix.Length &&
        entitySetName.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>The entity set name of the metric, or <c>null</c> when the metric name is no valid identifier.</summary>
    public static string? EntitySetNameOf(string? metricName) =>
        metricName is not null && IsSimpleIdentifier(metricName) && Prefix.Length + metricName.Length <= MaxNameLength
            ? Prefix + metricName
            : null;

    /// <summary>The metric name part of a prefixed entity set name.</summary>
    public static string MetricNameOf(string entitySetName) =>
        HasPrefix(entitySetName) ? entitySetName[Prefix.Length..] : string.Empty;

    /// <summary>ASCII letter or underscore, then letters, digits or underscores.</summary>
    public static bool IsSimpleIdentifier(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxNameLength || !(char.IsAsciiLetter(value[0]) || value[0] == '_'))
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '_')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Plans the metric to find the semantic models that own its measures; <c>null</c> when it cannot be planned (fail closed: the
    /// metric is not exposed).
    /// </summary>
    public static MetricPlan? PlanOwners(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics)
    {
        ArgumentNullException.ThrowIfNull(metric);
        ArgumentNullException.ThrowIfNull(models);
        ArgumentNullException.ThrowIfNull(catalogMetrics);
        if (models.Count == 0)
        {
            return null;
        }

        SemanticMetricEvaluationPlan plan;
        var required = new List<DbtSemanticModel>();
        try
        {
            plan = SemanticMetricUnitPlanner.Plan([metric], models, catalogMetrics);

            // A stored metric filter may join further models; the caller must see their base tables too.
            var requiredNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var group in plan.FilterGroups)
            {
                var joinPlan = SemanticEntityJoinPlanner.BuildPlanForFilterGroup(group, [metric], models, plan.AllDependencyMetrics);
                foreach (var model in joinPlan.InvolvedModels)
                {
                    if (requiredNames.Add(model.Name))
                    {
                        required.Add(model);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException)
        {
            return null;
        }

        var owners = new List<DbtSemanticModel>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var units = 0;
        var countOnly = true;
        foreach (var unit in plan.FilterGroups.SelectMany(static g => g.Units))
        {
            units++;
            countOnly &= unit.Measure.Aggregation is { } agg &&
                (string.Equals(agg, "count", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(agg, "count_distinct", StringComparison.OrdinalIgnoreCase));
            if (seen.Add(unit.OwnerModel.Name))
            {
                owners.Add(unit.OwnerModel);
            }
        }

        if (owners.Count == 0)
        {
            return null;
        }

        foreach (var owner in owners)
        {
            if (!required.Any(m => string.Equals(m.Name, owner.Name, StringComparison.OrdinalIgnoreCase)))
            {
                required.Add(owner);
            }
        }

        var isCount = countOnly && units == 1 && string.Equals(metric.Type, "simple", StringComparison.OrdinalIgnoreCase);
        return new MetricPlan(owners, required, isCount ? "Edm.Int64" : "Edm.Decimal", PlanDeclaredDimensions(metric, models, plan));
    }

    /// <summary>
    /// Resolves the declared dimensions in declaration order. The property name is the declared name verbatim (a grain suffix,
    /// <c>metric_time</c> and an entity prefix are valid identifier characters), so it is the name the other query surfaces use. Names
    /// that differ only in case address the same dimension: the first one is kept. The result does not depend on the caller.
    /// </summary>
    private static List<PlannedDimension>? PlanDeclaredDimensions(
        DbtMetric metric, IReadOnlyList<DbtSemanticModel> models, SemanticMetricEvaluationPlan plan)
    {
        if (metric.Dimensions is not { Count: > 0 })
        {
            return null;
        }

        var planned = new List<PlannedDimension>(metric.Dimensions.Count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { metric.Name };
        foreach (var declared in metric.Dimensions)
        {
            var name = declared?.Trim();
            if (string.IsNullOrEmpty(name) || !IsSimpleIdentifier(name) || !names.Add(name))
            {
                continue;
            }

            if (PlanDimension(name, metric, models, plan) is { } dimension)
            {
                planned.Add(dimension);
            }
        }

        return planned;
    }

    /// <summary>
    /// Plans one declared dimension the way the metric query plans a group-by on it, per filter group. <c>null</c> when it cannot be planned,
    /// names an unsupported or disallowed grain, or resolves to something other than a declared model dimension (fail closed).
    /// </summary>
    private static PlannedDimension? PlanDimension(
        string name, DbtMetric metric, IReadOnlyList<DbtSemanticModel> models, SemanticMetricEvaluationPlan plan)
    {
        try
        {
            SemanticTimeGrainHelper.TryParseDimensionRef(name, models, out var timeRef);
            var involved = new List<DbtSemanticModel>();
            var involvedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sources = new List<DimensionSource>();
            foreach (var group in plan.FilterGroups)
            {
                var join = SemanticEntityJoinPlanner.BuildPlanForFilterGroup(group, [metric], models, plan.AllDependencyMetrics, groupByDimensions: [name]);
                foreach (var model in join.InvolvedModels)
                {
                    if (involvedNames.Add(model.Name))
                    {
                        involved.Add(model);
                    }
                }

                if (timeRef is { IsMetricTime: true })
                {
                    // metric_time reads the aggregation time dimension of every fact model of the group.
                    foreach (var unit in group.Units)
                    {
                        if (!TryAddTimeSource(sources, unit.OwnerModel, SemanticTimeGrainHelper.ResolveTimeDimensionForModel(unit.OwnerModel)) ||
                            !TryAddTimeSource(sources, unit.OwnerModel, SemanticTimeGrainHelper.ResolveTimeDimensionForModel(unit.OwnerModel, metric)))
                        {
                            return null;
                        }
                    }
                }
                else if (!TryAddModelSources(sources, name, timeRef, join))
                {
                    return null;
                }
            }

            if (sources.Count == 0)
            {
                return null;
            }

            if (timeRef?.Grain is { } grain)
            {
                foreach (var source in sources)
                {
                    SemanticTimeGrainHelper.ValidateGrainAllowed(grain, metric, source.Dimension);
                }
            }

            return new PlannedDimension(name, timeRef is not null, involved, sources);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException)
        {
            return null;
        }
    }

    private static bool TryAddTimeSource(List<DimensionSource> sources, DbtSemanticModel model, DbtDimension? dimension)
    {
        if (dimension is null || !string.Equals(dimension.Type, "time", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!sources.Any(s => s.Model.Name.Equals(model.Name, StringComparison.OrdinalIgnoreCase) && s.Dimension.Name.Equals(dimension.Name, StringComparison.OrdinalIgnoreCase)))
        {
            sources.Add(new DimensionSource(model, dimension));
        }

        return true;
    }

    /// <summary>
    /// The model that owns the dimension in the join plan must declare it. Every other joined model that declares a dimension of that name
    /// counts as a source as well, so a same-named dimension on a hidden column of any joined model hides the property.
    /// </summary>
    private static bool TryAddModelSources(List<DimensionSource> sources, string name, SemanticTimeDimensionRef? timeRef, SemanticJoinPlan join)
    {
        var leaf = timeRef?.BaseDimensionName ?? SemanticEntityJoinPlanner.StripEntityPrefix(name);
        if (!join.DimensionToModel.TryGetValue(name, out var ownerName) && !join.DimensionToModel.TryGetValue(leaf, out ownerName))
        {
            return false;
        }

        var ownerFound = false;
        foreach (var model in join.InvolvedModels)
        {
            var isOwner = string.Equals(model.Name, ownerName, StringComparison.OrdinalIgnoreCase);
            var dimension = model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, leaf, StringComparison.OrdinalIgnoreCase));
            if (dimension is null)
            {
                if (isOwner)
                {
                    return false;
                }

                continue;
            }

            if (timeRef is not null && !string.Equals(dimension.Type, "time", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            ownerFound |= isOwner;
            if (!sources.Any(s => s.Model.Name.Equals(model.Name, StringComparison.OrdinalIgnoreCase) && s.Dimension.Name.Equals(dimension.Name, StringComparison.OrdinalIgnoreCase)))
            {
                sources.Add(new DimensionSource(model, dimension));
            }
        }

        return ownerFound;
    }

    private static TableColumn? FindColumn(TableMetadata table, string name) =>
        table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The EDM type of a dimension property over <paramref name="table"/> (the caller's view), or <c>null</c> when a column it reads is not
    /// visible: a plain dimension needs its column, an expression dimension every column it references.
    /// </summary>
    private static string? VisibleEdmType(DbtDimension dimension, TableMetadata table, bool isTime)
    {
        var columnExpr = dimension.ColumnExpr;
        if (IsSimpleIdentifier(columnExpr))
        {
            // A column the caller cannot see (or one the catalog does not list) is never exposed.
            return FindColumn(table, columnExpr) is { } column
                ? isTime ? "Edm.DateTimeOffset" : ODataCsdlGenerator.MapToEdmType(column.DataType)
                : null;
        }

        var referenced = SemanticSqlColumnQualifier.ExtractColumnIdentifiers(columnExpr);
        if (referenced.Count == 0 || referenced.Any(c => FindColumn(table, c) is null))
        {
            return null;
        }

        return isTime ? "Edm.DateTimeOffset" : "Edm.String";
    }

    /// <summary>
    /// The entity set of the metric. <paramref name="visibleTables"/> holds the caller's view (visible columns only) of the base table of
    /// every model the caller may see. A declared dimension is exposed only when every model it joins is visible and every column it reads
    /// is visible in its model's table; otherwise it is left out, like a dimension named like the metric.
    /// </summary>
    public static ODataMetricEntitySet Build(
        DbtMetric metric,
        string entitySetName,
        MetricPlan plan,
        IReadOnlyDictionary<string, TableMetadata> visibleTables)
    {
        ArgumentNullException.ThrowIfNull(metric);
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(visibleTables);

        var dimensions = new List<ODataMetricDimension>();
        if (plan.DeclaredDimensions is { } declared)
        {
            foreach (var planned in declared)
            {
                if (ToProperty(planned, visibleTables) is { } property)
                {
                    dimensions.Add(property);
                }
            }
        }
        else
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { metric.Name };
            var anchor = plan.Owners[0];
            if (visibleTables.TryGetValue(anchor.Name, out var table))
            {
                foreach (var dimension in anchor.Dimensions)
                {
                    var isTime = string.Equals(dimension.Type, "time", StringComparison.OrdinalIgnoreCase);
                    if (IsSimpleIdentifier(dimension.Name) && !names.Contains(dimension.Name) &&
                        VisibleEdmType(dimension, table, isTime) is { } edmType)
                    {
                        names.Add(dimension.Name);
                        dimensions.Add(new ODataMetricDimension(dimension.Name, edmType, dimension.Description, isTime));
                    }
                }
            }
        }

        return new ODataMetricEntitySet(entitySetName, metric.Name, metric.Description, plan.ValueEdmType, dimensions);
    }

    private static ODataMetricDimension? ToProperty(PlannedDimension planned, IReadOnlyDictionary<string, TableMetadata> visibleTables)
    {
        foreach (var model in planned.Involved)
        {
            if (!visibleTables.ContainsKey(model.Name))
            {
                return null;
            }
        }

        string? edmType = null;
        foreach (var source in planned.Sources)
        {
            var isTime = planned.IsTime || string.Equals(source.Dimension.Type, "time", StringComparison.OrdinalIgnoreCase);
            if (!visibleTables.TryGetValue(source.Model.Name, out var table) || VisibleEdmType(source.Dimension, table, isTime) is not { } sourceType)
            {
                return null;
            }

            edmType ??= sourceType;
        }

        var first = planned.Sources[0].Dimension;
        var time = planned.IsTime || string.Equals(first.Type, "time", StringComparison.OrdinalIgnoreCase);
        return edmType is null ? null : new ODataMetricDimension(planned.Name, edmType, first.Description, time);
    }
}
