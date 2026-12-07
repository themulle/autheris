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
    /// The owner models of a metric, every model its evaluation reads (owners plus the models its stored filters join), and the EDM type
    /// of its value.
    /// </summary>
    public sealed record MetricPlan(IReadOnlyList<DbtSemanticModel> Owners, IReadOnlyList<DbtSemanticModel> Required, string ValueEdmType);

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
        return new MetricPlan(owners, required, isCount ? "Edm.Int64" : "Edm.Decimal");
    }

    private static TableColumn? FindColumn(TableMetadata table, string name) =>
        table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The entity set of the metric. <paramref name="visibleTables"/> holds the caller's view (visible columns only) of the base table of
    /// every owner model. A dimension on a plain column the caller cannot see is left out; a dimension named like the metric is left out.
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
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { metric.Name };

        void TryAdd(string propertyName, DbtSemanticModel model, DbtDimension dimension)
        {
            if (!IsSimpleIdentifier(propertyName) || names.Contains(propertyName) ||
                !visibleTables.TryGetValue(model.Name, out var table))
            {
                return;
            }

            var isTime = string.Equals(dimension.Type, "time", StringComparison.OrdinalIgnoreCase);
            var columnExpr = dimension.ColumnExpr;
            string edmType;
            if (IsSimpleIdentifier(columnExpr))
            {
                // A column the caller cannot see (or one the catalog does not list) is never exposed.
                if (FindColumn(table, columnExpr) is not { } column)
                {
                    return;
                }

                edmType = isTime ? "Edm.DateTimeOffset" : ODataCsdlGenerator.MapToEdmType(column.DataType);
            }
            else
            {
                // An expression dimension is exposed only when every column it names is visible to the caller.
                var referenced = SemanticSqlColumnQualifier.ExtractColumnIdentifiers(columnExpr);
                if (referenced.Count == 0 || referenced.Any(c => FindColumn(table, c) is null))
                {
                    return;
                }

                edmType = isTime ? "Edm.DateTimeOffset" : "Edm.String";
            }

            names.Add(propertyName);
            dimensions.Add(new ODataMetricDimension(propertyName, edmType, dimension.Description, isTime));
        }

        if (metric.Dimensions is { Count: > 0 })
        {
            foreach (var declared in metric.Dimensions)
            {
                if (string.IsNullOrWhiteSpace(declared))
                {
                    continue;
                }

                var baseName = declared.Contains("__", StringComparison.Ordinal)
                    ? declared[(declared.LastIndexOf("__", StringComparison.Ordinal) + 2)..]
                    : declared;
                foreach (var owner in plan.Owners)
                {
                    if (owner.Dimensions.FirstOrDefault(d => string.Equals(d.Name, baseName, StringComparison.OrdinalIgnoreCase)) is { } dimension)
                    {
                        TryAdd(declared, owner, dimension);
                        break;
                    }
                }
            }
        }
        else
        {
            var anchor = plan.Owners[0];
            foreach (var dimension in anchor.Dimensions)
            {
                TryAdd(dimension.Name, anchor, dimension);
            }
        }

        return new ODataMetricEntitySet(entitySetName, metric.Name, metric.Description, plan.ValueEdmType, dimensions);
    }
}
