namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Domain.Model;

/// <summary>
/// Validates consistency between dbt semantic manifest models/metrics and declared Databricks metric views
/// (<see cref="DiscoveryObjectKind.MetricView"/>) at import/sync time and before runtime query pushdown (fail-closed).
/// </summary>
public static partial class MetricViewConsistencyChecker
{
    private const int MaxMetaJsonLength = 8192;

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex WhitespaceRun();

    public static IReadOnlyList<string> ExtractDeclaredMetricViewNames(
        DbtSemanticModel model,
        IEnumerable<DbtMetric>? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(model);

        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void CollectFromMeta(IReadOnlyDictionary<string, string>? meta)
        {
            if (meta is null || meta.Count == 0)
            {
                return;
            }

            AddMetaTargets(ReadMetaValue(meta, "autheris.metric_view", "metric_view", "databricks_metric_view"), results, seen);
            AddMetaTargets(ReadMetaValue(meta, "autheris.metric_views", "metric_views", "databricks_metric_views"), results, seen);
        }

        CollectFromMeta(model.Meta);
        if (metrics is not null)
        {
            foreach (var metric in metrics)
            {
                CollectFromMeta(metric.Meta);
            }
        }

        return results;
    }

    public static IReadOnlyList<string> ReadViewTargetSemanticModels(TableMetadata mvTable)
    {
        ArgumentNullException.ThrowIfNull(mvTable);
        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var meta = mvTable.Table.SourceMeta;
        if (meta is null || meta.Count == 0)
        {
            return results;
        }

        AddMetaTargets(ReadMetaValue(meta, "autheris.semantic_model", "semantic_model"), results, seen);
        AddMetaTargets(ReadMetaValue(meta, "autheris.semantic_models", "semantic_models"), results, seen);
        return results;
    }

    public static IReadOnlyList<string> ReadViewDeclaredMetrics(TableMetadata mvTable)
    {
        ArgumentNullException.ThrowIfNull(mvTable);
        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var meta = mvTable.Table.SourceMeta;
        if (meta is null || meta.Count == 0)
        {
            return results;
        }

        AddMetaTargets(ReadMetaValue(meta, "autheris.metrics", "metrics"), results, seen);
        return results;
    }

    public static IReadOnlyList<string> ReadViewDeclaredEntities(TableMetadata mvTable)
    {
        ArgumentNullException.ThrowIfNull(mvTable);
        var results = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var meta = mvTable.Table.SourceMeta;
        if (meta is null || meta.Count == 0)
        {
            return results;
        }

        AddMetaTargets(ReadMetaValue(meta, "autheris.entities", "entities"), results, seen);
        return results;
    }

    public static string? ReadViewDeclaredGrain(TableMetadata mvTable) =>
        mvTable.Table.SourceMeta is { Count: > 0 } meta
            ? ReadMetaValue(meta, "autheris.grain", "grain", "autheris.time_granularity", "time_granularity")
            : null;

    public static string? ReadViewDeclaredFilter(TableMetadata mvTable) =>
        mvTable.Table.SourceMeta is { Count: > 0 } meta
            ? ReadMetaValue(meta, "autheris.filter", "filter")
            : null;

    public static string? ReadColumnMetaValue(TableColumn column, params string[] keys) =>
        column.Meta is { Count: > 0 } meta ? ReadMetaValue(meta, keys) : null;

    public static bool ValidateConsistency(
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<DbtMetric> modelMetrics,
        TableMetadata mvTable,
        out IReadOnlyList<MetricViewConsistencyDiagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(anchorModel);
        ArgumentNullException.ThrowIfNull(allModels);
        ArgumentNullException.ThrowIfNull(modelMetrics);
        ArgumentNullException.ThrowIfNull(mvTable);

        var list = new List<MetricViewConsistencyDiagnostic>();
        var tableIdText = mvTable.Identifier.ToString();

        if (!mvTable.Table.IsActive)
        {
            list.Add(new MetricViewConsistencyDiagnostic(
                tableIdText,
                "METRIC_VIEW_INACTIVE",
                $"Metric view '{tableIdText}' is inactive and cannot be used for pushdown.",
                anchorModel.Name));
        }

        if (mvTable.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            list.Add(new MetricViewConsistencyDiagnostic(
                tableIdText,
                "METRIC_VIEW_WRONG_OBJECT_KIND",
                $"Catalog object '{tableIdText}' has object_kind '{mvTable.Table.ObjectKind}' instead of 'metric_view'.",
                anchorModel.Name));
            diagnostics = list;
            return false;
        }

        var declaredTargetModels = ReadViewTargetSemanticModels(mvTable);
        if (declaredTargetModels.Count > 0 &&
            !declaredTargetModels.Any(m => string.Equals(m, anchorModel.Name, StringComparison.OrdinalIgnoreCase)))
        {
            list.Add(new MetricViewConsistencyDiagnostic(
                tableIdText,
                "METRIC_VIEW_MODEL_MISMATCH",
                $"Metric view '{tableIdText}' declares semantic_model '{string.Join(", ", declaredTargetModels)}' which does not include '{anchorModel.Name}'.",
                anchorModel.Name));
        }

        if (!string.IsNullOrWhiteSpace(mvTable.Table.MetricViewCountMeasure))
        {
            var countCol = mvTable.Columns.FirstOrDefault(c =>
                string.Equals(c.ColumnName, mvTable.Table.MetricViewCountMeasure, StringComparison.OrdinalIgnoreCase));
            if (countCol is null || countCol.DiscoveryHidden || countCol.Role != MetricViewColumnRole.Measure)
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_COUNT_MEASURE_INVALID",
                    $"Metric view '{tableIdText}' declares count measure '{mvTable.Table.MetricViewCountMeasure}' which is missing, hidden, or not a measure column.",
                    anchorModel.Name));
            }
        }

        var viewDeclaredMetrics = ReadViewDeclaredMetrics(mvTable);
        var viewFilter = ReadViewDeclaredFilter(mvTable);
        var metricsByName = modelMetrics.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        var measuresByName = anchorModel.Measures.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);

        // Verify all explicitly claimed metrics on the view (or metrics explicitly pointing to this view) exist and match.
        var requiredMetricNames = new HashSet<string>(viewDeclaredMetrics, StringComparer.OrdinalIgnoreCase);
        foreach (var metric in modelMetrics)
        {
            var metricTargets = new List<string>();
            var seenTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddMetaTargets(ReadMetaValue(metric.Meta, "autheris.metric_view", "metric_view", "databricks_metric_view"), metricTargets, seenTargets);
            AddMetaTargets(ReadMetaValue(metric.Meta, "autheris.metric_views", "metric_views", "databricks_metric_views"), metricTargets, seenTargets);
            if (metricTargets.Any(t => MatchesTableTarget(mvTable.Identifier, t)))
            {
                requiredMetricNames.Add(metric.Name);
            }
        }

        foreach (var reqMetricName in requiredMetricNames)
        {
            if (!metricsByName.TryGetValue(reqMetricName, out var reqMetric))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_METRIC_UNKNOWN",
                    $"Metric view '{tableIdText}' claims metric '{reqMetricName}', which is not defined for semantic model '{anchorModel.Name}'.",
                    anchorModel.Name,
                    reqMetricName));
                continue;
            }

            if (IsAtomicMetric(reqMetric))
            {
                var measureCol = FindMeasureColumnForMetric(reqMetric, anchorModel, mvTable);
                if (measureCol is null)
                {
                    var conflictingDim = mvTable.Columns.FirstOrDefault(c =>
                        string.Equals(c.ColumnName, reqMetric.Name, StringComparison.OrdinalIgnoreCase) &&
                        c.Role != MetricViewColumnRole.Measure);
                    list.Add(new MetricViewConsistencyDiagnostic(
                        tableIdText,
                        conflictingDim is not null ? "METRIC_VIEW_COLUMN_ROLE_MISMATCH" : "METRIC_VIEW_MEASURE_MISSING",
                        conflictingDim is not null
                            ? $"Metric view '{tableIdText}' exposes '{reqMetric.Name}' as role '{conflictingDim.Role}' instead of 'measure'."
                            : $"Metric view '{tableIdText}' claims metric '{reqMetric.Name}', but no matching exposed measure column exists.",
                        anchorModel.Name,
                        reqMetric.Name));
                }
            }

            if (!string.IsNullOrWhiteSpace(viewFilter) &&
                !FiltersEquivalent(viewFilter, reqMetric.Filter, anchorModel, allModels))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_FILTER_MISMATCH",
                    $"Metric view '{tableIdText}' declares static filter '{viewFilter}' which disagrees with metric '{reqMetric.Name}'.",
                    anchorModel.Name,
                    reqMetric.Name));
            }
        }

        // Check every column on the metric view that carries semantic correspondence metadata or matches a model measure/metric/dimension.
        foreach (var col in mvTable.Columns)
        {
            if (col.Role == MetricViewColumnRole.Measure)
            {
                ValidateMeasureColumnConsistency(anchorModel, allModels, modelMetrics, metricsByName, measuresByName, mvTable, col, list);
            }
            else if (col.Role == MetricViewColumnRole.Dimension)
            {
                ValidateDimensionColumnConsistency(anchorModel, allModels, mvTable, col, list);
            }
            else if (ReadColumnMetaValue(col, "autheris.metric", "metric", "autheris.measure", "measure", "autheris.dimension", "dimension") is not null)
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_COLUMN_ROLE_MISMATCH",
                    $"Metric view '{tableIdText}' column '{col.ColumnName}' declares semantic mapping metadata without a valid metric_view column_role.",
                    anchorModel.Name));
            }
        }

        // Check declared view grain against model's time dimension and claimed metrics' allowed granularities.
        var viewGrain = ReadViewDeclaredGrain(mvTable);
        if (!string.IsNullOrWhiteSpace(viewGrain))
        {
            if (!SemanticTimeGrainHelper.IsStandardGranularity(viewGrain))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_GRAIN_MISMATCH",
                    $"Metric view '{tableIdText}' declares unsupported grain '{viewGrain}'.",
                    anchorModel.Name));
            }
            else
            {
                var modelTimeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(anchorModel);
                if (modelTimeDim is not null &&
                    !string.IsNullOrWhiteSpace(modelTimeDim.TimeGranularity) &&
                    !SemanticTimeGrainHelper.CanRollUp(modelTimeDim.TimeGranularity, viewGrain))
                {
                    list.Add(new MetricViewConsistencyDiagnostic(
                        tableIdText,
                        "METRIC_VIEW_GRAIN_MISMATCH",
                        $"Metric view '{tableIdText}' grain '{viewGrain}' is finer than model '{anchorModel.Name}' base time granularity '{modelTimeDim.TimeGranularity}'.",
                        anchorModel.Name));
                }

                foreach (var reqMetricName in requiredMetricNames)
                {
                    if (metricsByName.TryGetValue(reqMetricName, out var reqMetric) &&
                        reqMetric.AllowedTimeGranularities is { Count: > 0 } allowed &&
                        !allowed.Any(g => string.Equals(g?.Trim(), viewGrain.Trim(), StringComparison.OrdinalIgnoreCase)))
                    {
                        list.Add(new MetricViewConsistencyDiagnostic(
                            tableIdText,
                            "METRIC_VIEW_GRAIN_MISMATCH",
                            $"Metric view '{tableIdText}' grain '{viewGrain}' is not allowed by claimed metric '{reqMetric.Name}'.",
                            anchorModel.Name,
                            reqMetric.Name));
                    }
                }
            }
        }

        // Check declared view entities against model entities (and reachable star-schema entities).
        var viewEntities = ReadViewDeclaredEntities(mvTable);
        if (viewEntities.Count > 0)
        {
            var knownEntities = new HashSet<string>(
                allModels.SelectMany(m => m.Entities.Select(e => e.Name)),
                StringComparer.OrdinalIgnoreCase);
            foreach (var ve in viewEntities)
            {
                if (!knownEntities.Contains(ve))
                {
                    list.Add(new MetricViewConsistencyDiagnostic(
                        tableIdText,
                        "METRIC_VIEW_ENTITY_MISMATCH",
                        $"Metric view '{tableIdText}' declares entity '{ve}' which does not exist in the semantic manifest.",
                        anchorModel.Name));
                }
            }
        }

        diagnostics = list;
        return list.Count == 0;
    }

    public static bool MatchesTableTarget(TableIdentifier id, string rawTarget)
    {
        if (string.IsNullOrWhiteSpace(rawTarget))
        {
            return false;
        }

        var cleaned = rawTarget.Replace("\"", string.Empty, StringComparison.Ordinal)
                               .Replace("`", string.Empty, StringComparison.Ordinal)
                               .Trim();
        if (TableIdentifier.TryParse(cleaned, out var parsed))
        {
            return id == parsed;
        }

        var parts = cleaned.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length switch
        {
            2 => string.Equals(id.Schema, parts[0], StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(id.TableName, parts[1], StringComparison.OrdinalIgnoreCase),
            1 => string.Equals(id.TableName, parts[0], StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }

    public static IReadOnlyList<TableIdentifier> CandidateIdentifiers(string rawTarget)
    {
        if (string.IsNullOrWhiteSpace(rawTarget))
        {
            return [];
        }

        var cleaned = rawTarget.Replace("\"", string.Empty, StringComparison.Ordinal)
                               .Replace("`", string.Empty, StringComparison.Ordinal)
                               .Trim();
        var list = new List<TableIdentifier>();
        if (TableIdentifier.TryParse(cleaned, out var parsed))
        {
            list.Add(parsed);
            return list;
        }

        var parts = cleaned.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 2)
        {
            list.Add(new TableIdentifier("default", parts[0], parts[1]));
            list.Add(new TableIdentifier("dbx", parts[0], parts[1]));
            list.Add(new TableIdentifier("databricks", parts[0], parts[1]));
        }

        return list;
    }

    internal static TableColumn? FindMeasureColumnForMetric(
        DbtMetric metric,
        DbtSemanticModel anchorModel,
        TableMetadata mvTable)
    {
        var (measureName, measureExpr) = ResolveManifestMeasureSignature(metric, anchorModel);
        return FindMeasureColumn(mvTable, metric, measureName, measureExpr);
    }

    internal static TableColumn? FindMeasureColumn(
        TableMetadata mvTable,
        DbtMetric? sourceMetric,
        string measureName,
        string? measureExpr)
    {
        var measures = mvTable.Columns
            .Where(c => c.Role == MetricViewColumnRole.Measure && !c.DiscoveryHidden)
            .ToList();

        // 1. Explicit column meta mapping (metric or measure).
        if (sourceMetric is not null)
        {
            var byMetricMeta = measures.FirstOrDefault(c =>
                string.Equals(ReadColumnMetaValue(c, "autheris.metric", "metric"), sourceMetric.Name, StringComparison.OrdinalIgnoreCase));
            if (byMetricMeta is not null)
            {
                return byMetricMeta;
            }
        }

        var byMeasureMeta = measures.FirstOrDefault(c =>
            string.Equals(ReadColumnMetaValue(c, "autheris.measure", "measure"), measureName, StringComparison.OrdinalIgnoreCase));
        if (byMeasureMeta is not null)
        {
            return byMeasureMeta;
        }

        // 2. Explicit metric meta pointing to a view measure column.
        if (sourceMetric is not null)
        {
            var explicitCol = ReadMetaValue(sourceMetric.Meta, "autheris.metric_view_measure", "metric_view_measure");
            if (!string.IsNullOrWhiteSpace(explicitCol))
            {
                var found = measures.FirstOrDefault(c => string.Equals(c.ColumnName, explicitCol, StringComparison.OrdinalIgnoreCase));
                if (found is not null)
                {
                    return found;
                }
            }
        }

        // 3. Column name matches measureName (which equals metric.Name for dbt 1.12 simple metrics).
        var byMeasureName = measures.FirstOrDefault(c => string.Equals(c.ColumnName, measureName, StringComparison.OrdinalIgnoreCase));
        if (byMeasureName is not null)
        {
            return byMeasureName;
        }

        // 4. Column name matches sourceMetric.Name (if a legacy metric wraps a differently named measure).
        if (sourceMetric is not null && !string.Equals(sourceMetric.Name, measureName, StringComparison.OrdinalIgnoreCase))
        {
            var byMetricName = measures.FirstOrDefault(c => string.Equals(c.ColumnName, sourceMetric.Name, StringComparison.OrdinalIgnoreCase));
            if (byMetricName is not null)
            {
                return byMetricName;
            }
        }

        // 5. Column name matches measureExpr (for plain column expressions).
        if (!string.IsNullOrWhiteSpace(measureExpr))
        {
            var trimmedExpr = measureExpr.Trim();
            var byExpr = measures.FirstOrDefault(c => string.Equals(c.ColumnName, trimmedExpr, StringComparison.OrdinalIgnoreCase));
            if (byExpr is not null)
            {
                return byExpr;
            }
        }

        return null;
    }

    internal static bool FiltersEquivalent(
        string? viewFilter,
        string? metricFilter,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (string.IsNullOrWhiteSpace(viewFilter) && string.IsNullOrWhiteSpace(metricFilter))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(viewFilter) != string.IsNullOrWhiteSpace(metricFilter))
        {
            return false;
        }

        var cleanedView = SemanticDbtFilterTemplate.CleanAndResolve(viewFilter!, anchorModel, allModels).CleanedSql;
        var cleanedMetric = SemanticDbtFilterTemplate.CleanAndResolve(metricFilter!, anchorModel, allModels).CleanedSql;

        if (string.Equals(NormalizeExpression(cleanedView), NormalizeExpression(cleanedMetric), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var simpleView = SemanticDbtFilterTemplate.CleanSimple(viewFilter!);
        var simpleMetric = SemanticDbtFilterTemplate.CleanSimple(metricFilter!);
        return string.Equals(NormalizeExpression(simpleView), NormalizeExpression(simpleMetric), StringComparison.OrdinalIgnoreCase);
    }

    internal static string NormalizeAggregation(string? agg) =>
        (agg ?? "sum").Trim().ToLowerInvariant() switch
        {
            "average" => "avg",
            "countdistinct" => "count_distinct",
            var other => other
        };

    internal static string NormalizeExpression(string? expr)
    {
        if (string.IsNullOrWhiteSpace(expr))
        {
            return string.Empty;
        }

        var s = expr.Trim()
            .Replace("\"", string.Empty, StringComparison.Ordinal)
            .Replace("`", string.Empty, StringComparison.Ordinal);
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')' && HasMatchingOuterParens(s))
        {
            s = s[1..^1].Trim();
        }

        return WhitespaceRun().Replace(s, " ");
    }

    private static void ValidateMeasureColumnConsistency(
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<DbtMetric> modelMetrics,
        IReadOnlyDictionary<string, DbtMetric> metricsByName,
        IReadOnlyDictionary<string, DbtMeasure> measuresByName,
        TableMetadata mvTable,
        TableColumn col,
        List<MetricViewConsistencyDiagnostic> list)
    {
        var tableIdText = mvTable.Identifier.ToString();
        var mappedMetricName = ReadColumnMetaValue(col, "autheris.metric", "metric");
        var mappedMeasureName = ReadColumnMetaValue(col, "autheris.measure", "measure");

        DbtMetric? targetMetric = null;
        if (!string.IsNullOrWhiteSpace(mappedMetricName))
        {
            if (!metricsByName.TryGetValue(mappedMetricName, out targetMetric))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_METRIC_UNKNOWN",
                    $"Metric view '{tableIdText}' column '{col.ColumnName}' maps to unknown metric '{mappedMetricName}' on model '{anchorModel.Name}'.",
                    anchorModel.Name,
                    mappedMetricName));
                return;
            }
        }
        else if (metricsByName.TryGetValue(col.ColumnName, out var byNameMetric))
        {
            targetMetric = byNameMetric;
        }
        else if (!string.IsNullOrWhiteSpace(mappedMeasureName) && measuresByName.TryGetValue(mappedMeasureName, out _))
        {
            targetMetric = modelMetrics.FirstOrDefault(m => m.Measures.Contains(mappedMeasureName, StringComparer.OrdinalIgnoreCase));
        }
        else
        {
            targetMetric = modelMetrics.FirstOrDefault(m =>
                m.Measures.Contains(col.ColumnName, StringComparer.OrdinalIgnoreCase) ||
                string.Equals(m.AggregationParams?.Expr, col.ColumnName, StringComparison.OrdinalIgnoreCase));
        }

        DbtMeasure? targetMeasure = null;
        if (!string.IsNullOrWhiteSpace(mappedMeasureName))
        {
            if (!measuresByName.TryGetValue(mappedMeasureName, out targetMeasure))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_MEASURE_UNKNOWN",
                    $"Metric view '{tableIdText}' column '{col.ColumnName}' maps to unknown measure '{mappedMeasureName}' on model '{anchorModel.Name}'.",
                    anchorModel.Name));
                return;
            }
        }
        else if (measuresByName.TryGetValue(col.ColumnName, out var byNameMeasure))
        {
            targetMeasure = byNameMeasure;
        }
        else if (targetMetric is not null && targetMetric.Measures.Count == 1 && measuresByName.TryGetValue(targetMetric.Measures[0], out var mMeasure))
        {
            targetMeasure = mMeasure;
        }

        if (targetMetric is null && targetMeasure is null)
        {
            return;
        }

        string? manifestAgg = targetMetric?.AggregationParams?.Aggregation ?? targetMeasure?.Aggregation;
        string? manifestExpr = targetMetric?.AggregationParams?.Expr ?? targetMeasure?.Expr ?? targetMeasure?.Name;

        var colAgg = ReadColumnMetaValue(col, "autheris.agg", "agg", "autheris.aggregation", "aggregation");
        if (!string.IsNullOrWhiteSpace(colAgg) && !string.IsNullOrWhiteSpace(manifestAgg))
        {
            if (!string.Equals(NormalizeAggregation(colAgg), NormalizeAggregation(manifestAgg), StringComparison.Ordinal))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_AGGREGATION_MISMATCH",
                    $"Metric view '{tableIdText}' column '{col.ColumnName}' declares agg '{colAgg}' which disagrees with manifest agg '{manifestAgg}'.",
                    anchorModel.Name,
                    targetMetric?.Name));
            }
        }

        var colExpr = ReadColumnMetaValue(col, "autheris.expr", "expr");
        if (!string.IsNullOrWhiteSpace(colExpr) && !string.IsNullOrWhiteSpace(manifestExpr))
        {
            var normColExpr = NormalizeExpression(colExpr);
            var normManifestExpr = NormalizeExpression(manifestExpr);
            bool countWildcardEquivalent =
                string.Equals(NormalizeAggregation(manifestAgg), "count", StringComparison.Ordinal) &&
                normColExpr is "1" or "*" &&
                normManifestExpr is "1" or "*";

            if (!countWildcardEquivalent && !string.Equals(normColExpr, normManifestExpr, StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_EXPR_MISMATCH",
                    $"Metric view '{tableIdText}' column '{col.ColumnName}' declares expr '{colExpr}' which disagrees with manifest expr '{manifestExpr}'.",
                    anchorModel.Name,
                    targetMetric?.Name));
            }
        }

        var colFilter = ReadColumnMetaValue(col, "autheris.filter", "filter");
        if (!string.IsNullOrWhiteSpace(colFilter) && targetMetric is not null &&
            !FiltersEquivalent(colFilter, targetMetric.Filter, anchorModel, allModels))
        {
            list.Add(new MetricViewConsistencyDiagnostic(
                tableIdText,
                "METRIC_VIEW_FILTER_MISMATCH",
                $"Metric view '{tableIdText}' column '{col.ColumnName}' declares filter '{colFilter}' which disagrees with metric '{targetMetric.Name}'.",
                anchorModel.Name,
                targetMetric.Name));
        }
    }

    private static void ValidateDimensionColumnConsistency(
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        TableMetadata mvTable,
        TableColumn col,
        List<MetricViewConsistencyDiagnostic> list)
    {
        var tableIdText = mvTable.Identifier.ToString();
        var mappedDimRef = ReadColumnMetaValue(col, "autheris.dimension", "dimension");
        var lookupName = SemanticEntityJoinPlanner.StripEntityPrefix(mappedDimRef ?? col.ColumnName);

        DbtDimension? dim = FindDimension(anchorModel, lookupName);
        DbtEntity? ent = dim is null ? FindEntity(anchorModel, lookupName) : null;
        if (dim is null && ent is null)
        {
            foreach (var m in allModels)
            {
                dim = FindDimension(m, lookupName);
                if (dim is not null)
                {
                    break;
                }

                ent = FindEntity(m, lookupName);
                if (ent is not null)
                {
                    break;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(mappedDimRef) && dim is null && ent is null)
        {
            list.Add(new MetricViewConsistencyDiagnostic(
                tableIdText,
                "METRIC_VIEW_DIMENSION_UNKNOWN",
                $"Metric view '{tableIdText}' column '{col.ColumnName}' maps to unknown dimension '{mappedDimRef}'.",
                anchorModel.Name));
            return;
        }

        var colExpr = ReadColumnMetaValue(col, "autheris.expr", "expr");
        if (!string.IsNullOrWhiteSpace(colExpr))
        {
            var manifestExpr = dim?.ColumnExpr ?? ent?.ColumnExpr;
            if (!string.IsNullOrWhiteSpace(manifestExpr) &&
                !string.Equals(NormalizeExpression(colExpr), NormalizeExpression(manifestExpr), StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_DIMENSION_EXPR_MISMATCH",
                    $"Metric view '{tableIdText}' dimension '{col.ColumnName}' declares expr '{colExpr}' which disagrees with manifest expr '{manifestExpr}'.",
                    anchorModel.Name));
            }
        }

        var colGrain = ReadColumnMetaValue(col, "autheris.grain", "grain", "autheris.time_granularity", "time_granularity");
        if (!string.IsNullOrWhiteSpace(colGrain))
        {
            if (!SemanticTimeGrainHelper.IsStandardGranularity(colGrain))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_GRAIN_MISMATCH",
                    $"Metric view '{tableIdText}' dimension '{col.ColumnName}' declares unsupported grain '{colGrain}'.",
                    anchorModel.Name));
            }
            else if (dim is not null &&
                     !string.IsNullOrWhiteSpace(dim.TimeGranularity) &&
                     !SemanticTimeGrainHelper.CanRollUp(dim.TimeGranularity, colGrain))
            {
                list.Add(new MetricViewConsistencyDiagnostic(
                    tableIdText,
                    "METRIC_VIEW_GRAIN_MISMATCH",
                    $"Metric view '{tableIdText}' dimension '{col.ColumnName}' grain '{colGrain}' is finer than manifest base grain '{dim.TimeGranularity}'.",
                    anchorModel.Name));
            }
        }
    }

    private static DbtDimension? FindDimension(DbtSemanticModel model, string name) =>
        model.Dimensions.FirstOrDefault(d =>
            string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(d.ColumnExpr, name, StringComparison.OrdinalIgnoreCase));

    private static DbtEntity? FindEntity(DbtSemanticModel model, string name) =>
        model.Entities.FirstOrDefault(e =>
            string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(e.ColumnExpr, name, StringComparison.OrdinalIgnoreCase));

    private static (string MeasureName, string? MeasureExpr) ResolveManifestMeasureSignature(
        DbtMetric metric,
        DbtSemanticModel anchorModel)
    {
        if (metric.AggregationParams is { } ap)
        {
            return (metric.Name, ap.Expr);
        }

        if (metric.Measures.Count > 0)
        {
            var ms = anchorModel.Measures.FirstOrDefault(m => string.Equals(m.Name, metric.Measures[0], StringComparison.OrdinalIgnoreCase));
            return ms is not null ? (ms.Name, ms.Expr) : (metric.Measures[0], metric.Measures[0]);
        }

        return (metric.Name, null);
    }

    private static bool IsAtomicMetric(DbtMetric metric)
    {
        var t = (metric.Type ?? "simple").Trim();
        return string.Equals(t, "simple", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(t, "cumulative", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasMatchingOuterParens(string s)
    {
        int depth = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '(') depth++;
            else if (s[i] == ')')
            {
                depth--;
                if (depth == 0 && i < s.Length - 1)
                {
                    return false;
                }
            }
        }

        return depth == 0;
    }

    public static string? ReadMetaValue(IReadOnlyDictionary<string, string>? meta, params string[] keys)
    {
        if (meta is null || meta.Count == 0)
        {
            return null;
        }

        foreach (var key in keys)
        {
            if (meta.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
            {
                return val.Trim();
            }
        }

        if (meta.TryGetValue("autheris", out var json) && !string.IsNullOrWhiteSpace(json) && json.Length <= MaxMetaJsonLength)
        {
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    foreach (var key in keys)
                    {
                        var shortKey = key.StartsWith("autheris.", StringComparison.OrdinalIgnoreCase)
                            ? key["autheris.".Length..]
                            : key;
                        if (doc.RootElement.TryGetProperty(shortKey, out var prop) && prop.ValueKind != JsonValueKind.Null)
                        {
                            return prop.ValueKind == JsonValueKind.String ? prop.GetString()?.Trim() : prop.GetRawText();
                        }
                    }
                }
            }
            catch (JsonException)
            {
                return null;
            }
        }

        return null;
    }

    private static void AddMetaTargets(string? raw, List<string> target, HashSet<string> seen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in doc.RootElement.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
                        {
                            var clean = s.Trim();
                            if (seen.Add(clean))
                            {
                                target.Add(clean);
                            }
                        }
                    }

                    return;
                }
            }
            catch (JsonException)
            {
                // Fall back to comma splitting.
            }
        }

        foreach (var part in trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!string.IsNullOrWhiteSpace(part) && seen.Add(part))
            {
                target.Add(part);
            }
        }
    }
}
