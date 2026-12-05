namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Domain.Model;

public sealed partial class SqlEngineSemanticBackend
{
    private static bool RequiresSqlExpressionPath(
        DbtSemanticModel model,
        IReadOnlyList<string> groupByDimensions,
        string? timeGranularity,
        TableFilterClause? where = null)
    {
        foreach (var dim in groupByDimensions)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, [model], out var timeRef) && timeRef is not null)
            {
                var timeDim = timeRef.IsMetricTime
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                    : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                var grain = timeRef.Grain ?? timeDim?.TimeGranularity ?? timeGranularity;
                if (!string.IsNullOrWhiteSpace(grain) && SemanticTimeGrainHelper.IsStandardGranularity(grain))
                {
                    return true;
                }

                var timeExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(model, timeRef.BaseDimensionName);
                if (!SemanticSqlColumnQualifier.IsPlainIdentifier(timeExpr))
                {
                    return true;
                }

                continue;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            var expr = ResolveDimensionColumnExpr(model, leaf);
            if (!SemanticSqlColumnQualifier.IsPlainIdentifier(expr))
            {
                return true;
            }
        }

        if (where is not null && !string.IsNullOrWhiteSpace(where.SqlPredicate))
        {
            IEnumerable<string> filterRefs = where.ReferencedColumns.Count > 0
                ? where.ReferencedColumns.Concat(SemanticSqlColumnQualifier.ExtractColumnIdentifiers(where.SqlPredicate))
                : SemanticSqlColumnQualifier.ExtractColumnIdentifiers(where.SqlPredicate);

            foreach (var col in filterRefs)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(col, [model], out var timeRef) && timeRef is not null)
                {
                    if (!string.IsNullOrWhiteSpace(timeRef.Grain) && SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain))
                    {
                        return true;
                    }

                    var timeDim = timeRef.IsMetricTime
                        ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                        : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                    var timeExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(model, timeRef.BaseDimensionName);
                    if (!SemanticSqlColumnQualifier.IsPlainIdentifier(timeExpr))
                    {
                        return true;
                    }

                    continue;
                }

                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(col);
                var expr = ResolveDimensionColumnExpr(model, leaf);
                if (!SemanticSqlColumnQualifier.IsPlainIdentifier(expr))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static (string SelectExpr, string GroupExpr) BuildSelectAndGroupExpressionForDim(
        string dim,
        SemanticQueryPlan plan,
        Dictionary<string, string> modelAliases,
        Dictionary<string, DbtSemanticModel> modelsByName)
    {
        if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, plan.InvolvedModels, out var timeRef) && timeRef is not null)
        {
            var ownerModelName = timeRef.IsMetricTime
                ? plan.AnchorModel.Name
                : plan.DimensionToModel.TryGetValue(dim, out var qm) && modelAliases.ContainsKey(qm)
                    ? qm
                    : plan.DimensionToModel.TryGetValue(timeRef.BaseDimensionName, out var bm) && modelAliases.ContainsKey(bm)
                        ? bm
                        : plan.AnchorModel.Name;

            var alias = modelAliases[ownerModelName];
            var ownerModel = modelsByName.TryGetValue(ownerModelName, out var mdl) ? mdl : plan.AnchorModel;
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel)
                : ownerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            var physExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(ownerModel, timeRef.BaseDimensionName);
            var colExpr = SemanticSqlColumnQualifier.FormatColumnExpression(alias, physExpr);
            var grain = timeRef.Grain ?? timeDim?.TimeGranularity ?? plan.TimeGranularity;

            if (!string.IsNullOrWhiteSpace(grain) && SemanticTimeGrainHelper.IsStandardGranularity(grain))
            {
                var truncExpr = $"DATE_TRUNC('{SemanticTimeGrainHelper.NormalizeGranularity(grain)}', {colExpr})";
                return (truncExpr, truncExpr);
            }

            return (colExpr, colExpr);
        }

        var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
        var modelName = plan.DimensionToModel.TryGetValue(dim, out var dq) && modelAliases.ContainsKey(dq)
            ? dq
            : plan.DimensionToModel.TryGetValue(leaf, out var dl) && modelAliases.ContainsKey(dl)
                ? dl
                : plan.AnchorModel.Name;
        var mAlias = modelAliases[modelName];
        var mObj = modelsByName.TryGetValue(modelName, out var foundMdl) ? foundMdl : plan.AnchorModel;
        var pExpr = ResolveDimensionColumnExpr(mObj, leaf);
        var formatted = SemanticSqlColumnQualifier.FormatColumnExpression(mAlias, pExpr);
        return (formatted, formatted);
    }

    private static void AddTimeDimensionWhereMappings(
        SemanticQueryPlan plan,
        Dictionary<string, string> modelAliases,
        Dictionary<string, DbtSemanticModel> modelsByName,
        Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget> mappings)
    {
        if (modelAliases.TryGetValue(plan.AnchorModel.Name, out var anchorAlias))
        {
            var anchorTimeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(plan.AnchorModel);
            if (anchorTimeDim is not null)
            {
                mappings.TryAdd("metric_time", new SemanticSqlColumnQualifier.ColumnTarget(anchorAlias, anchorTimeDim.ColumnExpr));
            }
        }

        if (plan.Where is null || (plan.Where.ReferencedColumns.Count == 0 && string.IsNullOrWhiteSpace(plan.Where.SqlPredicate)))
        {
            return;
        }

        var whereRefs = new HashSet<string>(plan.Where.ReferencedColumns, StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            foreach (var ident in SemanticSqlColumnQualifier.ExtractColumnIdentifiers(plan.Where.SqlPredicate))
            {
                whereRefs.Add(ident);
            }
        }

        foreach (var colRef in whereRefs)
        {
            if (mappings.ContainsKey(colRef) ||
                !SemanticTimeGrainHelper.TryParseDimensionRef(colRef, plan.InvolvedModels, out var timeRef) ||
                timeRef is null)
            {
                continue;
            }

            var ownerName = timeRef.IsMetricTime
                ? plan.AnchorModel.Name
                : plan.DimensionToModel.TryGetValue(colRef, out var qm) && modelAliases.ContainsKey(qm)
                    ? qm
                    : plan.AnchorModel.Name;
            if (!modelAliases.TryGetValue(ownerName, out var alias))
            {
                continue;
            }

            var ownerModel = modelsByName.TryGetValue(ownerName, out var mdl) ? mdl : plan.AnchorModel;
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel)
                : ownerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            var physExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(ownerModel, timeRef.BaseDimensionName);

            var expr = !string.IsNullOrWhiteSpace(timeRef.Grain) && SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain)
                ? $"DATE_TRUNC('{SemanticTimeGrainHelper.NormalizeGranularity(timeRef.Grain)}', {physExpr})"
                : physExpr;
            mappings[colRef] = new SemanticSqlColumnQualifier.ColumnTarget(alias, expr);
        }
    }

    private static void AddTimeRenamesForSingleModel(
        DbtSemanticModel model,
        TableFilterClause? where,
        IReadOnlyList<TableOrderBy>? orderBy,
        Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget> renames)
    {
        var anchorTimeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model);
        if (anchorTimeDim is not null)
        {
            renames.TryAdd("metric_time", new SemanticSqlColumnQualifier.ColumnTarget(null, anchorTimeDim.ColumnExpr));
        }

        var candidates = new List<string>();
        if (where is not null)
        {
            if (where.ReferencedColumns is { Count: > 0 })
            {
                candidates.AddRange(where.ReferencedColumns);
            }

            if (!string.IsNullOrWhiteSpace(where.SqlPredicate))
            {
                candidates.AddRange(SemanticSqlColumnQualifier.ExtractColumnIdentifiers(where.SqlPredicate));
            }
        }

        if (orderBy is { Count: > 0 })
        {
            candidates.AddRange(orderBy.Select(o => o.Column));
        }

        foreach (var col in candidates)
        {
            if (renames.ContainsKey(col) ||
                !SemanticTimeGrainHelper.TryParseDimensionRef(col, [model], out var timeRef) ||
                timeRef is null)
            {
                continue;
            }

            var timeDim = timeRef.IsMetricTime
                ? anchorTimeDim
                : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            var physExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(model, timeRef.BaseDimensionName);
            var targetExpr = where is not null &&
                             !string.IsNullOrWhiteSpace(timeRef.Grain) &&
                             SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain)
                ? $"DATE_TRUNC('{SemanticTimeGrainHelper.NormalizeGranularity(timeRef.Grain)}', {physExpr})"
                : physExpr;
            renames[col] = new SemanticSqlColumnQualifier.ColumnTarget(null, targetExpr);
        }
    }

    internal static bool HasCumulativeOrOffsetMetrics(SemanticQueryPlan plan)
    {
        foreach (var metric in plan.RequestedMetrics.Concat(plan.AllMetrics.Values))
        {
            if (string.Equals(metric.Type, "cumulative", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (metric.Numerator is { OffsetWindow: not null } or { OffsetToGrain: not null } ||
                metric.Denominator is { OffsetWindow: not null } or { OffsetToGrain: not null })
            {
                return true;
            }

            if (metric.InputMetrics is { Count: > 0 } &&
                metric.InputMetrics.Any(static i => !string.IsNullOrWhiteSpace(i.OffsetWindow) || !string.IsNullOrWhiteSpace(i.OffsetToGrain)))
            {
                return true;
            }
        }

        return false;
    }

    internal static string BuildCanonicalGroupKeyString(
        IReadOnlyDictionary<string, object?> key,
        IReadOnlyList<string> dims,
        IReadOnlyList<DbtSemanticModel>? models = null,
        string? defaultTimeGranularity = null)
    {
        if (dims.Count == 0)
        {
            return "__all__";
        }

        return string.Join("\u001f", dims.Select(d =>
        {
            if (!key.TryGetValue(d, out var v) || v is null or DBNull)
            {
                return "\0";
            }

            string? grain = defaultTimeGranularity;
            if (models is not null &&
                SemanticTimeGrainHelper.TryParseDimensionRef(d, models, out var timeRef) &&
                timeRef?.Grain is { } parsedGrain)
            {
                grain = parsedGrain;
            }

            if (v is DateTime or DateTimeOffset or DateOnly || (models is not null && SemanticTimeGrainHelper.TryParseDimensionRef(d, models, out _)))
            {
                return SemanticTimeGrainHelper.FormatCanonicalTemporalKey(v, grain) ?? string.Empty;
            }

            return Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty;
        }));
    }
}
