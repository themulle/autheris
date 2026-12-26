namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Evaluates dbt Semantic Layer metric definitions (<c>simple</c>, <c>ratio</c>, <c>derived</c>, and <c>cumulative</c>)
/// accurately at any group grain from measure-level aggregates.
/// </summary>
public static class SemanticMetricEvaluator
{
    public static (IReadOnlyList<AggregationGroupRow> Groups, AggregationGroupRow? Totals) EnrichRows(
        IReadOnlyList<AggregationGroupRow> groupRows,
        AggregationGroupRow? totals,
        IReadOnlyDictionary<string, DbtMetric> allMetrics,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyList<string>? groupByDimensions)
    {
        ArgumentNullException.ThrowIfNull(groupRows);
        ArgumentNullException.ThrowIfNull(allMetrics);

        var orderedMetrics = allMetrics.Values
            .OrderBy(static m => (m.Type ?? "simple").ToLowerInvariant() switch
            {
                "simple" or "conversion" => 0,
                "cumulative" => 1,
                "ratio" => 2,
                "derived" => 3,
                _ => 4
            })
            .ThenBy(static m => m.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var astCache = new Dictionary<string, SemanticMetricExpressionParser.ExprNode>(StringComparer.Ordinal);
        var enrichedGroups = groupRows.Select(g => EnrichSingleRow(g, orderedMetrics, forceRecompute: false, astCache)).ToList();
        var enrichedTotals = totals is not null ? EnrichSingleRow(totals, orderedMetrics, forceRecompute: false, astCache) : null;

        var cumulativeMetrics = orderedMetrics.Where(m => string.Equals(m.Type, "cumulative", StringComparison.OrdinalIgnoreCase)).ToList();
        if (cumulativeMetrics.Count > 0 && enrichedGroups.Count > 0)
        {
            var timeDim = FindTimeDimensionInGroupBy(groupByDimensions, involvedModels);
            if (timeDim is not null)
            {
                enrichedGroups = ApplyCumulativeMetrics(enrichedGroups, cumulativeMetrics, timeDim, groupByDimensions!);
            }

            var dependent = orderedMetrics.Where(m =>
                string.Equals(m.Type, "ratio", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(m.Type, "derived", StringComparison.OrdinalIgnoreCase)).ToList();
            if (dependent.Count > 0)
            {
                enrichedGroups = enrichedGroups.Select(g => EnrichSingleRow(g, dependent, forceRecompute: true, astCache)).ToList();
            }
        }

        return Rounded(enrichedGroups, enrichedTotals, orderedMetrics.Where(static m => IsCalculated(m.Type)).Select(static m => m.Name));
    }

    private static bool IsCalculated(string? metricType) =>
        string.Equals(metricType, "ratio", StringComparison.OrdinalIgnoreCase) || string.Equals(metricType, "derived", StringComparison.OrdinalIgnoreCase);

    /// <summary>Calculated metrics are shown with six decimals. Only the finished values are rounded: a metric that uses another one works on its full precision.</summary>
    private static (IReadOnlyList<AggregationGroupRow> Groups, AggregationGroupRow? Totals) Rounded(
        List<AggregationGroupRow> groups, AggregationGroupRow? totals, IEnumerable<string> calculated)
    {
        var keys = calculated.ToHashSet(StringComparer.OrdinalIgnoreCase);
        AggregationGroupRow Round(AggregationGroupRow row) => row with
        {
            Aggregates = row.Aggregates.ToDictionary(
                static v => v.Key, v => v.Value is decimal value && keys.Contains(v.Key) ? Math.Round(value, 6) : v.Value, StringComparer.OrdinalIgnoreCase),
        };
        return keys.Count == 0 ? (groups, totals) : (groups.ConvertAll(Round), totals is null ? null : Round(totals));
    }

    /// <summary>
    /// Evaluates filter-scoped metric units and topologically ordered metric steps (<see cref="SemanticMetricEvaluationPlan"/>)
    /// so every metric, ratio input, cumulative window, offset input, and derived alias preserves its own scope.
    /// </summary>
    public static (IReadOnlyList<AggregationGroupRow> Groups, AggregationGroupRow? Totals) EnrichRowsWithPlan(
        IReadOnlyList<AggregationGroupRow> groupRows,
        AggregationGroupRow? totals,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyList<string>? groupByDimensions,
        string? timeGranularity = null)
    {
        ArgumentNullException.ThrowIfNull(groupRows);
        ArgumentNullException.ThrowIfNull(evalPlan);

        var astCache = new Dictionary<string, SemanticMetricExpressionParser.ExprNode>(StringComparer.Ordinal);
        var nonDependentSteps = evalPlan.Evaluations
            .Where(static s => s.Kind is SemanticEvaluationKind.Simple or SemanticEvaluationKind.Cumulative)
            .ToList();
        var enrichedGroups = groupRows.Select(g => ApplyPlanStepsToRow(g, nonDependentSteps, astCache)).ToList();
        var enrichedTotals = totals is not null ? ApplyPlanStepsToRow(totals, evalPlan.Evaluations, astCache) : null;

        var timeDim = FindTimeDimensionInGroupBy(groupByDimensions, involvedModels);
        var cumulativeSteps = evalPlan.Evaluations.Where(static s => s.Kind == SemanticEvaluationKind.Cumulative).ToList();
        if (cumulativeSteps.Count > 0 && enrichedGroups.Count > 0 && timeDim is not null)
        {
            enrichedGroups = ApplyCumulativeSteps(enrichedGroups, cumulativeSteps, timeDim, groupByDimensions!);
        }

        string? effectiveGrain = null;
        if (timeDim is not null &&
            SemanticTimeGrainHelper.TryParseDimensionRef(timeDim, involvedModels, out var timeRef) &&
            timeRef?.Grain is { } parsedGrain)
        {
            effectiveGrain = parsedGrain;
        }
        else if (!string.IsNullOrWhiteSpace(timeGranularity))
        {
            effectiveGrain = timeGranularity;
        }

        var dependentSteps = evalPlan.Evaluations
            .Where(static s => s.Kind is SemanticEvaluationKind.Ratio or SemanticEvaluationKind.Derived)
            .ToList();
        if (dependentSteps.Count > 0 && enrichedGroups.Count > 0)
        {
            enrichedGroups = ApplyDependentSteps(
                enrichedGroups,
                dependentSteps,
                timeDim,
                groupByDimensions ?? [],
                effectiveGrain,
                astCache);
        }

        return Rounded(enrichedGroups, enrichedTotals, dependentSteps.Select(static s => s.TargetKey));
    }

    private static AggregationGroupRow ApplyPlanStepsToRow(
        AggregationGroupRow row,
        IReadOnlyList<SemanticMetricEvaluationStep> steps,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode> astCache)
    {
        var values = new Dictionary<string, object?>(row.Aggregates, StringComparer.OrdinalIgnoreCase);
        foreach (var step in steps)
        {
            switch (step.Kind)
            {
                case SemanticEvaluationKind.Simple:
                case SemanticEvaluationKind.Cumulative:
                    if (!string.IsNullOrWhiteSpace(step.SourceSlotKey) && values.TryGetValue(step.SourceSlotKey, out var simpleVal))
                    {
                        values[step.TargetKey] = simpleVal;
                    }
                    else if (!values.ContainsKey(step.TargetKey))
                    {
                        values[step.TargetKey] = null;
                    }

                    break;

                case SemanticEvaluationKind.Ratio:
                    values[step.TargetKey] = EvaluateRatioBySlots(step.NumeratorSlotKey, step.DenominatorSlotKey, values);
                    break;

                case SemanticEvaluationKind.Derived:
                    values[step.TargetKey] = EvaluateDerivedWithBindings(step.Metric, step.AliasToSlotKey, values, astCache);
                    break;
            }
        }

        return row with { Aggregates = values };
    }

    private static object? EvaluateRatioBySlots(
        string? numSlot,
        string? denSlot,
        IReadOnlyDictionary<string, object?> values)
    {
        if (string.IsNullOrWhiteSpace(numSlot) || string.IsNullOrWhiteSpace(denSlot))
        {
            return null;
        }

        if (!values.TryGetValue(numSlot, out var numObj) || !values.TryGetValue(denSlot, out var denObj) ||
            numObj is null || denObj is null)
        {
            return null;
        }

        try
        {
            decimal num = DecimalConversions.ToDecimal(numObj);
            decimal den = DecimalConversions.ToDecimal(denObj);
            return den == 0m ? null : num / den;
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    private static object? EvaluateDerivedWithBindings(
        DbtMetric metric,
        IReadOnlyDictionary<string, string>? aliasToSlot,
        IReadOnlyDictionary<string, object?> values,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode>? astCache = null)
    {
        IReadOnlyDictionary<string, object?> evalScope = values;
        if (aliasToSlot is { Count: > 0 })
        {
            var scoped = new Dictionary<string, object?>(values, StringComparer.OrdinalIgnoreCase);
            foreach (var (alias, slotKey) in aliasToSlot)
            {
                scoped[alias] = values.TryGetValue(slotKey, out var v) ? v : null;
            }

            evalScope = scoped;
        }

        return EvaluateDerived(metric, evalScope, astCache);
    }

    private static List<AggregationGroupRow> ApplyDependentSteps(
        List<AggregationGroupRow> rows,
        List<SemanticMetricEvaluationStep> dependentSteps,
        string? timeDim,
        IReadOnlyList<string> groupByDimensions,
        string? effectiveGrain,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode> astCache)
    {
        var working = rows.Select(r => new Dictionary<string, object?>(r.Aggregates, StringComparer.OrdinalIgnoreCase)).ToList();
        var partitionDims = timeDim is not null
            ? groupByDimensions.Where(d => !string.Equals(d, timeDim, StringComparison.OrdinalIgnoreCase)).ToList()
            : groupByDimensions.ToList();

        foreach (var step in dependentSteps)
        {
            bool stepHasOffset =
                step.NumeratorBinding?.HasOffset == true ||
                step.DenominatorBinding?.HasOffset == true ||
                (step.InputBindings is { Count: > 0 } && step.InputBindings.Values.Any(static b => b.HasOffset));

            Dictionary<(string PartitionKey, string TimeKey), Dictionary<string, object?>>? offsetLookup = null;
            if (stepHasOffset && timeDim is not null)
            {
                offsetLookup = new Dictionary<(string PartitionKey, string TimeKey), Dictionary<string, object?>>();
                for (int i = 0; i < rows.Count; i++)
                {
                    var pKey = BuildPartitionKey(rows[i].GroupKey, partitionDims);
                    var tKey = rows[i].GroupKey.TryGetValue(timeDim, out var tv)
                        ? SemanticTimeGrainHelper.FormatCanonicalTemporalKey(tv, effectiveGrain) ?? string.Empty
                        : string.Empty;
                    if (!string.IsNullOrEmpty(tKey))
                    {
                        offsetLookup.TryAdd((pKey, tKey), working[i]);
                    }
                }
            }

            for (int i = 0; i < rows.Count; i++)
            {
                if (step.Kind == SemanticEvaluationKind.Ratio)
                {
                    if (stepHasOffset && offsetLookup is not null && timeDim is not null)
                    {
                        var numVal = ResolveBindingValue(step.NumeratorBinding, rows[i].GroupKey, working[i], timeDim, partitionDims, effectiveGrain, offsetLookup);
                        var denVal = ResolveBindingValue(step.DenominatorBinding, rows[i].GroupKey, working[i], timeDim, partitionDims, effectiveGrain, offsetLookup);
                        if (numVal is null || denVal is null)
                        {
                            working[i][step.TargetKey] = null;
                        }
                        else
                        {
                            try
                            {
                                decimal den = DecimalConversions.ToDecimal(denVal);
                                working[i][step.TargetKey] = den == 0m ? null : DecimalConversions.ToDecimal(numVal) / den;
                            }
                            catch (OverflowException)
                            {
                                working[i][step.TargetKey] = null;
                            }
                        }
                    }
                    else
                    {
                        working[i][step.TargetKey] = EvaluateRatioBySlots(step.NumeratorSlotKey, step.DenominatorSlotKey, working[i]);
                    }
                }
                else if (step.Kind == SemanticEvaluationKind.Derived)
                {
                    if (stepHasOffset && offsetLookup is not null && timeDim is not null && step.InputBindings is { Count: > 0 })
                    {
                        var scoped = new Dictionary<string, object?>(working[i], StringComparer.OrdinalIgnoreCase);
                        foreach (var (alias, binding) in step.InputBindings)
                        {
                            scoped[alias] = ResolveBindingValue(binding, rows[i].GroupKey, working[i], timeDim, partitionDims, effectiveGrain, offsetLookup);
                        }

                        working[i][step.TargetKey] = EvaluateDerived(step.Metric, scoped, astCache);
                    }
                    else
                    {
                        working[i][step.TargetKey] = EvaluateDerivedWithBindings(step.Metric, step.AliasToSlotKey, working[i], astCache);
                    }
                }
            }
        }

        return rows.Select((r, idx) => r with { Aggregates = working[idx] }).ToList();
    }

    private static object? ResolveBindingValue(
        SemanticMetricInputBinding? binding,
        IReadOnlyDictionary<string, object?> groupKey,
        IReadOnlyDictionary<string, object?> currentAggs,
        string timeDim,
        List<string> partitionDims,
        string? effectiveGrain,
        Dictionary<(string PartitionKey, string TimeKey), Dictionary<string, object?>> lookup)
    {
        if (binding is null)
        {
            return null;
        }

        if (!binding.HasOffset)
        {
            return currentAggs.TryGetValue(binding.SlotKey, out var direct) ? direct : null;
        }

        if (!groupKey.TryGetValue(timeDim, out var rawTime) ||
            !SemanticTimeGrainHelper.TryParseTemporalValue(rawTime, out var currentTime))
        {
            return null;
        }

        DateTimeOffset targetTime;
        if (!string.IsNullOrWhiteSpace(binding.OffsetWindow) &&
            SemanticTimeGrainHelper.TryParseWindowSpec(binding.OffsetWindow, out int count, out var unit))
        {
            targetTime = SemanticTimeGrainHelper.ShiftByOffset(currentTime, count, unit, effectiveGrain);
        }
        else if (!string.IsNullOrWhiteSpace(binding.OffsetToGrain) &&
                 SemanticTimeGrainHelper.IsStandardGranularity(binding.OffsetToGrain))
        {
            targetTime = SemanticTimeGrainHelper.TruncateToGrain(currentTime, binding.OffsetToGrain);
        }
        else
        {
            return null;
        }

        var targetKey = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(targetTime, effectiveGrain);
        if (string.IsNullOrEmpty(targetKey))
        {
            return null;
        }

        var partKey = BuildPartitionKey(groupKey, partitionDims);
        return lookup.TryGetValue((partKey, targetKey), out var sourceAggs) &&
               sourceAggs.TryGetValue(binding.SlotKey, out var shiftedVal)
            ? shiftedVal
            : null;
    }

    private static List<AggregationGroupRow> ApplyCumulativeSteps(
        List<AggregationGroupRow> rows,
        List<SemanticMetricEvaluationStep> cumulativeSteps,
        string timeDim,
        IReadOnlyList<string> groupByDimensions)
    {
        var partitionDims = groupByDimensions.Where(d => !string.Equals(d, timeDim, StringComparison.OrdinalIgnoreCase)).ToList();
        var indexed = rows.Select((row, idx) => (Row: row, Index: idx)).ToList();
        var updatedRows = new AggregationGroupRow[rows.Count];
        var stepWindows = cumulativeSteps.ToDictionary(s => s.TargetKey, s => TryParseCumulativeWindow(s.Metric), StringComparer.OrdinalIgnoreCase);
        var stepGrains = cumulativeSteps.ToDictionary(s => s.TargetKey, s => TryResolveGrainToDate(s.Metric), StringComparer.OrdinalIgnoreCase);

        foreach (var partition in indexed.GroupBy(item => BuildPartitionKey(item.Row.GroupKey, partitionDims), StringComparer.Ordinal))
        {
            var ordered = partition.OrderBy(item => GetComparableTimeKey(item.Row.GroupKey, timeDim)).ToList();
            var runningTotals = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase);
            var windowBuffer = new List<(DateTimeOffset? Time, IReadOnlyDictionary<string, object?> Values)>(ordered.Count);

            foreach (var item in ordered)
            {
                var aggs = new Dictionary<string, object?>(item.Row.Aggregates, StringComparer.OrdinalIgnoreCase);
                var currentTime = TryParseTimeValue(item.Row.GroupKey, timeDim);
                windowBuffer.Add((currentTime, item.Row.Aggregates));

                foreach (var step in cumulativeSteps)
                {
                    var baseKey = !string.IsNullOrWhiteSpace(step.SourceSlotKey) ? step.SourceSlotKey! : step.TargetKey;
                    if (stepGrains[step.TargetKey] is { } gtd && currentTime is { } ctGtd)
                    {
                        var grainStart = SemanticTimeGrainHelper.GetGrainStart(ctGtd, gtd);
                        decimal sum = 0m;
                        bool any = false;
                        foreach (var entry in windowBuffer)
                        {
                            if (entry.Time is { } et && et >= grainStart && et <= ctGtd &&
                                entry.Values.TryGetValue(baseKey, out var v) && v is not null)
                            {
                                sum += DecimalConversions.ToDecimal(v);
                                any = true;
                            }
                        }

                        aggs[step.TargetKey] = any ? sum : null;
                    }
                    else if (stepWindows[step.TargetKey] is { } win && currentTime is { } ct)
                    {
                        var cutoff = SubtractWindow(ct, win);
                        decimal sum = 0m;
                        bool any = false;
                        foreach (var entry in windowBuffer)
                        {
                            if (entry.Time is { } et && et > cutoff && et <= ct &&
                                entry.Values.TryGetValue(baseKey, out var v) && v is not null)
                            {
                                sum += DecimalConversions.ToDecimal(v);
                                any = true;
                            }
                        }

                        aggs[step.TargetKey] = any ? sum : null;
                    }
                    else if (aggs.TryGetValue(baseKey, out var val) && val is not null)
                    {
                        runningTotals[step.TargetKey] = runningTotals.GetValueOrDefault(step.TargetKey) + DecimalConversions.ToDecimal(val);
                        aggs[step.TargetKey] = runningTotals[step.TargetKey];
                    }
                    else if (runningTotals.TryGetValue(step.TargetKey, out var existing))
                    {
                        aggs[step.TargetKey] = existing;
                    }
                }

                updatedRows[item.Index] = item.Row with { Aggregates = aggs };
            }
        }

        return [.. updatedRows];
    }

    private static AggregationGroupRow EnrichSingleRow(
        AggregationGroupRow row,
        IReadOnlyList<DbtMetric> metrics,
        bool forceRecompute = false,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode>? astCache = null)
    {
        var values = new Dictionary<string, object?>(row.Aggregates, StringComparer.OrdinalIgnoreCase);
        foreach (var metric in metrics)
        {
            if (string.Equals(metric.Type, "ratio", StringComparison.OrdinalIgnoreCase))
            {
                values[metric.Name] = EvaluateRatio(metric, values, astCache);
            }
            else if (string.Equals(metric.Type, "derived", StringComparison.OrdinalIgnoreCase))
            {
                values[metric.Name] = EvaluateDerived(metric, values, astCache);
            }
            else if (!forceRecompute && !values.ContainsKey(metric.Name) && metric.Measures.Count >= 1 &&
                     values.TryGetValue(metric.Measures[0], out var val))
            {
                values[metric.Name] = val;
            }
        }

        return row with { Aggregates = values };
    }

    internal static object? EvaluateRatio(
        DbtMetric metric,
        IReadOnlyDictionary<string, object?> values,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode>? astCache = null)
    {
        if (metric.Numerator is not null && metric.Denominator is not null)
        {
            return EvaluateRatioBySlots(metric.Numerator.Name, metric.Denominator.Name, values);
        }

        if (metric.Measures.Count >= 2 &&
            values.TryGetValue(metric.Measures[0], out var numObj) &&
            values.TryGetValue(metric.Measures[1], out var denObj) &&
            numObj is not null && denObj is not null)
        {
            try
            {
                decimal num = DecimalConversions.ToDecimal(numObj);
                decimal den = DecimalConversions.ToDecimal(denObj);
                return den == 0m ? null : num / den;
            }
            catch (OverflowException)
            {
                return null;
            }
        }

        return !string.IsNullOrWhiteSpace(metric.TypeParams) ? EvaluateArithmeticExpression(metric.TypeParams, values, astCache) : null;
    }

    internal static object? EvaluateDerived(
        DbtMetric metric,
        IReadOnlyDictionary<string, object?> values,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode>? astCache = null)
    {
        if (string.IsNullOrWhiteSpace(metric.TypeParams))
        {
            if (metric.Measures.Count >= 2 &&
                values.TryGetValue(metric.Measures[0], out var first) &&
                values.TryGetValue(metric.Measures[1], out var second) &&
                first is not null && second is not null)
            {
                try
                {
                    return DecimalConversions.ToDecimal(first) - DecimalConversions.ToDecimal(second);
                }
                catch (OverflowException)
                {
                    return null;
                }
            }

            return null;
        }

        IReadOnlyDictionary<string, object?> scope = values;
        if (metric.InputMetrics is { Count: > 0 })
        {
            var aliased = new Dictionary<string, object?>(values, StringComparer.OrdinalIgnoreCase);
            foreach (var input in metric.InputMetrics)
            {
                if (!aliased.ContainsKey(input.EffectiveAlias) && values.TryGetValue(input.Name, out var v))
                {
                    aliased[input.EffectiveAlias] = v;
                }
            }

            scope = aliased;
        }

        return EvaluateArithmeticExpression(metric.TypeParams, scope, astCache);
    }

    internal static string? FindTimeDimensionInGroupBy(IReadOnlyList<string>? groupByDimensions, IReadOnlyList<DbtSemanticModel> involvedModels)
    {
        if (groupByDimensions is not { Count: > 0 }) return null;
        var timeDims = involvedModels
            .SelectMany(m => m.Dimensions)
            .Where(d => string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase))
            .Select(d => d.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var dim in groupByDimensions)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, involvedModels, out var timeRef) && timeRef is not null)
            {
                return dim;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            if (timeDims.Contains(leaf) || string.Equals(leaf, "metric_time", StringComparison.OrdinalIgnoreCase))
            {
                return dim;
            }
        }

        return null;
    }

    private static List<AggregationGroupRow> ApplyCumulativeMetrics(
        List<AggregationGroupRow> rows,
        List<DbtMetric> cumulativeMetrics,
        string timeDim,
        IReadOnlyList<string> groupByDimensions)
    {
        var partitionDims = groupByDimensions.Where(d => !string.Equals(d, timeDim, StringComparison.OrdinalIgnoreCase)).ToList();
        var indexed = rows.Select((row, idx) => (Row: row, Index: idx)).ToList();
        var updatedRows = new AggregationGroupRow[rows.Count];
        var metricWindows = cumulativeMetrics.ToDictionary(m => m.Name, TryParseCumulativeWindow, StringComparer.OrdinalIgnoreCase);
        var metricGrains = cumulativeMetrics.ToDictionary(m => m.Name, TryResolveGrainToDate, StringComparer.OrdinalIgnoreCase);

        foreach (var partition in indexed.GroupBy(item => BuildPartitionKey(item.Row.GroupKey, partitionDims), StringComparer.Ordinal))
        {
            var ordered = partition.OrderBy(item => GetComparableTimeKey(item.Row.GroupKey, timeDim)).ToList();
            var runningTotals = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase);
            var windowBuffer = new List<(DateTimeOffset? Time, IReadOnlyDictionary<string, object?> Values)>(ordered.Count);

            foreach (var item in ordered)
            {
                var aggs = new Dictionary<string, object?>(item.Row.Aggregates, StringComparer.OrdinalIgnoreCase);
                var currentTime = TryParseTimeValue(item.Row.GroupKey, timeDim);
                windowBuffer.Add((currentTime, item.Row.Aggregates));

                foreach (var metric in cumulativeMetrics)
                {
                    var baseKey = metric.Measures.Count > 0 ? metric.Measures[0] : metric.Name;
                    if (metricGrains[metric.Name] is { } gtd && currentTime is { } ctGtd)
                    {
                        var grainStart = SemanticTimeGrainHelper.GetGrainStart(ctGtd, gtd);
                        decimal sum = 0m;
                        bool any = false;
                        foreach (var entry in windowBuffer)
                        {
                            if (entry.Time is { } et && et >= grainStart && et <= ctGtd &&
                                entry.Values.TryGetValue(baseKey, out var v) && v is not null)
                            {
                                sum += DecimalConversions.ToDecimal(v);
                                any = true;
                            }
                        }

                        aggs[metric.Name] = any ? sum : null;
                    }
                    else if (metricWindows[metric.Name] is { } win && currentTime is { } ct)
                    {
                        var cutoff = SubtractWindow(ct, win);
                        decimal sum = 0m;
                        bool any = false;
                        foreach (var entry in windowBuffer)
                        {
                            if (entry.Time is { } et && et > cutoff && et <= ct &&
                                entry.Values.TryGetValue(baseKey, out var v) && v is not null)
                            {
                                sum += DecimalConversions.ToDecimal(v);
                                any = true;
                            }
                        }

                        aggs[metric.Name] = any ? sum : null;
                    }
                    else if (aggs.TryGetValue(baseKey, out var val) && val is not null)
                    {
                        runningTotals[metric.Name] = runningTotals.GetValueOrDefault(metric.Name) + DecimalConversions.ToDecimal(val);
                        aggs[metric.Name] = runningTotals[metric.Name];
                    }
                    else if (runningTotals.TryGetValue(metric.Name, out var existing))
                    {
                        aggs[metric.Name] = existing;
                    }
                }

                updatedRows[item.Index] = item.Row with { Aggregates = aggs };
            }
        }

        return [.. updatedRows];
    }

    private static string BuildPartitionKey(IReadOnlyDictionary<string, object?> key, List<string> partitionDims) =>
        partitionDims.Count == 0
            ? string.Empty
            : string.Join("\u001f", partitionDims.Select(d => key.TryGetValue(d, out var v) && v is not null ? Convert.ToString(v, CultureInfo.InvariantCulture) : "\0"));

    private static string GetComparableTimeKey(IReadOnlyDictionary<string, object?> key, string timeDim) =>
        !key.TryGetValue(timeDim, out var v) || v is null
            ? string.Empty
            : SemanticTimeGrainHelper.TryParseTemporalValue(v, out var dto)
                ? dto.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
                : Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty;

    private static DateTimeOffset? TryParseTimeValue(IReadOnlyDictionary<string, object?> key, string timeDim) =>
        key.TryGetValue(timeDim, out var v) && SemanticTimeGrainHelper.TryParseTemporalValue(v, out var dto)
            ? dto
            : null;

    private sealed record CumulativeWindow(int Amount, string Unit);

    internal static string? TryResolveGrainToDate(DbtMetric metric)
    {
        var raw = !string.IsNullOrWhiteSpace(metric.CumulativeGrainToDate)
            ? metric.CumulativeGrainToDate.Trim()
            : metric.Meta.TryGetValue("grain_to_date", out var metaGtd) && !string.IsNullOrWhiteSpace(metaGtd)
                ? metaGtd.Trim()
                : null;
        return SemanticTimeGrainHelper.IsStandardGranularity(raw)
            ? SemanticTimeGrainHelper.NormalizeGranularity(raw!)
            : null;
    }

    internal static (int Amount, string Unit)? TryParseCumulativeWindowSpec(DbtMetric metric) =>
        TryParseCumulativeWindow(metric) is { } w ? (w.Amount, w.Unit) : null;

    private static CumulativeWindow? TryParseCumulativeWindow(DbtMetric metric)
    {
        string? raw = !string.IsNullOrWhiteSpace(metric.CumulativeWindow)
            ? metric.CumulativeWindow.Trim()
            : metric.Meta.TryGetValue("window", out var metaWin) && !string.IsNullOrWhiteSpace(metaWin)
                ? metaWin.Trim()
                : metric.TypeParams?.Trim();
        return SemanticTimeGrainHelper.TryParseWindowSpec(raw, out var count, out var unit)
            ? new CumulativeWindow(count, unit)
            : null;
    }

    private static DateTimeOffset SubtractWindow(DateTimeOffset current, CumulativeWindow window) =>
        SemanticTimeGrainHelper.ShiftByOffset(current, window.Amount, window.Unit);

    /// <summary>
    /// Evaluates a dbt derived metric expression (arithmetic, comparisons, boolean logic, <c>CASE</c>,
    /// <c>coalesce</c>, <c>nullif</c>, <c>abs</c>, <c>round</c>). Throws <see cref="SemanticMetricExpressionException"/>
    /// on invalid syntax or unsupported functions instead of returning a silent <c>null</c>.
    /// </summary>
    public static decimal? EvaluateArithmeticExpression(string expression, IReadOnlyDictionary<string, object?> values) =>
        EvaluateArithmeticExpression(expression, values, astCache: null);

    private static decimal? EvaluateArithmeticExpression(
        string expression,
        IReadOnlyDictionary<string, object?> values,
        Dictionary<string, SemanticMetricExpressionParser.ExprNode>? astCache)
    {
        if (string.IsNullOrWhiteSpace(expression))
        {
            return null;
        }

        if (astCache is not null)
        {
            if (!astCache.TryGetValue(expression, out var ast))
            {
                ast = SemanticMetricExpressionParser.Parse(expression);
                astCache[expression] = ast;
            }

            return SemanticMetricExpressionParser.EvaluateDecimal(ast, values);
        }

        return SemanticMetricExpressionParser.EvaluateDecimal(expression, values);
    }
}
