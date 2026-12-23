namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using Autheris.Domain.Model;

/// <summary>
/// What the cumulative evaluator can compute correctly. It adds the finished group values of a period series, so it is exact only for
/// additive aggregations, and a window or grain-to-date must be made of whole periods of the grouped time dimension.
/// </summary>
internal static class SemanticCumulativeRules
{
    /// <summary>Whether a measure aggregation can be accumulated by adding the values of its periods.</summary>
    internal static bool IsAdditive(string? aggregation) =>
        (aggregation ?? "sum").Trim().ToLowerInvariant() is "sum" or "count";

    /// <summary>The first aggregation of the metric's measures that cannot be accumulated, or null when all can.</summary>
    internal static string? FindNonAdditiveAggregation(DbtMetric metric, IEnumerable<DbtMeasure> measures)
    {
        if (metric.AggregationParams is { } aggParams)
        {
            return IsAdditive(aggParams.Aggregation) ? null : aggParams.Aggregation.Trim();
        }

        foreach (var measure in measures)
        {
            if (!IsAdditive(measure.Aggregation))
            {
                return measure.Aggregation.Trim();
            }
        }

        return null;
    }

    /// <summary>Whether a period of <paramref name="grain"/> is a whole number of periods of <paramref name="unit"/> (so the series has no partial period).</summary>
    internal static bool GrainFitsUnit(string grain, string unit)
    {
        var g = SemanticTimeGrainHelper.NormalizeGranularity(grain);
        var u = SemanticTimeGrainHelper.NormalizeGranularity(unit);
        return g switch
        {
            "hour" => u is "hour" or "day" or "week" or "month" or "quarter" or "year",
            "day" => u is "day" or "week" or "month" or "quarter" or "year",
            "week" => u is "week",
            "month" => u is "month" or "quarter" or "year",
            "quarter" => u is "quarter" or "year",
            "year" => u is "year",
            _ => false
        };
    }

    /// <summary>
    /// Refuses a window or grain-to-date that the grouped time series cannot compute: no time dimension in the group by, or a window
    /// (or grain-to-date) that is not made of whole periods of the group grain.
    /// </summary>
    internal static void EnsureComputable(DbtMetric metric, string? timeDimensionInGroupBy, string? groupGrain)
    {
        var window = SemanticMetricEvaluator.TryParseCumulativeWindowSpec(metric);
        var grainToDate = SemanticMetricEvaluator.TryResolveGrainToDate(metric);
        if (window is null && grainToDate is null)
        {
            return;
        }

        if (timeDimensionInGroupBy is null)
        {
            throw new ArgumentException(
                $"The cumulative metric '{metric.Name}' with a window or grain-to-date requires a time dimension in GROUP BY.");
        }

        if (string.IsNullOrWhiteSpace(groupGrain))
        {
            return;
        }

        if (window is { } w && !GrainFitsUnit(groupGrain, w.Unit))
        {
            throw new ArgumentException(
                $"The window of the cumulative metric '{metric.Name}' is shorter than, or not a whole number of, periods of the requested time grain '{groupGrain}'.");
        }

        if (grainToDate is not null && !GrainFitsUnit(groupGrain, grainToDate))
        {
            throw new ArgumentException(
                $"The grain-to-date of the cumulative metric '{metric.Name}' is shorter than, or not a whole number of, periods of the requested time grain '{groupGrain}'.");
        }
    }
}
