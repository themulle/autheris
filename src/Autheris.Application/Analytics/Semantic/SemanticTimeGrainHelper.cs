namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// Exception thrown when a requested semantic time grain is unrecognized or disallowed by the metric/dimension definition.
/// Derives from <see cref="ArgumentException"/> for existing metric-query callers and carries a stable error code for WebSQL.
/// </summary>
public sealed class SemanticTimeGrainNotAllowedException : ArgumentException
{
    public const string ErrorCodeConst = "SEMANTIC_TIME_GRAIN_NOT_ALLOWED";

    public string ErrorCode => ErrorCodeConst;

    public SemanticTimeGrainNotAllowedException(string message, string? paramName = null)
        : base(message, paramName)
    {
    }
}

/// <summary>
/// Parsed reference to a semantic time dimension (e.g. <c>metric_time</c>, <c>metric_time__month</c>,
/// <c>order_date__year</c>, or <c>entry__posting_date__month</c>).
/// </summary>
public sealed record SemanticTimeDimensionRef(
    bool IsMetricTime,
    string? EntityPrefix,
    string BaseDimensionName,
    string? Grain)
{
    public string QualifiedBaseName => string.IsNullOrWhiteSpace(EntityPrefix)
        ? BaseDimensionName
        : $"{EntityPrefix}__{BaseDimensionName}";
}

/// <summary>
/// Shared parsing, validation, truncation, and offset-arithmetic helpers for semantic layer time grains,
/// time-axis alignment, cumulative windows, and period offsets.
/// </summary>
public static class SemanticTimeGrainHelper
{
    public static readonly IReadOnlySet<string> StandardGranularities = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "hour", "day", "week", "month", "quarter", "year"
    };

    public static bool IsStandardGranularity(string? grain) =>
        !string.IsNullOrWhiteSpace(grain) && StandardGranularities.Contains(grain.Trim());

    public static string NormalizeGranularity(string grain) => grain.Trim().ToLowerInvariant();

    public static bool CanRollUp(string? baseGranularity, string requestedGranularity)
    {
        if (string.IsNullOrWhiteSpace(baseGranularity))
        {
            return IsStandardGranularity(requestedGranularity);
        }

        var b = NormalizeGranularity(baseGranularity);
        var r = NormalizeGranularity(requestedGranularity);
        return b switch
        {
            "hour" => r is "hour" or "day" or "week" or "month" or "quarter" or "year",
            "day" => r is "day" or "week" or "month" or "quarter" or "year",
            "week" => r is "week",
            "month" => r is "month" or "quarter" or "year",
            "quarter" => r is "quarter" or "year",
            "year" => r is "year",
            _ => false
        };
    }

    public static bool TryParseDimensionRef(
        string? rawDim,
        IReadOnlyList<DbtSemanticModel> models,
        out SemanticTimeDimensionRef? timeRef)
    {
        timeRef = null;
        if (string.IsNullOrWhiteSpace(rawDim))
        {
            return false;
        }

        var trimmed = rawDim.Trim();
        if (string.Equals(trimmed, "metric_time", StringComparison.OrdinalIgnoreCase))
        {
            timeRef = new SemanticTimeDimensionRef(true, null, "metric_time", null);
            return true;
        }

        const string metricTimePrefix = "metric_time__";
        if (trimmed.StartsWith(metricTimePrefix, StringComparison.OrdinalIgnoreCase) && trimmed.Length > metricTimePrefix.Length)
        {
            var grain = trimmed[metricTimePrefix.Length..];
            timeRef = new SemanticTimeDimensionRef(true, null, "metric_time", grain);
            return true;
        }

        // Check <entity>__<time_dim>__<grain> (3-part) or <time_dim>__<grain> (2-part).
        var parts = trimmed.Split("__", StringSplitOptions.None);
        if (parts.Length == 3 &&
            !string.IsNullOrWhiteSpace(parts[0]) &&
            !string.IsNullOrWhiteSpace(parts[1]) &&
            !string.IsNullOrWhiteSpace(parts[2]))
        {
            if (string.Equals(parts[1], "metric_time", StringComparison.OrdinalIgnoreCase))
            {
                timeRef = new SemanticTimeDimensionRef(true, parts[0], "metric_time", parts[2]);
                return true;
            }

            if (HasDeclaredTimeDimension(models, parts[1]))
            {
                timeRef = new SemanticTimeDimensionRef(false, parts[0], parts[1], parts[2]);
                return true;
            }
        }
        else if (parts.Length == 2 &&
                 !string.IsNullOrWhiteSpace(parts[0]) &&
                 !string.IsNullOrWhiteSpace(parts[1]))
        {
            // Distinguish <time_dim>__<grain> from <entity>__<dim>.
            bool isEntityWithChildDim = models.Any(m =>
                m.Entities.Any(e =>
                    (string.Equals(e.Name, parts[0], StringComparison.OrdinalIgnoreCase) ||
                     (!string.IsNullOrWhiteSpace(e.Role) && string.Equals(e.Role, parts[0], StringComparison.OrdinalIgnoreCase))) &&
                    m.Dimensions.Any(d => string.Equals(d.Name, parts[1], StringComparison.OrdinalIgnoreCase))));

            if (!isEntityWithChildDim && HasDeclaredTimeDimension(models, parts[0]))
            {
                timeRef = new SemanticTimeDimensionRef(false, null, parts[0], parts[1]);
                return true;
            }

            // Also handle <entity>__<time_dim> (bare time dimension qualified by entity prefix, no grain suffix).
            if (HasDeclaredTimeDimension(models, parts[1]))
            {
                timeRef = new SemanticTimeDimensionRef(false, parts[0], parts[1], null);
                return true;
            }
        }
        else if (parts.Length == 1 && HasDeclaredTimeDimension(models, parts[0]))
        {
            timeRef = new SemanticTimeDimensionRef(false, null, parts[0], null);
            return true;
        }

        return false;
    }

    public static bool HasDeclaredTimeDimension(IReadOnlyList<DbtSemanticModel> models, string dimName) =>
        models.Any(m => m.Dimensions.Any(d =>
            string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// The time dimension that buckets one measure: the measure's own <c>agg_time_dimension</c>, then the metric's, then the model default.
    /// Two measures of one model can resolve to different time dimensions.
    /// </summary>
    public static DbtDimension? ResolveTimeDimensionForMeasure(DbtSemanticModel model, DbtMeasure measure, DbtMetric? metric)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(measure);

        if (!string.IsNullOrWhiteSpace(measure.AggTimeDimension) && FindTimeDim(model, measure.AggTimeDimension) is { } own)
        {
            return own;
        }

        if (metric is not null)
        {
            if (metric.AggregationParams?.AggTimeDimension is { } aggDim && !string.IsNullOrWhiteSpace(aggDim) && FindTimeDim(model, aggDim) is { } fromParams)
            {
                return fromParams;
            }

            if (metric.Meta.TryGetValue("agg_time_dimension", out var metaDim) && !string.IsNullOrWhiteSpace(metaDim) && FindTimeDim(model, metaDim) is { } fromMeta)
            {
                return fromMeta;
            }
        }

        return ResolveTimeDimensionForModel(model);
    }

    /// <summary>The model with <paramref name="timeDimension"/> as its default time dimension, when the model declares it; otherwise the model unchanged.</summary>
    public static DbtSemanticModel WithDefaultTimeDimension(DbtSemanticModel model, string timeDimension) =>
        FindTimeDim(model, timeDimension) is { } found ? model with { DefaultAggTimeDimension = found.Name } : model;

    public static DbtDimension? ResolveTimeDimensionForModel(DbtSemanticModel model, DbtMetric? metric = null)
    {
        ArgumentNullException.ThrowIfNull(model);

        if (metric?.AggregationParams?.AggTimeDimension is { } aggDim && !string.IsNullOrWhiteSpace(aggDim))
        {
            var found = FindTimeDim(model, aggDim);
            if (found is not null) return found;
        }

        if (metric?.Meta is not null &&
            metric.Meta.TryGetValue("agg_time_dimension", out var metaAggDim) &&
            !string.IsNullOrWhiteSpace(metaAggDim))
        {
            var found = FindTimeDim(model, metaAggDim);
            if (found is not null) return found;
        }

        if (metric is { Measures.Count: > 0 })
        {
            foreach (var msName in metric.Measures)
            {
                var ms = model.Measures.FirstOrDefault(m => string.Equals(m.Name, msName, StringComparison.OrdinalIgnoreCase));
                if (ms?.AggTimeDimension is { } msAggDim && !string.IsNullOrWhiteSpace(msAggDim))
                {
                    var found = FindTimeDim(model, msAggDim);
                    if (found is not null) return found;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(model.DefaultAggTimeDimension))
        {
            var found = FindTimeDim(model, model.DefaultAggTimeDimension);
            if (found is not null) return found;
        }

        return FindTimeDim(model, "metric_time")
            ?? model.Dimensions.FirstOrDefault(d => string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase));
    }

    private static DbtDimension? FindTimeDim(DbtSemanticModel model, string name) =>
        model.Dimensions.FirstOrDefault(d =>
            string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase))
        ?? model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));

    public static void ValidateGrainAllowed(string grain, DbtMetric metric, DbtDimension? timeDim, string? paramName = null)
    {
        if (!IsStandardGranularity(grain))
        {
            throw new SemanticTimeGrainNotAllowedException(
                $"Time granularity '{grain}' is not a valid time grain. Supported grains: hour, day, week, month, quarter, year.",
                paramName);
        }

        var normalized = NormalizeGranularity(grain);

        if (metric.AllowedTimeGranularities is { Count: > 0 } metricAllowed &&
            !metricAllowed.Any(g => string.Equals(g?.Trim(), normalized, StringComparison.OrdinalIgnoreCase)))
        {
            throw new SemanticTimeGrainNotAllowedException(
                $"Time granularity '{grain}' is not permitted for metric '{metric.Name}'. Allowed granularities: {string.Join(", ", metricAllowed)}.",
                paramName);
        }

        if (timeDim?.AllowedTimeGranularities is { Count: > 0 } dimAllowed &&
            !dimAllowed.Any(g => string.Equals(g?.Trim(), normalized, StringComparison.OrdinalIgnoreCase)))
        {
            throw new SemanticTimeGrainNotAllowedException(
                $"Time granularity '{grain}' is not permitted for time dimension '{timeDim.Name}'. Allowed granularities: {string.Join(", ", dimAllowed)}.",
                paramName);
        }

        if (!string.IsNullOrWhiteSpace(timeDim?.TimeGranularity) && !CanRollUp(timeDim.TimeGranularity, normalized))
        {
            throw new SemanticTimeGrainNotAllowedException(
                $"Time granularity '{grain}' is finer than base granularity '{timeDim.TimeGranularity}' on time dimension '{timeDim.Name}'.",
                paramName);
        }
    }

    public static TimeBucketInterval ToTimeBucketInterval(string grain) =>
        NormalizeGranularity(grain) switch
        {
            "hour" => TimeBucketInterval.Hour,
            "day" => TimeBucketInterval.Day,
            "week" => TimeBucketInterval.Week,
            "month" => TimeBucketInterval.Month,
            "quarter" => TimeBucketInterval.Quarter,
            "year" => TimeBucketInterval.Year,
            _ => throw new SemanticTimeGrainNotAllowedException($"Unsupported time granularity '{grain}'.")
        };

    public static bool TryParseWindowSpec(string? raw, out int count, out string unit)
    {
        count = 0;
        unit = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 2 &&
            int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out count) &&
            count > 0)
        {
            var normalized = parts[1].TrimEnd('s', 'S').ToLowerInvariant();
            if (normalized is "hour" or "day" or "week" or "month" or "quarter" or "year")
            {
                unit = normalized;
                return true;
            }
        }

        return false;
    }

    public static bool TryParseTemporalValue(object? val, out DateTimeOffset dto)
    {
        dto = default;
        if (val is null or DBNull)
        {
            return false;
        }

        switch (val)
        {
            case DateTimeOffset d:
                dto = d.ToUniversalTime();
                return true;
            case DateTime dt:
                dto = dt.Kind == DateTimeKind.Unspecified
                    ? new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc))
                    : new DateTimeOffset(dt.ToUniversalTime());
                return true;
            case DateOnly dOnly:
                dto = new DateTimeOffset(dOnly.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
                return true;
            default:
                var s = Convert.ToString(val, CultureInfo.InvariantCulture)?.Trim();
                if (string.IsNullOrEmpty(s))
                {
                    return false;
                }

                // Prefer DateOnly exact ISO date when formatted as yyyy-MM-dd to preserve UTC midnight cleanly.
                if (DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var isoDate))
                {
                    dto = new DateTimeOffset(isoDate.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
                    return true;
                }

                if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
                {
                    dto = parsed;
                    return true;
                }

                return false;
        }
    }

    public static string? FormatCanonicalTemporalKey(object? val, string? grain = null)
    {
        if (!TryParseTemporalValue(val, out var dto))
        {
            return val is null or DBNull ? null : Convert.ToString(val, CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(grain) && IsStandardGranularity(grain))
        {
            dto = TruncateToGrain(dto, grain);
            return string.Equals(NormalizeGranularity(grain), "hour", StringComparison.Ordinal)
                ? dto.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
                : dto.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        return dto.UtcDateTime.TimeOfDay == TimeSpan.Zero
            ? dto.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : dto.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }

    public static DateTimeOffset TruncateToGrain(DateTimeOffset dto, string grain)
    {
        var utc = dto.UtcDateTime;
        return NormalizeGranularity(grain) switch
        {
            "hour" => new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, 0, 0, TimeSpan.Zero),
            "day" => new DateTimeOffset(utc.Year, utc.Month, utc.Day, 0, 0, 0, TimeSpan.Zero),
            "week" => new DateTimeOffset(utc.Year, utc.Month, utc.Day, 0, 0, 0, TimeSpan.Zero)
                .AddDays(-((7 + ((int)utc.DayOfWeek - (int)DayOfWeek.Monday)) % 7)),
            "month" => new DateTimeOffset(utc.Year, utc.Month, 1, 0, 0, 0, TimeSpan.Zero),
            "quarter" => new DateTimeOffset(utc.Year, ((utc.Month - 1) / 3) * 3 + 1, 1, 0, 0, 0, TimeSpan.Zero),
            "year" => new DateTimeOffset(utc.Year, 1, 1, 0, 0, 0, TimeSpan.Zero),
            _ => dto
        };
    }

    public static DateTimeOffset ShiftByOffset(DateTimeOffset current, int count, string unit, string? queryGrain = null)
    {
        var shifted = unit.ToLowerInvariant() switch
        {
            "hour" => current.AddHours(-count),
            "day" => current.AddDays(-count),
            "week" => current.AddDays(-7 * count),
            "month" => current.AddMonths(-count),
            "quarter" => current.AddMonths(-3 * count),
            "year" => current.AddYears(-count),
            _ => current
        };

        return !string.IsNullOrWhiteSpace(queryGrain) && IsStandardGranularity(queryGrain)
            ? TruncateToGrain(shifted, queryGrain)
            : shifted;
    }

    public static DateTimeOffset GetGrainStart(DateTimeOffset current, string grain) =>
        TruncateToGrain(current, grain);
}
