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

        var enrichedGroups = groupRows.Select(g => EnrichSingleRow(g, orderedMetrics)).ToList();
        var enrichedTotals = totals is not null ? EnrichSingleRow(totals, orderedMetrics) : null;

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
                enrichedGroups = enrichedGroups.Select(g => EnrichSingleRow(g, dependent, forceRecompute: true)).ToList();
            }
        }

        return (enrichedGroups, enrichedTotals);
    }

    private static AggregationGroupRow EnrichSingleRow(AggregationGroupRow row, IReadOnlyList<DbtMetric> metrics, bool forceRecompute = false)
    {
        var values = new Dictionary<string, object?>(row.Aggregates, StringComparer.OrdinalIgnoreCase);
        foreach (var metric in metrics)
        {
            if (string.Equals(metric.Type, "ratio", StringComparison.OrdinalIgnoreCase))
            {
                values[metric.Name] = EvaluateRatio(metric, values);
            }
            else if (string.Equals(metric.Type, "derived", StringComparison.OrdinalIgnoreCase))
            {
                values[metric.Name] = EvaluateDerived(metric, values);
            }
            else if (!forceRecompute && !values.ContainsKey(metric.Name) && metric.Measures.Count >= 1 &&
                     values.TryGetValue(metric.Measures[0], out var val))
            {
                values[metric.Name] = val;
            }
        }

        return row with { Aggregates = values };
    }

    internal static object? EvaluateRatio(DbtMetric metric, IReadOnlyDictionary<string, object?> values)
    {
        if (metric.Measures.Count >= 2 &&
            values.TryGetValue(metric.Measures[0], out var numObj) &&
            values.TryGetValue(metric.Measures[1], out var denObj) &&
            numObj is not null && denObj is not null)
        {
            decimal num = DecimalConversions.ToDecimal(numObj);
            decimal den = DecimalConversions.ToDecimal(denObj);
            return den == 0m ? null : Math.Round(num / den, 6);
        }

        return !string.IsNullOrWhiteSpace(metric.TypeParams) ? EvaluateArithmeticExpression(metric.TypeParams, values) : null;
    }

    internal static object? EvaluateDerived(DbtMetric metric, IReadOnlyDictionary<string, object?> values)
    {
        if (string.IsNullOrWhiteSpace(metric.TypeParams))
        {
            return metric.Measures.Count >= 2 &&
                   values.TryGetValue(metric.Measures[0], out var first) &&
                   values.TryGetValue(metric.Measures[1], out var second) &&
                   first is not null && second is not null
                ? DecimalConversions.ToDecimal(first) - DecimalConversions.ToDecimal(second)
                : null;
        }

        return EvaluateArithmeticExpression(metric.TypeParams, values);
    }

    private static string? FindTimeDimensionInGroupBy(IReadOnlyList<string>? groupByDimensions, IReadOnlyList<DbtSemanticModel> involvedModels)
    {
        if (groupByDimensions is not { Count: > 0 }) return null;
        var timeDims = involvedModels
            .SelectMany(m => m.Dimensions)
            .Where(d => string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase))
            .Select(d => d.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var dim in groupByDimensions)
        {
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
                    if (metricWindows[metric.Name] is { } win && currentTime is { } ct)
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
        !key.TryGetValue(timeDim, out var v) || v is null ? string.Empty : v switch
        {
            DateTimeOffset dto => dto.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
            DateTime dt => dt.ToString("O", CultureInfo.InvariantCulture),
            DateOnly d => d.ToString("O", CultureInfo.InvariantCulture),
            _ => Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty
        };

    private static DateTimeOffset? TryParseTimeValue(IReadOnlyDictionary<string, object?> key, string timeDim)
    {
        if (!key.TryGetValue(timeDim, out var v) || v is null) return null;
        if (v is DateTimeOffset dto) return dto;
        if (v is DateTime dt) return new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc));
        if (v is DateOnly d) return new DateTimeOffset(d.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        return DateTimeOffset.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)
            ? parsed
            : null;
    }

    private sealed record CumulativeWindow(int Amount, string Unit);

    private static CumulativeWindow? TryParseCumulativeWindow(DbtMetric metric)
    {
        string? raw = metric.Meta.TryGetValue("window", out var metaWin) && !string.IsNullOrWhiteSpace(metaWin)
            ? metaWin.Trim()
            : metric.TypeParams?.Trim();
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length >= 2 && int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var count) && count > 0)
        {
            var unit = parts[1].TrimEnd('s', 'S').ToLowerInvariant();
            if (unit is "day" or "week" or "month" or "year") return new CumulativeWindow(count, unit);
        }

        return null;
    }

    private static DateTimeOffset SubtractWindow(DateTimeOffset current, CumulativeWindow window) => window.Unit switch
    {
        "day" => current.AddDays(-window.Amount),
        "week" => current.AddDays(-7 * window.Amount),
        "month" => current.AddMonths(-window.Amount),
        "year" => current.AddYears(-window.Amount),
        _ => current
    };

    /// <summary>Safe recursive-descent arithmetic evaluator (<c>+</c>, <c>-</c>, <c>*</c>, <c>/</c>, unary, parens, identifiers).</summary>
    public static decimal? EvaluateArithmeticExpression(string expression, IReadOnlyDictionary<string, object?> values)
    {
        if (string.IsNullOrWhiteSpace(expression)) return null;
        var parser = new ArithmeticParser(expression, values);
        var result = parser.ParseAdditive();
        parser.SkipWhitespace();
        return !parser.IsAtEnd || parser.HasError || !result.HasValue ? null : Math.Round(result.Value, 6);
    }

    private ref struct ArithmeticParser(string text, IReadOnlyDictionary<string, object?> values)
    {
        private readonly string _text = text;
        private readonly IReadOnlyDictionary<string, object?> _values = values;
        private int _pos = 0;

        public bool HasError { get; private set; }
        public readonly bool IsAtEnd => _pos >= _text.Length;

        public void SkipWhitespace() { while (_pos < _text.Length && char.IsWhiteSpace(_text[_pos])) _pos++; }

        public decimal? ParseAdditive()
        {
            var left = ParseMultiplicative();
            while (!HasError)
            {
                SkipWhitespace();
                if (_pos < _text.Length && (_text[_pos] == '+' || _text[_pos] == '-'))
                {
                    char op = _text[_pos++];
                    var right = ParseMultiplicative();
                    left = !left.HasValue || !right.HasValue ? null : op == '+' ? left.Value + right.Value : left.Value - right.Value;
                }
                else break;
            }

            return left;
        }

        private decimal? ParseMultiplicative()
        {
            var left = ParseUnary();
            while (!HasError)
            {
                SkipWhitespace();
                if (_pos < _text.Length && (_text[_pos] == '*' || _text[_pos] == '/'))
                {
                    char op = _text[_pos++];
                    var right = ParseUnary();
                    left = !left.HasValue || !right.HasValue
                        ? null
                        : op == '*' ? left.Value * right.Value : right.Value == 0m ? null : left.Value / right.Value;
                }
                else break;
            }

            return left;
        }

        private decimal? ParseUnary()
        {
            SkipWhitespace();
            if (_pos < _text.Length && _text[_pos] == '+') { _pos++; return ParseUnary(); }
            if (_pos < _text.Length && _text[_pos] == '-') { _pos++; var v = ParseUnary(); return v.HasValue ? -v.Value : null; }
            return ParsePrimary();
        }

        private decimal? ParsePrimary()
        {
            SkipWhitespace();
            if (_pos >= _text.Length) { HasError = true; return null; }
            char c = _text[_pos];
            if (c == '(')
            {
                _pos++;
                var inner = ParseAdditive();
                SkipWhitespace();
                if (_pos >= _text.Length || _text[_pos] != ')') { HasError = true; return null; }
                _pos++;
                return inner;
            }

            if (char.IsAsciiDigit(c) || c == '.')
            {
                int start = _pos;
                while (_pos < _text.Length && (char.IsAsciiDigit(_text[_pos]) || _text[_pos] == '.')) _pos++;
                if (decimal.TryParse(_text.AsSpan(start, _pos - start), NumberStyles.Number, CultureInfo.InvariantCulture, out var num)) return num;
                HasError = true;
                return null;
            }

            if (char.IsLetter(c) || c == '_')
            {
                int start = _pos;
                while (_pos < _text.Length && (char.IsLetterOrDigit(_text[_pos]) || _text[_pos] == '_')) _pos++;
                string ident = _text[start.._pos];
                return _values.TryGetValue(ident, out var obj) && obj is not null ? DecimalConversions.ToDecimal(obj) : null;
            }

            HasError = true;
            return null;
        }
    }
}
