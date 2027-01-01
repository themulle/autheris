namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Autheris.Domain.Model;

/// <summary>
/// The small-group protection every aggregation path applies on top of the minimum group size (#37): the functions that may not be
/// published for a non-group column, and the complementary suppression that keeps a suppressed group from being recovered as the
/// difference between a marginal total and the surviving groups. The single-table service and the semantic backends share it.
/// </summary>
internal static class SmallGroupRule
{
    /// <summary>
    /// True when MIN, MAX and COUNT_DISTINCT of a non-group column are refused: they publish one individual's value (or distinct count) per
    /// group. The merge strategy withholds them from the merged row and the totals instead, so it does not refuse them.
    /// </summary>
    public static bool RefusesExtremes(int minGroupSize, SmallGroupStrategy strategy) =>
        minGroupSize > 1 && strategy != SmallGroupStrategy.MergeIntoOther;

    /// <summary>True for MIN, MAX and COUNT_DISTINCT.</summary>
    public static bool IsRestrictedExtreme(AggregateFunction function) =>
        function is AggregateFunction.Min or AggregateFunction.Max or AggregateFunction.CountDistinct;

    /// <summary>
    /// True when grouping by a time bucket publishes less than the value of the column. Such a column does not count as a group column in the
    /// rules for extreme values and negated filters. A day (or hour) bucket of a date-only column is the value itself.
    /// </summary>
    public static bool HidesValue(TimeBucketInterval interval, string? dataType) =>
        interval > TimeBucketInterval.Day || !ColumnValueKinds.IsDateOnly(dataType);

    /// <summary>The group columns whose exact value every group publishes.</summary>
    public static IReadOnlyList<string> FullyPublished(IReadOnlyList<string> groupByColumns, IReadOnlyList<TimeBucketSpecification>? buckets, TableMetadata metadata) =>
        buckets is not { Count: > 0 }
            ? groupByColumns
            : groupByColumns
                .Where(c => !buckets.Any(b => string.Equals(b.Column, c, StringComparison.OrdinalIgnoreCase) && HidesValue(b.Interval, metadata.GetColumn(c)?.DataType)))
                .ToList();

    /// <summary>
    /// After groups below the minimum were set aside in <paramref name="small"/>: suppresses one more surviving group (the smallest), or all of
    /// them when at most one survives, so the suppressed groups cannot be isolated by subtraction. Among groups of the same size the values of
    /// the group key decide, never the order of the rows: the same groups are withheld whatever order or limit a request asks for. No-op
    /// without small groups.
    /// </summary>
    public static void ApplyComplementarySuppression<T>(List<T> surviving, List<T> small, Func<T, long> count, Func<T, IReadOnlyDictionary<string, object?>> key)
    {
        ArgumentNullException.ThrowIfNull(surviving);
        ArgumentNullException.ThrowIfNull(small);
        ArgumentNullException.ThrowIfNull(count);
        ArgumentNullException.ThrowIfNull(key);
        if (small.Count == 0)
        {
            return;
        }

        if (surviving.Count > 1)
        {
            var complementary = surviving.OrderBy(count).ThenBy(g => CanonicalKey(key(g)), StringComparer.Ordinal).First();
            surviving.Remove(complementary);
            small.Add(complementary);
        }
        else
        {
            small.AddRange(surviving);
            surviving.Clear();
        }
    }

    /// <summary>
    /// The values of a group key in an order of their own, so neither the order of the dimensions nor their names in a request matter first. The
    /// statement of a metric view ranks its groups by the same text (<c>SmallGroupSuppressor</c>): keep both alike.
    /// </summary>
    private static string CanonicalKey(IReadOnlyDictionary<string, object?> key)
    {
        var values = key.Select(static kv => (kv.Key, Value: TextOf(kv.Value) is { } text ? "1" + Convert.ToHexString(Encoding.UTF8.GetBytes(text)) : "0")).ToList();
        return string.Join('.', values.Select(static v => v.Value).Order(StringComparer.Ordinal))
            + "." + string.Join('.', values.OrderBy(static v => v.Key, StringComparer.OrdinalIgnoreCase).Select(static v => v.Value));
    }

    /// <summary>The text a value has in the source.</summary>
    private static string? TextOf(object? value) => value switch
    {
        null or DBNull => null,
        bool b => b ? "true" : "false",
        DateTime t => t.ToString("yyyy-MM-dd HH:mm:ss.FFFFFFF", CultureInfo.InvariantCulture),
        DateOnly d => d.ToString("O", CultureInfo.InvariantCulture),
        DateTimeOffset t => t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.FFFFFFF", CultureInfo.InvariantCulture),
        var v => Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty
    };
}
