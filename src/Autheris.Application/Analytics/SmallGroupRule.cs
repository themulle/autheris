namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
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
    /// After groups below the minimum were set aside in <paramref name="small"/>: suppresses one more surviving group (the smallest), or all of
    /// them when at most one survives, so the suppressed groups cannot be isolated by subtraction. No-op without small groups.
    /// </summary>
    public static void ApplyComplementarySuppression<T>(List<T> surviving, List<T> small, Func<T, long> count)
    {
        ArgumentNullException.ThrowIfNull(surviving);
        ArgumentNullException.ThrowIfNull(small);
        ArgumentNullException.ThrowIfNull(count);
        if (small.Count == 0)
        {
            return;
        }

        if (surviving.Count > 1)
        {
            var complementary = surviving.OrderBy(count).First();
            surviving.Remove(complementary);
            small.Add(complementary);
        }
        else
        {
            small.AddRange(surviving);
            surviving.Clear();
        }
    }
}
