namespace Autheris.Application.Usage;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Options;

/// <summary>What a quota sums up. Quotas that differ only in subject or limit share one measure.</summary>
internal readonly record struct UsageQuotaMeasure(UsageQuotaScope Scope, UsageQuotaPeriod Period, UsageQuotaMetric Metric, string UnitLabel)
{
    public static UsageQuotaMeasure Of(UsageQuota quota) =>
        new(quota.Scope, quota.Period, quota.Metric, quota.Metric == UsageQuotaMetric.CostUnits ? (quota.UnitLabel ?? string.Empty).ToUpperInvariant() : string.Empty);
}

/// <summary>
/// Sums of usage rows per measure and target (user key, group, billing group). The stored rows are summed once when they are read; a request adds
/// the counters that are not flushed yet, restricted to its own targets.
/// </summary>
internal sealed class UsageQuotaTotals(IEnumerable<UsageQuotaMeasure> measures, IReadOnlySet<Sid>? only = null)
{
    /// <summary>The one target of the scope <see cref="UsageQuotaScope.Global"/>.</summary>
    public static readonly Sid GlobalTarget = new("*");

    private readonly Dictionary<UsageQuotaMeasure, Dictionary<Sid, decimal>> _sums = measures.Distinct().ToDictionary(static m => m, static _ => new Dictionary<Sid, decimal>());
    private readonly Dictionary<string, Sid[]> _groupsOfSet = new(StringComparer.Ordinal);

    public decimal Get(UsageQuotaMeasure measure, Sid target) =>
        _sums.TryGetValue(measure, out var sums) && sums.TryGetValue(target, out var sum) ? sum : 0m;

    /// <summary>Adds the rows of the days <paramref name="fromUtc"/> to <paramref name="toUtc"/>; day measures count <paramref name="todayUtc"/> only.</summary>
    public void Add(
        IEnumerable<UsageQuotaSeriesEntry> entries,
        Func<string, IReadOnlyList<Sid>?> groupSet,
        IReadOnlyList<UsageTariffVersion> tariffs,
        DateOnly fromUtc,
        DateOnly toUtc,
        DateOnly todayUtc)
    {
        foreach (var entry in entries)
        {
            if (entry.DayUtc < fromUtc || entry.DayUtc > toUtc)
            {
                continue;
            }

            UsageTariffRowCost? cost = null;
            foreach (var (measure, sums) in _sums)
            {
                if (measure.Period == UsageQuotaPeriod.Day && entry.DayUtc != todayUtc)
                {
                    continue;
                }

                var value = measure.Metric switch
                {
                    UsageQuotaMetric.Requests => entry.Requests,
                    UsageQuotaMetric.Queries => entry.Queries,
                    UsageQuotaMetric.Rows => entry.RowsReturned,
                    UsageQuotaMetric.Bytes => entry.Bytes,
                    UsageQuotaMetric.CostUnits => CostIn(measure.UnitLabel, cost ??= Price(entry, tariffs)),
                    _ => 0m
                };
                if (value == 0m)
                {
                    continue;
                }

                switch (measure.Scope)
                {
                    case UsageQuotaScope.Global:
                        AddTo(sums, GlobalTarget, value);
                        break;
                    case UsageQuotaScope.User:
                        AddTo(sums, new Sid(entry.UserKey), value);
                        break;
                    case UsageQuotaScope.BillingGroup when !string.IsNullOrEmpty(entry.BillingGroup):
                        AddTo(sums, new Sid(entry.BillingGroup), value);
                        break;
                    case UsageQuotaScope.Group:
                        foreach (var group in GroupsOf(entry.GroupSetId, groupSet))
                        {
                            AddTo(sums, group, value);
                        }

                        break;
                }
            }
        }
    }

    private void AddTo(Dictionary<Sid, decimal> sums, Sid target, decimal value)
    {
        if (only is null || only.Contains(target))
        {
            sums[target] = sums.GetValueOrDefault(target) + value;
        }
    }

    // Many rows share a group set, so its members are filtered once.
    private Sid[] GroupsOf(string setId, Func<string, IReadOnlyList<Sid>?> groupSet)
    {
        if (!_groupsOfSet.TryGetValue(setId, out var groups))
        {
            groups = [.. (groupSet(setId) ?? []).Where(g => only is null || only.Contains(g)).Distinct()];
            _groupsOfSet[setId] = groups;
        }

        return groups;
    }

    private static decimal CostIn(string unitLabel, UsageTariffRowCost cost) =>
        string.Equals(cost.UnitLabel, unitLabel, StringComparison.OrdinalIgnoreCase) ? cost.RawCostUnits : 0m;

    private static UsageTariffRowCost Price(UsageQuotaSeriesEntry entry, IReadOnlyList<UsageTariffVersion> tariffs) =>
        UsageTariffCalculator.CalculateRow(
            new UsageTariffRowInput(
                entry.DayUtc,
                entry.DataSource,
                entry.AllowCount > 0,
                entry.Queries,
                entry.RowsReturned,
                entry.Bytes,
                entry.DurationMs,
                entry.AnalysisCost,
                entry.SourceComputeMs,
                entry.SourceComputeMeasured,
                entry.SourceCostMicros),
            tariffs);
}
