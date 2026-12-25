namespace Autheris.Application.Usage;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>In-memory hot-path quota evaluator backed by periodic repository refreshes and live aggregator counters.</summary>
public sealed class UsageQuotaService : IUsageQuotaService
{
    private const int UnavailableRetryAfterSeconds = 30;

    /// <summary>
    /// Yesterday and today are read with every refresh: usage is flushed late only around midnight. The earlier days of the month change rarely (an
    /// erased user, a cost that arrives late), so they are read again only at this interval.
    /// </summary>
    internal static readonly TimeSpan EarlierDaysInterval = TimeSpan.FromMinutes(15);

    private readonly IUsageRepository _repository;
    private readonly IUsageAggregator _aggregator;
    private readonly UsageAccountingOptions _options;
    private readonly byte[]? _hmacKey;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<UsageQuotaService> _logger;
    private Totals? _totals;
    private EarlierDays? _earlier;

    public UsageQuotaService(
        IUsageRepository repository,
        IUsageAggregator aggregator,
        IOptions<UsageAccountingOptions> options,
        byte[]? hmacKey = null,
        TimeProvider? timeProvider = null,
        ILogger<UsageQuotaService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(aggregator);
        ArgumentNullException.ThrowIfNull(options);

        _repository = repository;
        _aggregator = aggregator;
        _options = options.Value;
        _hmacKey = hmacKey;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<UsageQuotaService>.Instance;
    }

    public UsageQuotaDecision Evaluate(UsageIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);

        var quotas = _options.Quotas;
        if (quotas is null || quotas.Count == 0)
        {
            return UsageQuotaDecision.AllowDecision;
        }

        var userKey = UsageAttribution.ComputeUserKey(identity.UserSid, _options.PseudonymizeUsers, _hmacKey);
        var normalizedGroups = UsageAttribution.NormalizeAndFilterGroups(
            identity.GroupSids,
            _options.ExcludedGroupSidPrefixes,
            _options.IncludedGroupSidPrefixes);
        var billingGroup = UsageAttribution.ResolveBillingGroup(normalizedGroups, _options.BillingGroups);

        var applicable = CollectApplicableQuotas(quotas, identity.UserSid, normalizedGroups, billingGroup);
        if (applicable.Count == 0)
        {
            return UsageQuotaDecision.AllowDecision;
        }

        var now = _timeProvider.GetUtcNow();
        var staleness = TimeSpan.FromSeconds(
            _options.QuotaStalenessSeconds > 0 ? _options.QuotaStalenessSeconds : UsageAccountingOptions.DefaultQuotaStalenessSeconds);

        if (Volatile.Read(ref _totals) is not { } stored || now - stored.RefreshedAtUtc > staleness)
        {
            return new UsageQuotaDecision(UsageQuotaDecisionKind.Unavailable, RetryAfterSeconds: UnavailableRetryAfterSeconds);
        }

        var todayUtc = DateOnly.FromDateTime(now.UtcDateTime);
        var monthStartUtc = new DateOnly(todayUtc.Year, todayUtc.Month, 1);

        var unflushedRows = new List<UsageQuotaSeriesEntry>();
        var unflushedGroupSets = new Dictionary<string, IReadOnlyList<Sid>>(StringComparer.Ordinal);
        _aggregator.CollectQuotaUsage(monthStartUtc, todayUtc, unflushedRows, unflushedGroupSets);
        var callerTargets = new HashSet<Sid>(normalizedGroups) { new(userKey), new(billingGroup), UsageQuotaTotals.GlobalTarget };
        var unflushed = new UsageQuotaTotals(applicable.Select(UsageQuotaMeasure.Of), callerTargets);
        unflushed.Add(
            unflushedRows,
            id => unflushedGroupSets.TryGetValue(id, out var groups) || stored.GroupSets.TryGetValue(id, out groups) ? groups : null,
            stored.Tariffs,
            monthStartUtc,
            todayUtc,
            todayUtc);

        decimal Used(UsageQuotaMeasure measure, Sid target) => stored.Get(measure, target, todayUtc) + unflushed.Get(measure, target);

        return EvaluateApplicableQuotas(userKey, normalizedGroups, billingGroup, applicable, Used, now, todayUtc, monthStartUtc);
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        var quotas = _options.Quotas;
        if (quotas is null || quotas.Count == 0)
        {
            return;
        }

        var now = _timeProvider.GetUtcNow();
        var todayUtc = DateOnly.FromDateTime(now.UtcDateTime);
        var monthStartUtc = new DateOnly(todayUtc.Year, todayUtc.Month, 1);
        try
        {
            var measures = quotas.Where(static q => q is not null).Select(UsageQuotaMeasure.Of).Distinct().ToArray();
            var windowStart = Array.Exists(measures, static m => m.Period == UsageQuotaPeriod.Month) ? monthStartUtc : todayUtc;
            var yesterday = todayUtc.AddDays(-1);
            var recentStart = yesterday > windowStart ? yesterday : windowStart;
            var recent = await _repository.GetQuotaSnapshotAsync(recentStart, todayUtc, ct).ConfigureAwait(false);
            _earlier = recentStart > windowStart
                ? await GetEarlierDaysAsync(measures, windowStart, recentStart.AddDays(-1), recent.Tariffs, now, ct).ConfigureAwait(false)
                : null;

            var sums = new UsageQuotaTotals(measures);
            sums.Add(recent.Series, id => recent.GroupSets.GetValueOrDefault(id), recent.Tariffs, recentStart, todayUtc, todayUtc);
            Volatile.Write(ref _totals, new Totals(sums, _earlier, recent.GroupSets, recent.Tariffs, todayUtc, _timeProvider.GetUtcNow()));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Usage quota snapshot refresh failed; keeping the existing cached snapshot.");
        }
    }

    /// <summary>The sums of the days before yesterday: the kept ones while they cover the same days, are not too old and no tariff changed.</summary>
    private async Task<EarlierDays> GetEarlierDaysAsync(
        UsageQuotaMeasure[] measures, DateOnly fromUtc, DateOnly toUtc, IReadOnlyList<UsageTariffVersion> currentTariffs, DateTimeOffset now, CancellationToken ct)
    {
        if (_earlier is { } kept && kept.FromUtc == fromUtc && kept.ToUtc == toUtc && now - kept.ReadAtUtc < EarlierDaysInterval
            && kept.CurrentTariffs.SequenceEqual(currentTariffs))
        {
            return kept;
        }

        var rows = await _repository.GetQuotaSnapshotAsync(fromUtc, toUtc, ct).ConfigureAwait(false);
        var sums = new UsageQuotaTotals(measures.Where(static m => m.Period == UsageQuotaPeriod.Month));
        sums.Add(rows.Series, id => rows.GroupSets.GetValueOrDefault(id), rows.Tariffs, fromUtc, toUtc, toUtc);
        return new EarlierDays(sums, fromUtc, toUtc, rows.Tariffs, currentTariffs, now);
    }

    private static List<UsageQuota> CollectApplicableQuotas(
        List<UsageQuota> quotas,
        Sid userSid,
        IReadOnlyList<Sid> filteredGroups,
        string billingGroup)
    {
        var applicable = new List<UsageQuota>();
        foreach (var quota in quotas)
        {
            if (quota is null)
            {
                continue;
            }

            if (MatchesSubject(quota, userSid, filteredGroups, billingGroup))
            {
                applicable.Add(quota);
            }
        }

        return applicable;
    }

    private static bool MatchesSubject(
        UsageQuota quota,
        Sid userSid,
        IReadOnlyList<Sid> filteredGroups,
        string billingGroup) =>
        quota.Scope switch
        {
            UsageQuotaScope.User =>
                string.Equals(quota.Subject, "*", StringComparison.Ordinal)
                || (!string.IsNullOrEmpty(quota.Subject) && userSid.Equals(new Sid(quota.Subject))),
            UsageQuotaScope.Group =>
                string.Equals(quota.Subject, "*", StringComparison.Ordinal)
                    ? filteredGroups.Count > 0
                    : ContainsSid(filteredGroups, quota.Subject),
            UsageQuotaScope.BillingGroup =>
                !string.IsNullOrEmpty(billingGroup)
                && !string.Equals(billingGroup, UsageAttribution.UnassignedBillingGroup, StringComparison.Ordinal)
                && (string.Equals(quota.Subject, "*", StringComparison.Ordinal)
                    || (!string.IsNullOrEmpty(quota.Subject) && new Sid(billingGroup).Equals(new Sid(quota.Subject)))),
            UsageQuotaScope.Global => true,
            _ => false
        };

    private static UsageQuotaDecision EvaluateApplicableQuotas(
        string callerUserKey,
        IReadOnlyList<Sid> callerGroups,
        string callerBillingGroup,
        List<UsageQuota> applicable,
        Func<UsageQuotaMeasure, Sid, decimal> usedOf,
        DateTimeOffset now,
        DateOnly todayUtc,
        DateOnly monthStartUtc)
    {
        UsageQuota? violated = null;
        decimal violatedRatio = -1m;
        List<UsageQuotaWarning>? warnings = null;

        foreach (var quota in applicable)
        {
            decimal used = ComputeUsageForQuota(quota, callerUserKey, callerGroups, callerBillingGroup, usedOf);

            if (used >= quota.Limit)
            {
                decimal ratio = quota.Limit > 0m ? used / quota.Limit : decimal.MaxValue;
                if (violated is null
                    || quota.Limit < violated.Limit
                    || (quota.Limit == violated.Limit && ratio > violatedRatio))
                {
                    violated = quota;
                    violatedRatio = ratio;
                }
            }
            else if (violated is null && used >= quota.Limit * DecimalConversions.FromDouble(quota.SoftLimitRatio))
            {
                warnings ??= [];
                var warning = new UsageQuotaWarning(quota.Scope, quota.Metric);
                if (!warnings.Contains(warning))
                {
                    warnings.Add(warning);
                }
            }
        }

        if (violated is not null)
        {
            int retryAfter = ComputeRetryAfterSeconds(violated.Period, now, todayUtc, monthStartUtc);
            return new UsageQuotaDecision(
                UsageQuotaDecisionKind.Exceeded,
                violated.Scope,
                violated.Metric,
                violated.Period,
                violated.Limit,
                retryAfter);
        }

        if (warnings is { Count: > 0 })
        {
            return new UsageQuotaDecision(UsageQuotaDecisionKind.AllowWithWarning, Warnings: warnings);
        }

        return UsageQuotaDecision.AllowDecision;
    }

    /// <summary>The usage of the caller's target; a quota for every group (<c>*</c>) counts the group of the caller with the highest usage.</summary>
    private static decimal ComputeUsageForQuota(
        UsageQuota quota, string callerUserKey, IReadOnlyList<Sid> callerGroups, string callerBillingGroup, Func<UsageQuotaMeasure, Sid, decimal> usedOf)
    {
        var measure = UsageQuotaMeasure.Of(quota);
        var total = quota.Scope switch
        {
            UsageQuotaScope.User => usedOf(measure, new Sid(callerUserKey)),
            UsageQuotaScope.BillingGroup => usedOf(measure, new Sid(callerBillingGroup)),
            UsageQuotaScope.Group when string.Equals(quota.Subject, "*", StringComparison.Ordinal) => callerGroups.Max(g => usedOf(measure, g)),
            UsageQuotaScope.Group => usedOf(measure, new Sid(quota.Subject)),
            _ => usedOf(measure, UsageQuotaTotals.GlobalTarget)
        };
        return quota.Metric == UsageQuotaMetric.CostUnits ? UsageTariffCalculator.RoundCost(total) : total;
    }

    private static int ComputeRetryAfterSeconds(
        UsageQuotaPeriod period,
        DateTimeOffset now,
        DateOnly todayUtc,
        DateOnly monthStartUtc)
    {
        var resetDate = period == UsageQuotaPeriod.Day
            ? todayUtc.AddDays(1)
            : monthStartUtc.AddMonths(1);
        var resetUtc = new DateTimeOffset(resetDate.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var remainingSeconds = (int)Math.Ceiling((resetUtc - now).TotalSeconds);
        return Math.Max(1, remainingSeconds);
    }

    private static bool ContainsSid(IReadOnlyList<Sid> sids, string target)
    {
        if (string.IsNullOrEmpty(target))
        {
            return false;
        }

        var targetSid = new Sid(target);
        foreach (var sid in sids)
        {
            if (sid.Equals(targetSid))
            {
                return true;
            }
        }

        return false;
    }

    private sealed record EarlierDays(
        UsageQuotaTotals Sums, DateOnly FromUtc, DateOnly ToUtc, IReadOnlyList<UsageTariffVersion> Tariffs, IReadOnlyList<UsageTariffVersion> CurrentTariffs, DateTimeOffset ReadAtUtc);

    /// <summary>The stored usage as of one refresh. After midnight the day sums, and after the end of the month all sums, no longer count.</summary>
    private sealed record Totals(
        UsageQuotaTotals Recent,
        EarlierDays? Earlier,
        IReadOnlyDictionary<string, IReadOnlyList<Sid>> GroupSets,
        IReadOnlyList<UsageTariffVersion> RecentTariffs,
        DateOnly TodayUtc,
        DateTimeOffset RefreshedAtUtc)
    {
        public IReadOnlyList<UsageTariffVersion> Tariffs { get; } = Earlier is null ? RecentTariffs : [.. Earlier.Tariffs.Union(RecentTariffs)];

        public decimal Get(UsageQuotaMeasure measure, Sid target, DateOnly todayUtc)
        {
            var current = measure.Period == UsageQuotaPeriod.Day ? TodayUtc == todayUtc : (TodayUtc.Year, TodayUtc.Month) == (todayUtc.Year, todayUtc.Month);
            return current ? Recent.Get(measure, target) + (Earlier?.Sums.Get(measure, target) ?? 0m) : 0m;
        }
    }
}
