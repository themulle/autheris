namespace Autheris.Application.Governance.Grants;

using System;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using Autheris.Application.Common;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Runtime.Hosting;
using Autheris.Domain.Common;
using Autheris.Application.State;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Periodic background sweep (default every 5 minutes, fenced distributed lease guarded) that sends staged
/// grant expiry reminders (<c>ReminderDays</c>, each stage at most once), writes immutable EXPIRED ledger entries once grants pass <c>valid_until</c>,
/// and expires stale undecided consent requests past <c>request_timeout_days</c>. The reminder and timeout parts read keyset pages,
/// at most <see cref="MaxPagesPerSweep"/> per sweep, and resume after the last row read, so every row is reached within a bounded
/// number of sweeps however many rows are not due yet.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.Leased, "Runs periodic grant expiry and reminder sweeps under a fenced distributed lease.")]
public sealed class GrantExpiryHostedService : BackgroundService
{
    public const string ScanLockKey = "governance:grant-expiry:scan";
    private static readonly TimeSpan DefaultScanInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LockTtl = TimeSpan.FromMinutes(4);

    private readonly IGrantExpiryStore _store;
    private readonly IConsentWorkflowRouter _workflowRouter;
    private readonly IDistributedClusterStateProvider? _clusterState;
    private readonly IAccessPolicySettingsProvider? _policyProvider;
    private readonly ILogger<GrantExpiryHostedService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _scanInterval;
    private GrantExpirySweepCursor? _reminderCursor;
    private GrantExpirySweepCursor? _requestCursor;

    public GrantExpiryHostedService(
        IGrantExpiryStore store,
        IConsentWorkflowRouter workflowRouter,
        ILogger<GrantExpiryHostedService> logger,
        IDistributedClusterStateProvider? clusterState = null,
        TimeProvider? timeProvider = null,
        TimeSpan? scanInterval = null,
        IAccessPolicySettingsProvider? policyProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _workflowRouter = workflowRouter ?? throw new ArgumentNullException(nameof(workflowRouter));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _clusterState = clusterState;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _scanInterval = scanInterval ?? DefaultScanInterval;
        _policyProvider = policyProvider;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_scanInterval, _timeProvider);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunSweepWithLockAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error occurred during periodic grant expiry sweep.");
            }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
                {
                    break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    internal async Task<GrantExpirySweepSummary?> RunSweepWithLockAsync(CancellationToken ct)
    {
        if (_clusterState is null)
        {
            return await RunSweepAsync(ct).ConfigureAwait(false);
        }

        GrantExpirySweepSummary? summary = null;
        var outcome = await ClusterLeaseRunner.TryRunAsync(
            _clusterState,
            ScanLockKey,
            LockTtl,
            async (_, leasedCt) => { summary = await RunSweepAsync(leasedCt).ConfigureAwait(false); },
            ct).ConfigureAwait(false);

        switch (outcome)
        {
            case ClusterLeaseOutcome.Ran:
                return summary;
            case ClusterLeaseOutcome.Busy:
                _logger.LogDebug("Skipping grant expiry sweep; distributed lease '{LeaseKey}' is held by another replica.", ScanLockKey);
                return null;
            case ClusterLeaseOutcome.LeaseLost:
                _logger.LogWarning("Grant expiry sweep aborted; distributed lease '{LeaseKey}' was lost.", ScanLockKey);
                return null;
            case ClusterLeaseOutcome.StateUnavailable:
                _logger.LogWarning("Skipping grant expiry sweep; cluster state store is unavailable for lease '{LeaseKey}'.", ScanLockKey);
                return null;
            default:
                return null;
        }
    }

    public async Task<GrantExpirySweepSummary> RunSweepAsync(CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        var noticesSent = await SendDueRemindersAsync(now, ct).ConfigureAwait(false);

        var grantsExpired = 0;
        var expiredGrants = await _store.GetExpiredGrantsWithoutRecordAsync(now, ct).ConfigureAwait(false);
        foreach (var candidate in expiredGrants)
        {
            if (await _store.RecordGrantExpiryAsync(candidate, now, ct).ConfigureAwait(false))
            {
                grantsExpired++;
            }
        }

        var requestsTimedOut = await ExpireTimedOutRequestsAsync(now, ct).ConfigureAwait(false);
        return new GrantExpirySweepSummary(noticesSent, grantsExpired, requestsTimedOut);
    }

    /// <summary>Rows per sweep page.</summary>
    internal const int SweepPageSize = IGrantExpiryStore.DefaultPageSize;

    /// <summary>Upper bound for the pages one sweep reads per part; the next sweep resumes where this one stopped.</summary>
    internal const int MaxPagesPerSweep = 20;

    /// <summary>Smallest effective request timeout in days; a route timeout below it is raised to it.</summary>
    internal const int MinRequestTimeoutDays = 1;

    /// <summary>
    /// True when an undecided request has passed its route timeout. The sweep and the decision path share this predicate, so a
    /// request the sweep would expire is never decidable, also before the sweep reaches it.
    /// </summary>
    public static bool IsRequestTimedOut(DateTimeOffset now, DateTimeOffset requestedAt, int routeTimeoutDays) =>
        now >= requestedAt.AddDays(Math.Max(MinRequestTimeoutDays, routeTimeoutDays));

    private async Task<int> SendDueRemindersAsync(DateTimeOffset now, CancellationToken ct)
    {
        var sent = 0;
        IReadOnlyList<int>? reminderCache = null;
        var cursor = _reminderCursor;
        for (var page = 0; page < MaxPagesPerSweep; page++)
        {
            var candidates = await _store.GetGrantsWithPendingReminderAsync(
                now, now.AddDays(MaxReminderDays), MaxReminderStages, cursor, SweepPageSize, ct).ConfigureAwait(false);
            foreach (var candidate in candidates)
            {
                if (candidate.Consent.ValidTo <= now)
                {
                    continue;
                }

                var reminderDays = reminderCache ??= await ResolveReminderDaysAsync(ct).ConfigureAwait(false);

                var stage = NextReminderStage(now, candidate.Consent.ValidTo, candidate.Consent.ExpiryNoticeStage, reminderDays);
                if (stage > 0 && await _store.MarkReminderStageSentAsync(candidate, stage, now, ct).ConfigureAwait(false))
                {
                    sent++;
                }
            }

            // A short page ends the pass (the next sweep starts from the beginning); a full page continues after its last row.
            cursor = candidates.Count < SweepPageSize
                ? null
                : new GrantExpirySweepCursor(candidates[^1].Consent.ValidTo, candidates[^1].Consent.Id.ToString("D"));
            if (cursor is null)
            {
                break;
            }
        }

        _reminderCursor = cursor;
        return sent;
    }

    private async Task<int> ExpireTimedOutRequestsAsync(DateTimeOffset now, CancellationToken ct)
    {
        var expired = 0;
        var timeoutCache = new Dictionary<TableIdentifier, int>();
        var cursor = _requestCursor;
        for (var page = 0; page < MaxPagesPerSweep; page++)
        {
            var requests = await _store.GetOpenPendingRequestsAsync(
                now.AddDays(-MinRequestTimeoutDays), cursor, SweepPageSize, ct).ConfigureAwait(false);
            foreach (var request in requests)
            {
                try
                {
                    if (await ExpireIfTimedOutAsync(request, timeoutCache, now, ct).ConfigureAwait(false))
                    {
                        expired++;
                    }
                }
                catch (Exception ex) when (!ct.IsCancellationRequested && !GovernanceStoreFailure.IsMarked(ex))
                {
                    // One request that cannot be handled (also one whose own call timed out) never keeps the requests behind it open; a host
                    // that stops and an unavailable store end the sweep.
                    _logger.LogWarning(ex, "The timeout of permission request {RequestId} could not be evaluated; the sweep continues.", request.Id);
                }
            }

            cursor = requests.Count < SweepPageSize
                ? null
                : new GrantExpirySweepCursor(requests[^1].RequestedAt, requests[^1].Id.ToString("D"));
            _requestCursor = cursor;
            if (cursor is null)
            {
                break;
            }
        }

        return expired;
    }

    private async Task<bool> ExpireIfTimedOutAsync(
        ConsentRequest request, Dictionary<TableIdentifier, int> timeoutCache, DateTimeOffset now, CancellationToken ct)
    {
        if (!timeoutCache.TryGetValue(request.TableIdentifier, out var timeoutDays))
        {
            var resolution = await _workflowRouter.ResolveForTableAsync(request.TableIdentifier, ct).ConfigureAwait(false);
            timeoutDays = resolution.RequestTimeoutDays;
            timeoutCache[request.TableIdentifier] = timeoutDays;
        }

        return IsRequestTimedOut(now, request.RequestedAt, timeoutDays)
            && await _store.ExpirePendingRequestAsync(request, now, ct).ConfigureAwait(false);
    }

    /// <summary>Upper bound for a reminder lead time in days.</summary>
    internal const int MaxReminderDays = 365;

    /// <summary>Upper bound for the number of reminder stages per grant.</summary>
    internal const int MaxReminderStages = 10;

    private static readonly int[] DefaultReminderDays = [30, 7];

    private async Task<IReadOnlyList<int>> ResolveReminderDaysAsync(CancellationToken ct)
    {
        if (_policyProvider is null)
        {
            return DefaultReminderDays;
        }

        try
        {
            var policy = await _policyProvider.GetEffectiveAsync(ct).ConfigureAwait(false);
            return policy.ReminderDays;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // An unreadable policy never suppresses reminders; fall back to the deployment default.
            _logger.LogWarning(ex, "Reminder policy for tenant could not be read; using defaults.");
            return DefaultReminderDays;
        }
    }

    /// <summary>
    /// Returns the reminder stage to send now, or 0 when none is due. Stages are the distinct reminder lead times in
    /// descending order (stage 1 is the earliest reminder). When several stages are overdue only the most imminent one is
    /// returned, so a late sweep never sends a burst of stale reminders. A stage is sent at most once.
    /// </summary>
    internal static int NextReminderStage(
        DateTimeOffset now,
        DateTimeOffset validTo,
        int sentStage,
        IReadOnlyList<int> reminderDays)
    {
        if (now >= validTo || reminderDays is null || reminderDays.Count == 0)
        {
            return 0;
        }

        var stages = new List<int>(reminderDays.Count);
        foreach (var d in reminderDays)
        {
            if (d is >= 1 and <= MaxReminderDays && !stages.Contains(d))
            {
                stages.Add(d);
            }
        }

        stages.Sort((a, b) => b.CompareTo(a));
        if (stages.Count > MaxReminderStages)
        {
            stages.RemoveRange(MaxReminderStages, stages.Count - MaxReminderStages);
        }

        var due = 0;
        for (var i = 0; i < stages.Count; i++)
        {
            if (now >= validTo - TimeSpan.FromDays(stages[i]))
            {
                due = i + 1;
            }
        }

        return due > sentStage ? due : 0;
    }
}
