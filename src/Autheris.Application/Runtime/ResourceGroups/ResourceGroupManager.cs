namespace Autheris.Application.Runtime.ResourceGroups;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class ResourceGroupManager : IResourceGroupManager, IDisposable
{
    private readonly ILogger<ResourceGroupManager> _logger;
    private readonly Dictionary<ResourceGroupTier, TierState> _tiers;
    private bool _disposed;

    public ResourceGroupManager(IOptions<GatewayOptions> options, ILogger<ResourceGroupManager> logger)
    {
        _logger = logger;
        var rgOpts = options.Value.ResourceGroups ?? new ResourceGroupsOptions();

        _tiers = new Dictionary<ResourceGroupTier, TierState>
        {
            [ResourceGroupTier.Interactive] = new TierState(
                ResourceGroupTier.Interactive,
                rgOpts.Interactive.MaxConcurrency,
                rgOpts.Interactive.MaxQueueDepth,
                TimeSpan.FromSeconds(rgOpts.Interactive.TimeoutSeconds)),
            [ResourceGroupTier.AutonomousAgents] = new TierState(
                ResourceGroupTier.AutonomousAgents,
                rgOpts.AutonomousAgents.MaxConcurrency,
                rgOpts.AutonomousAgents.MaxQueueDepth,
                TimeSpan.FromSeconds(rgOpts.AutonomousAgents.TimeoutSeconds)),
            [ResourceGroupTier.BulkAnalytics] = new TierState(
                ResourceGroupTier.BulkAnalytics,
                rgOpts.BulkAnalytics.MaxConcurrency,
                rgOpts.BulkAnalytics.MaxQueueDepth,
                TimeSpan.FromSeconds(rgOpts.BulkAnalytics.TimeoutSeconds))
        };
    }

    public async ValueTask<ResourceGroupLeaseResult> TryAcquireLeaseAsync(
        ResourceGroupTier tier,
        CancellationToken cancellationToken = default)
    {
        if (!_tiers.TryGetValue(tier, out var state))
        {
            state = _tiers[ResourceGroupTier.Interactive];
        }

        return await state.TryAcquireAsync(_logger, cancellationToken).ConfigureAwait(false);
    }

    public ResourceGroupMetrics GetMetrics()
    {
        var list = new List<ResourceGroupTierMetrics>(_tiers.Count);
        foreach (var kvp in _tiers)
        {
            list.Add(kvp.Value.GetMetrics());
        }

        return new ResourceGroupMetrics(DateTimeOffset.UtcNow, list);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var state in _tiers.Values)
        {
            state.Dispose();
        }
    }

    private sealed class EmptyLease : IAsyncDisposable
    {
        public static readonly EmptyLease Instance = new();
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class TierState : IDisposable
    {
        public readonly ResourceGroupTier Tier;
        public readonly int MaxConcurrency;
        public readonly int MaxQueueDepth;
        public readonly TimeSpan Timeout;
        private readonly SemaphoreSlim _semaphore;

        private int _queuedRequests;
        private long _totalAcquired;
        private long _totalRejectedQueueFull;
        private long _totalRejectedTimeout;

        public TierState(
            ResourceGroupTier tier,
            int maxConcurrency,
            int maxQueueDepth,
            TimeSpan timeout)
        {
            Tier = tier;
            MaxConcurrency = Math.Max(1, maxConcurrency);
            MaxQueueDepth = Math.Max(0, maxQueueDepth);
            Timeout = timeout > TimeSpan.Zero ? timeout : TimeSpan.FromSeconds(5);
            _semaphore = new SemaphoreSlim(MaxConcurrency, MaxConcurrency);
        }

        public async ValueTask<ResourceGroupLeaseResult> TryAcquireAsync(
            ILogger logger,
            CancellationToken ct)
        {
            // Fast path only if no requests are queued (avoid barging).
            if (Volatile.Read(ref _queuedRequests) == 0 && _semaphore.Wait(0, CancellationToken.None))
            {
                return Acquired();
            }

            int currentQueue = Interlocked.Increment(ref _queuedRequests);
            if (currentQueue > MaxQueueDepth)
            {
                Interlocked.Decrement(ref _queuedRequests);
                Interlocked.Increment(ref _totalRejectedQueueFull);
                logger.LogWarning(
                    "Resource group {Tier} rejected request: queue full ({CurrentQueue}/{MaxQueue})",
                    Tier, currentQueue - 1, MaxQueueDepth);
                return ResourceGroupLeaseResult.QueueFull(Tier);
            }

            try
            {
                if (!await _semaphore.WaitAsync(Timeout, ct).ConfigureAwait(false))
                {
                    Interlocked.Increment(ref _totalRejectedTimeout);
                    logger.LogWarning(
                        "Resource group {Tier} request timed out after {TimeoutMs}ms",
                        Tier, Timeout.TotalMilliseconds);
                    return ResourceGroupLeaseResult.TimedOut(Tier);
                }

                return Acquired();
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _totalRejectedTimeout);
                throw;
            }
            finally
            {
                Interlocked.Decrement(ref _queuedRequests);
            }
        }

        public ResourceGroupTierMetrics GetMetrics()
        {
            int active = Math.Clamp(MaxConcurrency - _semaphore.CurrentCount, 0, MaxConcurrency);
            return new ResourceGroupTierMetrics(
                Tier,
                ActiveConcurrency: active,
                MaxConcurrency: MaxConcurrency,
                QueuedRequests: Math.Max(0, Volatile.Read(ref _queuedRequests)),
                MaxQueueDepth: MaxQueueDepth,
                TotalAcquired: Volatile.Read(ref _totalAcquired),
                TotalRejectedQueueFull: Volatile.Read(ref _totalRejectedQueueFull),
                TotalRejectedTimeout: Volatile.Read(ref _totalRejectedTimeout)
            );
        }

        public void Release()
        {
            try
            {
                _semaphore.Release();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public void Dispose()
        {
            _semaphore.Dispose();
        }

        private ResourceGroupLeaseResult Acquired()
        {
            Interlocked.Increment(ref _totalAcquired);
            return ResourceGroupLeaseResult.Acquired(Tier, new LeaseScope(this));
        }
    }

    private sealed class LeaseScope : IAsyncDisposable
    {
        private TierState? _owner;

        public LeaseScope(TierState owner)
        {
            _owner = owner;
        }

        public ValueTask DisposeAsync()
        {
            var owner = Interlocked.Exchange(ref _owner, null);
            owner?.Release();
            return ValueTask.CompletedTask;
        }
    }
}
