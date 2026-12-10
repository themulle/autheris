using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Autheris.Application.Governance.Caching;

/// <summary>
/// Subscribes to <see cref="IGovernanceChangeNotifier"/> so every cluster replica drops stale governance caches
/// upon mutation events, falling back to full invalidation on any handler error. A target that fails even its full invalidation is logged and
/// skipped, so it never leaves the targets after it stale.
/// </summary>
public sealed class GovernanceCacheInvalidationHostedService(
    IGovernanceChangeNotifier notifier,
    IEnumerable<IGovernanceCacheInvalidator> targets,
    ILogger<GovernanceCacheInvalidationHostedService>? logger = null) : IHostedService, IDisposable
{
    private readonly IGovernanceChangeNotifier _notifier = notifier ?? throw new ArgumentNullException(nameof(notifier));
    private readonly IReadOnlyList<IGovernanceCacheInvalidator> _targets = (targets ?? throw new ArgumentNullException(nameof(targets))).ToList();
    private readonly ILogger _logger = logger ?? NullLogger<GovernanceCacheInvalidationHostedService>.Instance;
    private IDisposable? _subscription;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _subscription ??= _notifier.Subscribe(OnChange);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        Dispose();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        _subscription?.Dispose();
        _subscription = null;
    }

    private void OnChange(GovernanceChangeEvent change)
    {
        foreach (var target in _targets)
        {
            try
            {
                if (change.IsFullInvalidation)
                {
                    target.InvalidateAll();
                }
                else
                {
                    target.InvalidateTenant(change.TenantId);
                }
            }
            catch (Exception ex)
            {
                InvalidateAllOrLog(target, ex);
            }
        }
    }

    private void InvalidateAllOrLog(IGovernanceCacheInvalidator target, Exception handlerError)
    {
        try
        {
            target.InvalidateAll();
        }
        catch (Exception ex)
        {
            // Every other target is still invalidated; this one stays stale until its own TTL.
            _logger.LogError(
                "Governance cache target {Target} failed to invalidate ({HandlerError}, then {FallbackError} on full invalidation); its entries expire by TTL.",
                target.GetType().Name,
                handlerError.GetType().Name,
                ex.GetType().Name);
        }
    }
}
