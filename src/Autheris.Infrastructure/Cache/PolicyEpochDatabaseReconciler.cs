using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Cache;

/// <summary>
/// Makes the governance database the source of truth for cached policy decisions. Every replica periodically reads the policy epochs
/// committed since its last read and applies the tables whose epoch moved to <see cref="EpochValidationService"/> (local invalidation
/// plus, once per database epoch cluster-wide, a Redis epoch bump). A revocation whose post-commit Redis bump was lost because the
/// writer died is therefore observed by every replica within one interval plus the read time, independent of the writer.
/// While no read succeeded within <see cref="MaxAge"/> the epoch service confirms no cached decision (fail closed).
/// </summary>
public sealed class PolicyEpochDatabaseReconciler : BackgroundService
{
    /// <summary>The first read after a start covers this window, so a bump lost shortly before a restart of every replica is applied.</summary>
    internal static readonly TimeSpan StartupLookback = TimeSpan.FromDays(1);

    /// <summary>Each read overlaps the previous one by this much (clock skew between replicas, transactions committed after their timestamp).</summary>
    internal static readonly TimeSpan ReadOverlap = TimeSpan.FromMinutes(5);

    private readonly EpochValidationService _epochs;
    private readonly Func<IPolicyEpochRepository?> _repository;
    private readonly TimeProvider _time;
    private readonly ILogger<PolicyEpochDatabaseReconciler>? _logger;
    private DateTimeOffset? _lastReadAt;

    public PolicyEpochDatabaseReconciler(
        EpochValidationService epochs,
        Func<IPolicyEpochRepository?> repository,
        IOptions<GatewayOptions> options,
        TimeProvider? timeProvider = null,
        ILogger<PolicyEpochDatabaseReconciler>? logger = null)
    {
        _epochs = epochs ?? throw new ArgumentNullException(nameof(epochs));
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        ArgumentNullException.ThrowIfNull(options);
        var seconds = options.Value?.Caching?.EpochValidation?.DatabaseReconcileSeconds ?? 10;
        ArgumentOutOfRangeException.ThrowIfLessThan(seconds, 1);
        Interval = TimeSpan.FromSeconds(seconds);
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger;
    }

    /// <summary>The read interval.</summary>
    public TimeSpan Interval { get; }

    /// <summary>The age after which a replica without a successful read stops confirming cached decisions.</summary>
    public TimeSpan MaxAge => Interval * 3;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        _epochs.EnableDatabaseReconciliation(MaxAge);
        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await ReconcileOnceAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await Task.Delay(Interval, _time, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>One read and apply; false when it failed (the freshness guard then keeps aging).</summary>
    internal async Task<bool> ReconcileOnceAsync(CancellationToken ct)
    {
        var readAt = _time.GetUtcNow();
        var since = (_lastReadAt ?? readAt - StartupLookback) - ReadOverlap;
        try
        {
            var repository = _repository();
            if (repository is not null)
            {
                var stamps = await repository.GetTableEpochsUpdatedSinceAsync(since, ct).ConfigureAwait(false);
                var invalidated = await _epochs.ApplyDatabaseEpochsAsync(stamps, ct).ConfigureAwait(false);
                if (invalidated > 0 && _lastReadAt is not null)
                {
                    _logger?.LogDebug("Applied {Count} committed policy epoch change(s) from the governance database.", invalidated);
                }
            }

            _epochs.RecordDatabaseReconcile(readAt);
            _lastReadAt = readAt;
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Reading the committed policy epochs from the governance database failed; cached decisions are no longer confirmed once the last successful read is older than {MaxAge}.", MaxAge);
            return false;
        }
    }
}
