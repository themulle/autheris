using System;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Audit;

/// <summary>
/// Fenced background worker that periodically purges
/// expired audit entries older than configured retention floors, maintaining tamper-evident cryptographic continuity.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.Leased, "Executes cryptographic audit prefix purges under a renewed, fenced distributed lease.")]
public sealed class AuditRetentionPurgeWorker : BackgroundService
{
    public const string LeaseKey = "autheris:lease:audit-retention-purge";

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IDistributedClusterStateProvider _clusterState;
    private readonly IOptionsMonitor<AuditRetentionOptions> _optionsMonitor;
    private readonly IOptionsMonitor<GatewayOptions>? _gatewayOptions;
    private readonly IAuditWriter _auditWriter;
    private readonly IAuditChainAnchorStore _anchorStore;
    private readonly IAuditPurgeKeyProvider? _keyProvider;
    private readonly IAuditAnchorSigner? _externalSigner;
    private readonly ILogger<AuditRetentionPurgeWorker> _logger;
    private readonly TimeProvider _timeProvider;

    public AuditRetentionPurgeWorker(
        IServiceScopeFactory scopeFactory,
        IDistributedClusterStateProvider clusterState,
        IOptionsMonitor<AuditRetentionOptions> optionsMonitor,
        IAuditWriter auditWriter,
        IAuditChainAnchorStore anchorStore,
        ILogger<AuditRetentionPurgeWorker> logger,
        IAuditPurgeKeyProvider? keyProvider = null,
        IAuditAnchorSigner? externalSigner = null,
        TimeProvider? timeProvider = null,
        IOptionsMonitor<GatewayOptions>? gatewayOptions = null)
    {
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _clusterState = clusterState ?? throw new ArgumentNullException(nameof(clusterState));
        _optionsMonitor = optionsMonitor ?? throw new ArgumentNullException(nameof(optionsMonitor));
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _anchorStore = anchorStore ?? throw new ArgumentNullException(nameof(anchorStore));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _keyProvider = keyProvider;
        _externalSigner = externalSigner;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _gatewayOptions = gatewayOptions;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var options = _optionsMonitor.CurrentValue;
            var interval = options.PurgeInterval <= TimeSpan.Zero ? TimeSpan.FromHours(24) : options.PurgeInterval;

            try
            {
                if (options.Enabled)
                {
                    await RunPurgeCycleWithLeaseAsync(options, stoppingToken).ConfigureAwait(false);
                }
                else
                {
                    _logger.LogDebug("Audit retention purge job is disabled; skipping cycle.");
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error occurred during audit retention purge cycle.");
            }

            try
            {
                await Task.Delay(interval, _timeProvider, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    public async Task RunPurgeCycleWithLeaseAsync(AuditRetentionOptions options, CancellationToken stoppingToken)
    {
        var lockTimeout = options.LockTimeout <= TimeSpan.Zero ? TimeSpan.FromMinutes(30) : options.LockTimeout;
        IDistributedLease? lease;
        try
        {
            lease = await _clusterState.TryAcquireLeaseAsync(LeaseKey, lockTimeout, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to acquire distributed lease {LeaseKey} for audit retention purge.", LeaseKey);
            return;
        }

        if (lease == null)
        {
            _logger.LogDebug("Could not acquire lease {LeaseKey}; another instance is executing the purge cycle.", LeaseKey);
            return;
        }

        await using (lease.ConfigureAwait(false))
        {
            using var cycleCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, lease.LeaseLost);
            var ct = cycleCts.Token;

            try
            {
                await ExecutePurgeCycleAsync(options, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (lease.LeaseLost.IsCancellationRequested)
            {
                _logger.LogWarning("Audit retention purge cycle aborted: distributed lease was lost or expired.");
            }
        }
    }

    public async Task ExecutePurgeCycleAsync(AuditRetentionOptions options, CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IAuditLogRepository>();
        var keyProvider = _keyProvider ?? scope.ServiceProvider.GetService<IAuditPurgeKeyProvider>();
        var hmacKey = keyProvider?.GetAuditHmacKey();
        if (hmacKey == null || hmacKey.Length == 0)
        {
            _logger.LogError("Audit HMAC key unavailable; cannot generate cryptographic purge checkpoint.");
            return;
        }

        var now = _timeProvider.GetUtcNow();
        int auditLogRetentionDays = _gatewayOptions?.CurrentValue?.Audit?.AuditLogRetentionDays ?? 0;
        var (effectiveRetentionDays, shorterHorizons) = AnalyzeRetentionFloors(options, auditLogRetentionDays);
        if (shorterHorizons.Count > 0)
        {
            _logger.LogWarning(
                "Audit retention category horizons ({ShorterHorizons}) are lower than the effective linear hash-chain threshold of {EffectiveRetentionDays} days. " +
                "Because the audit log is a single contiguous linear hash chain, prefix purging occurs only at that maximum floor and entries from shorter categories are retained until then.",
                string.Join(", ", shorterHorizons),
                effectiveRetentionDays);
        }

        var thresholdUtc = now - TimeSpan.FromDays(effectiveRetentionDays);

        await ResumeInterruptedPurgeAsync(repo, hmacKey, options, ct).ConfigureAwait(false);

        var plan = await repo.PlanPurgePrefixAsync(thresholdUtc, ct).ConfigureAwait(false);
        if (plan == null || plan.Value.PurgeCount <= 0)
        {
            _logger.LogDebug("No audit entries eligible for retention purge at threshold {ThresholdUtc}.", thresholdUtc);
            return;
        }

        var (maxEligibleSeq, firstSurvivingSeq, survivingPrevHash, totalEligibleCount) = plan.Value;
        var createdAtUtc = _timeProvider.GetUtcNow();

        var unsignedCheckpoint = new AuditPurgeCheckpoint(
            firstSurvivingSeq,
            survivingPrevHash,
            totalEligibleCount,
            thresholdUtc,
            createdAtUtc,
            string.Empty,
            null);

        var signature = AuditChainEngine.ComputePurgeCheckpointSignature(hmacKey, unsignedCheckpoint);
        var checkpoint = unsignedCheckpoint with { Signature = signature };

        if (_externalSigner != null && checkpoint.ExternalSignature == null)
        {
            var payload = AuditChainEngine.BuildPurgeCheckpointPayload(checkpoint);
            var extSig = _externalSigner.Sign(Encoding.UTF8.GetBytes(payload));
            checkpoint = checkpoint with { ExternalSignature = extSig };
        }

        // The repository anchors the checkpoint externally before it stores the row, and does so exactly once (AC-161-04):
        // nothing is deleted until both exist.
        await repo.SavePurgeCheckpointAsync(checkpoint, ct).ConfigureAwait(false);

        var stopwatch = Stopwatch.StartNew();
        var batchSize = options.BatchSize <= 0 ? 5000 : options.BatchSize;
        var totalPurged = await DeletePrefixAsync(repo, maxEligibleSeq, batchSize, options.InterBatchDelay, totalEligibleCount, ct).ConfigureAwait(false);

        stopwatch.Stop();

        await RecordPurgeAsync(totalPurged, firstSurvivingSeq, maxEligibleSeq, thresholdUtc, stopwatch.ElapsedMilliseconds, resumed: false).ConfigureAwait(false);

        _logger.LogInformation(
            "Audit retention purge completed: {PurgedCount} rows purged in {DurationMs}ms (first surviving seq {FirstSeq}).",
            totalPurged, stopwatch.ElapsedMilliseconds, firstSurvivingSeq);
    }

    /// <summary>Writes the Tier A fail-closed audit entry of a purge with the strict zero-payload rule (AC-161-07, AC-161-08).</summary>
    private async Task RecordPurgeAsync(
        long purgedCount, long firstSurvivingSeq, long lastPurgedSeq, DateTimeOffset thresholdUtc, long durationMs, bool resumed)
    {
        var auditEntry = new AuditLogEntry
        {
            EventType = AuditEventTypes.AuditRetentionPurge,
            OccurredAt = _timeProvider.GetUtcNow(),
            Decision = "PURGED",
            ActorSid = new Sid("S-1-5-18"),
            DetailsJson = JsonSerializer.Serialize(new
            {
                purgedCount,
                firstSurvivingSequence = firstSurvivingSeq,
                lastPurgedSequence = lastPurgedSeq,
                thresholdUtc = thresholdUtc.ToString("O"),
                durationMs,
                resumed
            })
        };

        try
        {
            await _auditWriter.RecordRequiredAsync(auditEntry, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to record Tier A self-audit entry for audit retention purge.");
            throw;
        }
    }

    /// <summary>
    /// Deletes the rows below an already signed checkpoint that an earlier cycle could not delete (crash, lost lease, failed batch).
    /// Only rows below a checkpoint whose signature verifies are touched, so this never widens a purge.
    /// </summary>
    private async Task ResumeInterruptedPurgeAsync(IAuditLogRepository repo, byte[] hmacKey, AuditRetentionOptions options, CancellationToken ct)
    {
        var persisted = await repo.GetLatestPurgeCheckpointAsync(ct).ConfigureAwait(false);
        var signed = _anchorStore.LoadPurgeCheckpoint() ?? persisted;
        if (signed == null || signed.FirstSurvivingSequence <= 1 || !AuditChainEngine.VerifyPurgeCheckpointSignature(hmacKey, signed))
        {
            return;
        }

        if (persisted == null || persisted.FirstSurvivingSequence < signed.FirstSurvivingSequence)
        {
            // The earlier cycle ended between the external save and the database row; the database deletes nothing without that row.
            await repo.SavePurgeCheckpointAsync(signed, ct).ConfigureAwait(false);
        }

        var batchSize = options.BatchSize <= 0 ? 5000 : options.BatchSize;
        var stopwatch = Stopwatch.StartNew();
        var resumed = await DeletePrefixAsync(repo, signed.FirstSurvivingSequence - 1, batchSize, options.InterBatchDelay, long.MaxValue, ct).ConfigureAwait(false);
        if (resumed > 0)
        {
            _logger.LogWarning(
                "Resumed an interrupted audit retention purge: {PurgedCount} rows below the signed checkpoint (first surviving seq {FirstSeq}) were deleted.",
                resumed, signed.FirstSurvivingSequence);
            await RecordPurgeAsync(
                resumed, signed.FirstSurvivingSequence, signed.FirstSurvivingSequence - 1, signed.PurgedThroughUtc, stopwatch.ElapsedMilliseconds, resumed: true).ConfigureAwait(false);
        }
    }

    private async Task<long> DeletePrefixAsync(
        IAuditLogRepository repo, long maxSequenceInclusive, int batchSize, TimeSpan interBatchDelay, long limit, CancellationToken ct)
    {
        long totalPurged = 0;
        while (totalPurged < limit && !ct.IsCancellationRequested)
        {
            var deleted = await repo.ExecutePurgeBatchAsync(maxSequenceInclusive, batchSize, ct).ConfigureAwait(false);
            if (deleted <= 0)
            {
                break;
            }

            totalPurged += deleted;
            if (interBatchDelay > TimeSpan.Zero)
            {
                try
                {
                    await Task.Delay(interBatchDelay, _timeProvider, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
            }
        }

        return totalPurged;
    }

    internal static (int EffectiveDays, IReadOnlyList<string> ShorterHorizons) AnalyzeRetentionFloors(
        AuditRetentionOptions options,
        int auditLogRetentionDays = 0)
    {
        ArgumentNullException.ThrowIfNull(options);

        var effectiveDays = Math.Max(
            options.RetentionDays,
            Math.Max(options.SecurityDays,
            Math.Max(options.DataAccessDays,
            Math.Max(options.OperationsDays,
            Math.Max(options.AggregatedDays, auditLogRetentionDays)))));

        var shorter = new List<string>();
        if (options.RetentionDays < effectiveDays) shorter.Add($"RetentionDays={options.RetentionDays}d");
        if (options.SecurityDays < effectiveDays) shorter.Add($"SecurityDays={options.SecurityDays}d");
        if (options.DataAccessDays < effectiveDays) shorter.Add($"DataAccessDays={options.DataAccessDays}d");
        if (options.OperationsDays < effectiveDays) shorter.Add($"OperationsDays={options.OperationsDays}d");
        if (options.AggregatedDays < effectiveDays) shorter.Add($"AggregatedDays={options.AggregatedDays}d");
        if (auditLogRetentionDays > 0 && auditLogRetentionDays < effectiveDays) shorter.Add($"AuditLogRetentionDays={auditLogRetentionDays}d");

        return (effectiveDays, shorter);
    }
}
