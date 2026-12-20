using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Notifications;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Health;

/// <summary>
/// Review E-11: the audit hash chain is verified periodically at runtime (not only when an export is requested).
/// A broken chain is logged as critical and reported as an unhealthy health component (readiness only on the
/// <c>FailReadinessOnChainViolation</c> opt-in), so that the problem is noticed instead of staying hidden until the next manual export. A violation, and a verification that cannot complete,
/// also enqueue a Data Governance notification (a no-op when no webhook is configured; a dispatcher fault never stops the monitor).
/// With a cluster state provider one replica per interval verifies: the replica that claims the slot <see cref="VerificationSlotKey"/>
/// runs the full verification and publishes its verdict (<see cref="VerdictKey"/>); the other replicas adopt a verdict that is newer
/// than their own. The verdict is authenticated with an HMAC key derived from the audit HMAC key (purpose label
/// <c>Autheris:AuditChainVerdict:v1</c>) over every field, including the slot id and the verifying node; a verdict with a missing or
/// invalid MAC, or outside the freshness window, is never adopted and the replica verifies on its own. A violation stays latched until a
/// newer intact verdict arrives, notifications come only from the verifying replica, and an unreachable cluster state store (or no audit
/// key) makes the replica verify on its own (verification is never skipped for lack of coordination). A replica whose newest verdict
/// (own or adopted) is older than the interval plus the tolerance verifies on its own as well, so an occupied slot or a removed verdict
/// never suppresses verification.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.IntervalSlot, "Claims one verification slot per interval across replicas and publishes an HMAC-signed verdict.")]
public sealed class AuditChainIntegrityMonitor : BackgroundService
{
    public const string ViolationEventType = "AUDIT_CHAIN_VIOLATION";
    public const string VerificationIncompleteEventType = "AUDIT_CHAIN_VERIFICATION_INCOMPLETE";

    /// <summary>Claimed by the replica that verifies in the current interval.</summary>
    public const string VerificationSlotKey = "audit:chain-verification:slot";

    /// <summary>The verdict of the last verification in the cluster.</summary>
    public const string VerdictKey = "audit:chain-verification:verdict";

    private static readonly TimeSpan InitialDelay = TimeSpan.FromMinutes(2);

    private readonly IAuditLogRepository _auditRepository;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<AuditChainIntegrityMonitor> _logger;
    private readonly TimeProvider _time;
    private readonly IGovernanceNotificationDispatcher _notifications;
    private readonly IDistributedClusterStateProvider? _clusterState;
    private readonly Autheris.Application.Audit.IAuditPurgeKeyProvider? _keyProvider;
    private readonly string _nodeId = Guid.NewGuid().ToString("N");

    private static readonly TimeSpan VerdictClockTolerance = TimeSpan.FromMinutes(5);

    // Chain state: 0 = not verified yet, 1 = intact, 2 = violated. A violation is latched: only a later run that completes and finds
    // the chain intact clears it. A run that throws never overwrites the chain state (an attacker who can make the verification fail
    // must not be able to hide a detected violation); it only sets _lastRunFailed.
    private int _state;
    private int _lastRunFailed;
    private long _lastCheckedUtcTicks;
    private long _legacyVerifiedThroughSeq;

    // Time of the newest verdict this replica holds (own run, completed or not, or adopted); a shared verdict is adopted only when newer.
    private long _lastVerdictUtcTicks;

    // Start of this monitor: the baseline of the freshness window until the first verdict arrives.
    private readonly long _startedUtcTicks;

    public AuditChainIntegrityMonitor(
        IAuditLogRepository auditRepository,
        IOptions<GatewayOptions> options,
        ILogger<AuditChainIntegrityMonitor> logger,
        TimeProvider? timeProvider = null,
        IGovernanceNotificationDispatcher? notificationDispatcher = null,
        IDistributedClusterStateProvider? clusterState = null,
        Autheris.Application.Audit.IAuditPurgeKeyProvider? keyProvider = null)
    {
        _clusterState = clusterState;
        _keyProvider = keyProvider ?? auditRepository as Autheris.Application.Audit.IAuditPurgeKeyProvider;
        _notifications = notificationDispatcher ?? NoOpGovernanceNotificationDispatcher.Instance;
        _auditRepository = auditRepository;
        _options = options;
        _logger = logger;
        _time = timeProvider ?? TimeProvider.System;
        _startedUtcTicks = _time.GetUtcNow().UtcTicks;
    }

    /// <summary>
    /// The last sequence of the legacy entries written before the audit chain rebase of the single-domain conversion, as reported by the last
    /// intact run. They were verified by the conversion and are not reverified (no failure); 0 when there are none.
    /// </summary>
    public long LegacyVerifiedThroughSequence => Interlocked.Read(ref _legacyVerifiedThroughSeq);

    /// <summary>True once a verification found the chain broken. Stays true until a later run finds it intact.</summary>
    public bool IsViolated => Volatile.Read(ref _state) == 2;

    /// <summary>
    /// True when the last run could not complete (e.g. database unreachable); the current chain state is unknown. A violation detected
    /// earlier stays reported by <see cref="IsViolated"/>.
    /// </summary>
    public bool LastRunFailed => Volatile.Read(ref _lastRunFailed) == 1;

    public DateTimeOffset? LastCheckedAt
    {
        get
        {
            long ticks = Interlocked.Read(ref _lastCheckedUtcTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    /// <summary>Runs one verification and updates the state. Public for tests and for an on-demand trigger.</summary>
    public async Task<bool> VerifyNowAsync(CancellationToken ct = default)
    {
        try
        {
            bool intact = await _auditRepository.VerifyAuditHashChainAsync(ct).ConfigureAwait(false);
            var checkedTicks = _time.GetUtcNow().UtcTicks;
            Interlocked.Exchange(ref _lastCheckedUtcTicks, checkedTicks);
            Interlocked.Exchange(ref _lastVerdictUtcTicks, checkedTicks);
            var wasViolated = Interlocked.Exchange(ref _state, intact ? 1 : 2) == 2;
            Volatile.Write(ref _lastRunFailed, 0);

            if (intact)
            {
                var legacyThroughSeq = _auditRepository.LegacyVerifiedThroughSequence;
                Interlocked.Exchange(ref _legacyVerifiedThroughSeq, legacyThroughSeq);
                if (legacyThroughSeq > 0)
                {
                    _logger.LogInformation(
                        "Audit hash chain verification succeeded; entries up to sequence {Sequence} are legacy, verified at migration.", legacyThroughSeq);
                }
                else
                {
                    _logger.LogInformation("Audit hash chain verification succeeded.");
                }
            }
            else
            {
                _logger.LogCritical("AUDIT HASH CHAIN VIOLATION: the tamper-evident audit log failed verification. Investigate immediately (see operations runbook).");

                // notify on the transition only: a violation that stays latched is not re-announced on every run
                if (!wasViolated)
                {
                    await NotifyAsync(
                        ViolationEventType,
                        "The audit hash chain failed verification (chain break or tail truncation). Investigate immediately.",
                        ct).ConfigureAwait(false);
                }
            }

            return intact;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // The chain state (in particular a latched violation) is kept; only the failure of this run is recorded.
            var alreadyFailing = Interlocked.Exchange(ref _lastRunFailed, 1) == 1;
            Interlocked.Exchange(ref _lastVerdictUtcTicks, _time.GetUtcNow().UtcTicks);
            _logger.LogError(ex, "Audit hash chain verification could not be completed.");
            if (!alreadyFailing)
            {
                await NotifyAsync(
                    VerificationIncompleteEventType,
                    "The audit hash chain verification could not be completed; the integrity of the audit log is unknown.",
                    ct).ConfigureAwait(false);
            }

            return false;
        }
    }

    /// <summary>
    /// One scheduled cycle: without a cluster state provider (or when it is unreachable, or no audit HMAC key is available to
    /// authenticate shared verdicts) this replica verifies; otherwise the replica that claims the interval slot verifies and publishes
    /// an authenticated verdict, and the others adopt the newest valid one. Internal as a test seam.
    /// </summary>
    internal async Task RunScheduledCycleAsync(TimeSpan interval, CancellationToken ct)
    {
        var verdictKey = VerdictKeyMaterial();
        if (_clusterState is null || verdictKey is null)
        {
            await VerifyNowAsync(ct).ConfigureAwait(false);
            return;
        }

        var slotId = Guid.NewGuid().ToString("N");
        bool claimed;
        try
        {
            var slotTtl = TimeSpan.FromTicks(Math.Max(TimeSpan.FromMinutes(1).Ticks, interval.Ticks * 9 / 10));
            claimed = await _clusterState.SetIfNotExistsAsync(VerificationSlotKey, slotId, slotTtl, ct).ConfigureAwait(false);
        }
        catch (ClusterStateUnavailableException)
        {
            _logger.LogWarning("Cluster state unavailable: this replica verifies the audit hash chain on its own.");
            await VerifyNowAsync(ct).ConfigureAwait(false);
            return;
        }

        if (claimed)
        {
            await VerifyNowAsync(ct).ConfigureAwait(false);
            await PublishVerdictAsync(interval, slotId, verdictKey, ct).ConfigureAwait(false);
            return;
        }

        await AdoptSharedVerdictAsync(interval, ct).ConfigureAwait(false);
    }

    private async Task PublishVerdictAsync(TimeSpan interval, string slotId, byte[] verdictKey, CancellationToken ct)
    {
        var verdict = SharedAuditChainVerdict.Sign(
            verdictKey,
            completed: !LastRunFailed,
            intact: Volatile.Read(ref _state) == 1,
            checkedAt: new DateTimeOffset(Interlocked.Read(ref _lastVerdictUtcTicks), TimeSpan.Zero),
            legacyVerifiedThroughSequence: LegacyVerifiedThroughSequence,
            slotId: slotId,
            nodeId: _nodeId);
        try
        {
            await _clusterState!.SetAsync(VerdictKey, verdict, (interval * 2) + TimeSpan.FromHours(1), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Publishing the audit hash chain verdict failed ({ErrorType}); other replicas keep their last verdict.", ex.GetType().Name);
        }
    }

    /// <summary>
    /// Adopts the published verdict when it is authentic, fresh, belongs to the current slot and is newer than the one this replica
    /// holds. A verdict without a valid MAC, or one outside the freshness window, is never adopted: this replica verifies on its own
    /// instead (a writer of the cluster store must not be able to report an intact chain). Internal as a test seam.
    /// </summary>
    internal async Task AdoptSharedVerdictAsync(TimeSpan interval, CancellationToken ct)
    {
        var verdictKey = VerdictKeyMaterial();
        if (verdictKey is null)
        {
            await VerifyNowAsync(ct).ConfigureAwait(false);
            return;
        }

        SharedAuditChainVerdict? shared;
        string? currentSlot;
        try
        {
            shared = await _clusterState!.GetAsync<SharedAuditChainVerdict>(VerdictKey, ct).ConfigureAwait(false);
            currentSlot = await _clusterState.GetAsync<string>(VerificationSlotKey, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug("Reading the shared audit hash chain verdict failed ({ErrorType}); the local verdict stays.", ex.GetType().Name);
            await VerifyIfOwnVerdictIsStaleAsync(interval, ct).ConfigureAwait(false);
            return;
        }

        if (shared is null)
        {
            // Nothing published yet: the slot holder is verifying, unless no verdict arrived within the freshness window.
            await VerifyIfOwnVerdictIsStaleAsync(interval, ct).ConfigureAwait(false);
            return;
        }

        if (!shared.HasValidMac(verdictKey))
        {
            _logger.LogWarning("The shared audit hash chain verdict failed authentication and is ignored; this replica verifies on its own.");
            await VerifyNowAsync(ct).ConfigureAwait(false);
            return;
        }

        var now = _time.GetUtcNow();
        if (shared.CheckedAt > now + VerdictClockTolerance || shared.CheckedAt < now - FreshnessWindow(interval))
        {
            _logger.LogWarning("The shared audit hash chain verdict is stale; this replica verifies on its own.");
            await VerifyNowAsync(ct).ConfigureAwait(false);
            return;
        }

        if ((currentSlot is not null && !string.Equals(currentSlot, shared.SlotId, StringComparison.Ordinal)) ||
            shared.CheckedAt.UtcTicks <= Interlocked.Read(ref _lastVerdictUtcTicks))
        {
            // The verification of the current slot is still running, or this replica already holds the verdict; a slot that stays
            // occupied without a fresh verdict never suppresses verification beyond the freshness window.
            await VerifyIfOwnVerdictIsStaleAsync(interval, ct).ConfigureAwait(false);
            return;
        }

        Interlocked.Exchange(ref _lastVerdictUtcTicks, shared.CheckedAt.UtcTicks);
        if (!shared.Completed)
        {
            // The verifying replica could not complete: the chain state is unknown, a latched violation stays.
            Volatile.Write(ref _lastRunFailed, 1);
            return;
        }

        Interlocked.Exchange(ref _lastCheckedUtcTicks, shared.CheckedAt.UtcTicks);
        Volatile.Write(ref _lastRunFailed, 0);
        if (shared.Intact)
        {
            Interlocked.Exchange(ref _legacyVerifiedThroughSeq, shared.LegacyVerifiedThroughSequence);
            Interlocked.Exchange(ref _state, 1);
            return;
        }

        if (Interlocked.Exchange(ref _state, 2) != 2)
        {
            _logger.LogCritical("AUDIT HASH CHAIN VIOLATION reported by the verifying replica: the tamper-evident audit log failed verification. Investigate immediately (see operations runbook).");
        }
    }

    /// <summary>How old a verdict may be before it no longer counts: the interval plus one hour plus the clock tolerance.</summary>
    private static TimeSpan FreshnessWindow(TimeSpan interval) => interval + VerdictClockTolerance + TimeSpan.FromHours(1);

    /// <summary>
    /// Verifies on this replica when the newest verdict it holds (own run or adopted; the monitor start before the first one) is older
    /// than the freshness window, so neither a removed verdict nor a slot that stays occupied keeps a replica from verifying.
    /// </summary>
    private async Task VerifyIfOwnVerdictIsStaleAsync(TimeSpan interval, CancellationToken ct)
    {
        var newest = Math.Max(Interlocked.Read(ref _lastVerdictUtcTicks), _startedUtcTicks);
        if (newest < (_time.GetUtcNow() - FreshnessWindow(interval)).UtcTicks)
        {
            _logger.LogWarning("No fresh shared audit hash chain verdict is available; this replica verifies on its own.");
            await VerifyNowAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>The verdict MAC key (HKDF of the active audit HMAC key, own purpose label), or null when no audit key is available.</summary>
    private byte[]? VerdictKeyMaterial()
    {
        var auditKey = _keyProvider?.GetAuditHmacKey();
        return auditKey is { Length: > 0 } ? Persistence.AuditHmacKeyRing.DeriveVerdictKey(auditKey) : null;
    }

    private async Task NotifyAsync(string eventType, string summary, CancellationToken ct)
    {
        try
        {
            // The message is fixed text: it never carries exception text, connection details or audit content.
            await _notifications.DispatchAsync(
                new GovernanceNotificationMessage(
                    eventType,
                    RealmId: string.Empty,
                    SubjectOrGroupId: "audit-log",
                    summary,
                    _time.GetUtcNow()),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "The audit chain notification could not be dispatched.");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var audit = _options.Value.Audit;
        if (!audit.VerifyHashChainEnabled)
        {
            _logger.LogWarning("Periodic audit hash chain verification is disabled (Audit:VerifyHashChainEnabled=false).");
            return;
        }

        var interval = TimeSpan.FromHours(Math.Clamp(audit.VerifyHashChainIntervalHours, 1, 168));

        try
        {
            await Task.Delay(InitialDelay, stoppingToken).ConfigureAwait(false);
            using var timer = new PeriodicTimer(interval);
            do
            {
                await RunScheduledCycleAsync(interval, stoppingToken).ConfigureAwait(false);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // shutting down
        }
    }
}

/// <summary>
/// The verdict of one audit hash chain verification, shared through the cluster state store. <see cref="Mac"/> is an HMAC-SHA256 over
/// every other field with the verdict key, so a writer of the store cannot forge or alter a verdict.
/// </summary>
public sealed record SharedAuditChainVerdict(
    bool Completed,
    bool Intact,
    DateTimeOffset CheckedAt,
    long LegacyVerifiedThroughSequence,
    string? SlotId,
    string? NodeId,
    string? Mac)
{
    internal static SharedAuditChainVerdict Sign(
        byte[] key, bool completed, bool intact, DateTimeOffset checkedAt, long legacyVerifiedThroughSequence, string slotId, string nodeId)
    {
        var unsigned = new SharedAuditChainVerdict(completed, intact, checkedAt, legacyVerifiedThroughSequence, slotId, nodeId, null);
        return unsigned with { Mac = Convert.ToHexStringLower(unsigned.ComputeMac(key)) };
    }

    internal bool HasValidMac(byte[] key)
    {
        if (string.IsNullOrEmpty(Mac) || string.IsNullOrEmpty(SlotId) || string.IsNullOrEmpty(NodeId) || Mac.Length != 64)
        {
            return false;
        }

        byte[] presented;
        try
        {
            presented = Convert.FromHexString(Mac);
        }
        catch (FormatException)
        {
            return false;
        }

        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(presented, ComputeMac(key));
    }

    private byte[] ComputeMac(byte[] key)
    {
        var canonical = string.Join(
            '|',
            "v1",
            Completed ? "1" : "0",
            Intact ? "1" : "0",
            CheckedAt.UtcTicks.ToString(System.Globalization.CultureInfo.InvariantCulture),
            LegacyVerifiedThroughSequence.ToString(System.Globalization.CultureInfo.InvariantCulture),
            SlotId ?? string.Empty,
            NodeId ?? string.Empty);
        return System.Security.Cryptography.HMACSHA256.HashData(key, System.Text.Encoding.UTF8.GetBytes(canonical));
    }
}
