using System.Globalization;
using System.Text;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// SEC E-11 / #2011 M-6: Decorator that adds an asymmetric (KMS/HSM) signature to the anchors and requires one on load. The external
/// signature is coalesced and made outside the audit write path: a save writes the HMAC anchor at once and carries the newest externally
/// signed anchor in <see cref="AuditChainAnchor.Attested"/>; a background pump signs the latest saved anchor once the unsigned sequences
/// reach <see cref="DefaultMaxUnsignedSequences"/> or <see cref="DefaultSignInterval"/> has passed, at most one signature at a time. Only
/// the first anchor of a chain (no signed anchor known yet) is signed inline. A load accepts an anchor that is signed itself or that
/// carries a validly signed earlier anchor of the same chain; a forged, unsigned or HMAC-only anchor is returned as invalid (fail-closed).
/// Signing failures never fail the write; they are logged, counted (<c>autheris_audit_anchor_signature_failed_total</c>), reported by
/// <see cref="Status"/> and retried at the interval.
/// </summary>
public sealed class SigningAuditChainAnchorStore : IAuditChainAnchorStore
{
    /// <summary>The longest time the latest anchor stays without its own external signature while the signer works.</summary>
    public static readonly TimeSpan DefaultSignInterval = TimeSpan.FromSeconds(2);

    /// <summary>Unsigned sequences after which the latest anchor is signed before the interval has passed.</summary>
    public const long DefaultMaxUnsignedSequences = 1000;

    private static readonly AuditChainAnchor Invalid = new(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
    private static readonly AuditPurgeCheckpoint InvalidPurge = new(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
    private readonly IAuditChainAnchorStore _inner;
    private readonly IAuditAnchorSigner _signer;
    private readonly TimeProvider _time;
    private readonly ILogger? _logger;
    private readonly TimeSpan _signInterval;
    private readonly long _maxUnsignedSequences;
    private readonly object _gate = new();

    // Guarded by _gate: the newest externally signed anchor known to this process, the newest anchor this process saved, the pump.
    private AuditChainAnchor? _attestation;
    private AuditChainAnchor? _pending;
    private Task _pump = Task.CompletedTask;
    private bool _pumpRunning;
    private TaskCompletionSource? _wake;
    private long _lastAttemptTicks;
    private long _lastSignedTicks;
    private int _consecutiveFailures;

    public SigningAuditChainAnchorStore(IAuditChainAnchorStore inner, IAuditAnchorSigner signer)
        : this(inner, signer, TimeProvider.System, null, DefaultSignInterval, DefaultMaxUnsignedSequences)
    {
    }

    internal SigningAuditChainAnchorStore(
        IAuditChainAnchorStore inner,
        IAuditAnchorSigner signer,
        TimeProvider timeProvider,
        ILogger? logger,
        TimeSpan signInterval,
        long maxUnsignedSequences)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
        _time = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(signInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxUnsignedSequences);
        _logger = logger;
        _signInterval = signInterval;
        _maxUnsignedSequences = maxUnsignedSequences;
        _lastAttemptTicks = _time.GetUtcNow().UtcTicks;
    }

    public IAuditChainAnchorStore Inner => _inner;

    /// <summary>The state of the coalesced external anchor signature (health reporting).</summary>
    public AuditAnchorSignatureStatus Status
    {
        get
        {
            lock (_gate)
            {
                var signedSeq = _attestation?.Sequence ?? 0;
                var unsigned = _pending is { } pending && pending.Sequence > signedSeq ? pending.Sequence - signedSeq : 0;
                return new AuditAnchorSignatureStatus(
                    _consecutiveFailures,
                    unsigned,
                    _lastSignedTicks == 0 ? null : new DateTimeOffset(_lastSignedTicks, TimeSpan.Zero));
            }
        }
    }

    /// <summary>The running signature pump (completed when idle). Test seam.</summary>
    internal Task WhenIdleAsync()
    {
        lock (_gate)
        {
            return _pump;
        }
    }

    internal static byte[] Payload(AuditChainAnchor a) =>
        Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"anchor-ext-v1|{a.Sequence}|{a.EntryHash}|{UtcTimestamp.ToText(a.UpdatedAt)}|{a.Signature}"));

    internal static byte[] PurgePayload(AuditPurgeCheckpoint c) =>
        Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"purge-ext-v1|{c.FirstSurvivingSequence}|{c.SurvivingPrevHash}|{c.PurgedCount}|{UtcTimestamp.ToText(c.PurgedThroughUtc)}|{UtcTimestamp.ToText(c.CreatedAtUtc)}|{c.Signature}"));

    /// <summary>
    /// True when <paramref name="anchor"/> is externally signed itself, or carries an externally signed earlier anchor (not nested further,
    /// not past the anchor, the same entry hash at the same sequence). <paramref name="attestation"/> is that signed anchor and
    /// <paramref name="normalized"/> the anchor as it is handed out (a self-signed anchor never carries a second attestation).
    /// </summary>
    internal static bool TryVerify(IAuditAnchorSigner signer, AuditChainAnchor anchor, out AuditChainAnchor? attestation, out AuditChainAnchor normalized)
    {
        attestation = null;
        normalized = anchor;
        if (!string.IsNullOrEmpty(anchor.ExternalSignature))
        {
            if (!signer.Verify(Payload(anchor), anchor.ExternalSignature))
            {
                return false;
            }

            normalized = anchor.Attested is null ? anchor : anchor with { Attested = null };
            attestation = normalized;
            return true;
        }

        if (anchor.Attested is not { } attested ||
            attested.Attested is not null ||
            attested.Sequence < 0 ||
            attested.Sequence > anchor.Sequence ||
            string.IsNullOrEmpty(attested.EntryHash) ||
            (attested.Sequence == anchor.Sequence && !string.Equals(attested.EntryHash, anchor.EntryHash, StringComparison.Ordinal)) ||
            string.IsNullOrEmpty(attested.ExternalSignature) ||
            !signer.Verify(Payload(attested), attested.ExternalSignature))
        {
            return false;
        }

        attestation = attested;
        return true;
    }

    public AuditChainAnchor? Load()
    {
        var anchor = _inner.Load();
        if (anchor == null || anchor.Sequence < 0)
        {
            return anchor;
        }

        if (!TryVerify(_signer, anchor, out var attestation, out var normalized))
        {
            return Invalid;
        }

        lock (_gate)
        {
            if (_attestation == null || attestation!.Sequence > _attestation.Sequence)
            {
                _attestation = attestation;
            }
        }

        return normalized;
    }

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint()
    {
        var cp = _inner.LoadPurgeCheckpoint();
        if (cp == null || cp.FirstSurvivingSequence < 0)
        {
            return cp;
        }

        if (string.IsNullOrEmpty(cp.ExternalSignature) || !_signer.Verify(PurgePayload(cp), cp.ExternalSignature))
        {
            return InvalidPurge;
        }

        return cp;
    }

    public void Save(AuditChainAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        var (toSave, signedInline) = Prepare(anchor);
        _inner.Save(toSave);
        Saved(toSave, signedInline);
    }

    public async Task SaveAsync(AuditChainAnchor anchor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        var (toSave, signedInline) = Prepare(anchor);
        await _inner.SaveAsync(toSave, ct).ConfigureAwait(false);
        Saved(toSave, signedInline);
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        _inner.SavePurgeCheckpoint(checkpoint with { ExternalSignature = _signer.Sign(PurgePayload(checkpoint)) });
    }

    /// <summary>
    /// The anchor to persist: the HMAC anchor carrying the newest signed anchor, or, when no signed anchor at or below its sequence is
    /// known (the first anchor of the chain), the anchor signed inline.
    /// </summary>
    private (AuditChainAnchor Anchor, bool SignedInline) Prepare(AuditChainAnchor anchor)
    {
        AuditChainAnchor? attestation;
        lock (_gate)
        {
            attestation = _attestation;
        }

        if (attestation == null || attestation.Sequence > anchor.Sequence)
        {
            var unsigned = anchor with { ExternalSignature = null, Attested = null };
            return (unsigned with { ExternalSignature = _signer.Sign(Payload(unsigned)) }, true);
        }

        return (anchor with { ExternalSignature = null, Attested = attestation }, false);
    }

    private void Saved(AuditChainAnchor saved, bool signedInline)
    {
        TaskCompletionSource? start = null;
        lock (_gate)
        {
            if (signedInline)
            {
                RecordSignedLocked(saved);
                return;
            }

            if (_pending == null || saved.Sequence > _pending.Sequence)
            {
                _pending = saved;
            }

            if (!_pumpRunning)
            {
                // The pump waits for this gate, so it never runs on the writer's thread or under the lock.
                _pumpRunning = true;
                start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _pump = PumpAsync(start.Task);
            }
            else if (_consecutiveFailures == 0 && saved.Sequence - (_attestation?.Sequence ?? 0) >= _maxUnsignedSequences)
            {
                _wake?.TrySetResult();
            }
        }

        start?.SetResult();
    }

    private void RecordSignedLocked(AuditChainAnchor signed)
    {
        if (_attestation == null || signed.Sequence > _attestation.Sequence)
        {
            _attestation = signed;
        }

        var now = _time.GetUtcNow().UtcTicks;
        _lastSignedTicks = now;
        _lastAttemptTicks = now;
        _consecutiveFailures = 0;
    }

    /// <summary>Signs the latest saved anchor at most once per interval (earlier once the unsigned sequences reach the limit).</summary>
    private async Task PumpAsync(Task start)
    {
        await start.ConfigureAwait(false);
        while (true)
        {
            AuditChainAnchor target;
            Task? wait = null;
            CancellationTokenSource? delayCts = null;
            lock (_gate)
            {
                var signedSeq = _attestation?.Sequence ?? 0;
                if (_pending == null || _pending.Sequence <= signedSeq)
                {
                    _pumpRunning = false;
                    _wake = null;
                    return;
                }

                target = _pending;
                var now = _time.GetUtcNow().UtcTicks;
                var due = _lastAttemptTicks + _signInterval.Ticks;
                var overBudget = _consecutiveFailures == 0 && target.Sequence - signedSeq >= _maxUnsignedSequences;
                if (now < due && !overBudget)
                {
                    _wake = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    delayCts = new CancellationTokenSource();
                    var delay = Task.Delay(TimeSpan.FromTicks(due - now), _time, delayCts.Token);
                    // The delay counts from the moment its timer is created: when the clock moved on since it was read and the interval is
                    // already over, do not wait for a second interval.
                    wait = _time.GetUtcNow().UtcTicks >= due ? Task.CompletedTask : Task.WhenAny(delay, _wake.Task);
                }
                else
                {
                    _lastAttemptTicks = now;
                }
            }

            if (wait != null)
            {
                await wait.ConfigureAwait(false);
                await delayCts!.CancelAsync().ConfigureAwait(false);
                delayCts.Dispose();
                continue;
            }

            await SignAndSaveAsync(target).ConfigureAwait(false);
        }
    }

    private async Task SignAndSaveAsync(AuditChainAnchor target)
    {
        try
        {
            var unsigned = target with { ExternalSignature = null, Attested = null };
            var signed = unsigned with { ExternalSignature = _signer.Sign(Payload(unsigned)) };
            await _inner.SaveAsync(signed).ConfigureAwait(false);
            lock (_gate)
            {
                RecordSignedLocked(signed);
            }
        }
        catch (Exception ex)
        {
            int failures;
            lock (_gate)
            {
                failures = ++_consecutiveFailures;
            }

            Autheris.Domain.Diagnostics.GatewayDiagnostics.AuditAnchorSignatureFailedCounter.Add(1);
            _logger?.LogError(
                ex,
                "The external signature of the audit chain anchor at sequence {Sequence} failed ({Failures} in a row); audit writes continue with the HMAC anchor and the last signed anchor, the signature is retried.",
                target.Sequence,
                failures);
        }
    }
}

/// <summary>
/// The state of the coalesced external anchor signature: consecutive failed attempts, sequences written since the newest externally
/// signed anchor, and when this process last signed one.
/// </summary>
public sealed record AuditAnchorSignatureStatus(int ConsecutiveFailures, long UnsignedSequences, DateTimeOffset? LastSignedAt)
{
    /// <summary>True while the last signature attempt did not fail.</summary>
    public bool IsHealthy => ConsecutiveFailures == 0;
}
