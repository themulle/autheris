namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed partial class HitLStepUpApprovalService : IHitLStepUpApprovalService
{
    private readonly ConcurrentDictionary<string, TicketEntry> _tickets = new(StringComparer.OrdinalIgnoreCase);
    private readonly IOptions<GatewayOptions> _options;
    private readonly IServiceScopeFactory? _scopeFactory;
    private readonly ILogger<HitLStepUpApprovalService> _logger;
    private readonly Autheris.Application.State.IDistributedClusterStateProvider? _clusterState;
    private readonly Autheris.Application.Security.Totp.Interfaces.ITotpVerificationService? _totpService;
    private readonly Autheris.Application.Security.Totp.Interfaces.ITotpSecretStore? _totpSecretStore;
    private readonly byte[] _hmacKey;
    private readonly TimeProvider _timeProvider;
    internal byte[] HmacKey => _hmacKey;
    private static readonly byte[] ProcessFallbackHmacKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

    private const string DevSentinelKeyRef = "DEV_INSECURE_TEST_KEY_ONLY";

    // SR-M-03: the HMAC key is derived from the RESOLVED secret bytes (never from the Key Vault reference string).
    // Outside Development an unresolvable secret is fatal (fail closed); the reference-string/process-random
    // fallbacks only exist for Development and tests (environment == null).
    internal static byte[] ResolveHitLHmacKey(
        GatewayOptions? options,
        Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider? secretProvider = null,
        Microsoft.Extensions.Hosting.IHostEnvironment? environment = null)
    {
        var isDevelopment = environment == null || environment.IsDevelopment();
        var rawKey = options?.DataMasking?.HmacSecretKeyVaultRef;
        var hasRef = !string.IsNullOrWhiteSpace(rawKey) && rawKey != DevSentinelKeyRef;
        var info = "Autheris:HitLStepUp:v1"u8.ToArray();

        if (hasRef && secretProvider != null)
        {
            byte[] secretBytes;
            try
            {
                secretBytes = secretProvider.GetSecretBytes(rawKey!);
            }
            catch (Exception ex)
            {
                if (isDevelopment)
                {
                    return DeriveKey(System.Text.Encoding.UTF8.GetBytes(rawKey!), info);
                }

                throw new InvalidOperationException(
                    "Security error: The HitL approval HMAC secret could not be resolved from the secret provider.", ex);
            }

            if (secretBytes == null || secretBytes.Length == 0)
            {
                if (isDevelopment)
                {
                    return DeriveKey(System.Text.Encoding.UTF8.GetBytes(rawKey!), info);
                }

                throw new InvalidOperationException("Security error: The HitL approval HMAC secret resolved to an empty value.");
            }

            Autheris.Application.Security.SecretKeyRequirements.EnsureMinimumLength(secretBytes, "The HitL approval HMAC secret", isDevelopment);
            return DeriveKey(secretBytes, info);
        }

        if (!isDevelopment)
        {
            throw new InvalidOperationException(
                "Security error: Outside Development the HitL approval HMAC key must be resolved through an IKeyVaultSecretProvider (DataMasking.HmacSecretKeyVaultRef).");
        }

        if (hasRef)
        {
            return DeriveKey(System.Text.Encoding.UTF8.GetBytes(rawKey!), info);
        }

        return ProcessFallbackHmacKey;
    }

    private static byte[] DeriveKey(byte[] ikm, byte[] info) =>
        System.Security.Cryptography.HKDF.DeriveKey(
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            ikm,
            32,
            info: info);

    internal static string ComputeTicketSignature(byte[] key, HitLApprovalTicket ticket)
    {
        var approvalId = ticket.ApprovalId ?? string.Empty;
        var toolName = ticket.ToolName ?? string.Empty;
        var tenantId = ticket.TenantId ?? string.Empty;
        var requesterSid = ticket.RequesterSid ?? string.Empty;
        var targetTable = ticket.TargetTable.ToString();
        var status = ticket.Status.ToString();
        var approverSid = ticket.ApproverSid ?? string.Empty;
        var hasJustification = ticket.Justification is not null ? "1" : "0";
        var justification = ticket.Justification ?? string.Empty;
        var payload = string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"hitl-ticket-v2:{approvalId.Length}:{approvalId}:{toolName.Length}:{toolName}:{tenantId.Length}:{tenantId}:{requesterSid.Length}:{requesterSid}:{targetTable.Length}:{targetTable}:{status.Length}:{status}:{approverSid.Length}:{approverSid}:{hasJustification}:{justification.Length}:{justification}:{ticket.CreatedAt.ToUnixTimeSeconds()}:{ticket.ExpiresAt.ToUnixTimeSeconds()}");
        using var hmac = new System.Security.Cryptography.HMACSHA256(key);
        var hash = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hash);
    }

    internal static string ComputeBroadcastSignature(byte[] key, HitLApprovalBroadcast broadcast)
    {
        var approvalId = broadcast.ApprovalId ?? string.Empty;
        var approverSid = broadcast.ApproverSid ?? string.Empty;
        var isApprovedStr = broadcast.IsApproved ? "true" : "false";
        var reason = broadcast.Reason ?? string.Empty;
        var issuedAtStr = broadcast.IssuedAt.ToString("O");
        var payload = $"hitl-broadcast-v1:{approvalId.Length}:{approvalId}:{approverSid.Length}:{approverSid}:{isApprovedStr.Length}:{isApprovedStr}:{reason.Length}:{reason}:{issuedAtStr.Length}:{issuedAtStr}";
        using var hmac = new System.Security.Cryptography.HMACSHA256(key);
        var hash = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hash);
    }

    internal static bool VerifyTicketSignature(byte[] key, HitLApprovalTicket ticket)
    {
        if (string.IsNullOrWhiteSpace(ticket.Signature)) return false;
        var expected = ComputeTicketSignature(key, ticket);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(expected),
            System.Text.Encoding.UTF8.GetBytes(ticket.Signature));
    }

    internal static bool VerifyBroadcastSignature(byte[] key, HitLApprovalBroadcast broadcast)
    {
        if (string.IsNullOrWhiteSpace(broadcast.Signature)) return false;
        var expected = ComputeBroadcastSignature(key, broadcast);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(expected),
            System.Text.Encoding.UTF8.GetBytes(broadcast.Signature));
    }

    private sealed class TicketEntry
    {
        public readonly object Lock = new();
        public HitLApprovalTicket Ticket { get; set; }
        public TaskCompletionSource<HitLApprovalResult> Tcs { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public DateTimeOffset? CompletedAt { get; set; }
        public bool Consumed { get; set; }

        // Set when another claimant won the cluster marker. Sticky and never serialized; only a caller holding the marker may proceed.
        public bool ConsumedElsewhere { get; set; }

        public TicketEntry(HitLApprovalTicket ticket) => Ticket = ticket;
    }

    // SEC C-05 / M-09: Finished (approved/rejected/expired) tickets are kept only for a short audit/replay window and then purged.
    internal static readonly TimeSpan CompletedTicketRetention = TimeSpan.FromMinutes(15);

    public HitLStepUpApprovalService(
        IOptions<GatewayOptions> options,
        ILogger<HitLStepUpApprovalService> logger,
        IServiceScopeFactory? scopeFactory = null,
        Autheris.Application.State.IDistributedClusterStateProvider? clusterState = null,
        Autheris.Application.Security.Totp.Interfaces.ITotpVerificationService? totpVerificationService = null,
        Autheris.Application.Security.Totp.Interfaces.ITotpSecretStore? totpSecretStore = null,
        Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider? secretProvider = null,
        Microsoft.Extensions.Hosting.IHostEnvironment? environment = null,
        TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _scopeFactory = scopeFactory;
        _clusterState = clusterState;
        _totpService = totpVerificationService;
        _totpSecretStore = totpSecretStore;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _hmacKey = ResolveHitLHmacKey(options.Value, secretProvider, environment);
    }

    public async Task<HitLApprovalResult> RequestStepUpApprovalAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
    {
        PurgeStaleTickets(_timeProvider.GetUtcNow());

        var approvalId = $"hitl-{Guid.NewGuid():N}";
        var timeoutSeconds = Math.Max(1, _options.Value.HitLStepUp.ApprovalTimeoutSeconds);
        var createdAt = _timeProvider.GetUtcNow();
        var expiresAt = createdAt.AddSeconds(timeoutSeconds);

        var ticket = new HitLApprovalTicket(
            ApprovalId: approvalId,
            ToolName: toolName,
            TenantId: tenantId,
            RequesterSid: requesterSid,
            TargetTable: targetTable,
            Justification: justification,
            CreatedAt: createdAt,
            ExpiresAt: expiresAt,
            Status: HitLApprovalStatus.Pending
        );
        ticket = ticket with { Signature = ComputeTicketSignature(_hmacKey, ticket) };

        var entry = new TicketEntry(ticket);
        _tickets[approvalId] = entry;

        IAsyncDisposable? clusterSubscription = null;
        if (_clusterState != null)
        {
            try
            {
                await _clusterState.SetAsync($"hitl:ticket:{approvalId}", ticket, TimeSpan.FromSeconds(timeoutSeconds + 900), ct).ConfigureAwait(false);
                clusterSubscription = _clusterState.SubscribeAsync<HitLApprovalBroadcast>($"hitl:events:{approvalId}", broadcast =>
                {
                    var safeApprovalIdForLog = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    if (!string.Equals(broadcast.ApprovalId, approvalId, StringComparison.Ordinal))
                    {
                        _logger.LogWarning("Dropping HitL broadcast for ticket '{ApprovalId}' with mismatched broadcast approval ID.", safeApprovalIdForLog);
                        return ValueTask.CompletedTask;
                    }

                    var minIssuedAt = entry.Ticket.CreatedAt - TimeSpan.FromSeconds(30);
                    if (broadcast.IssuedAt < minIssuedAt || broadcast.IssuedAt > entry.Ticket.ExpiresAt)
                    {
                        _logger.LogWarning("Dropping expired or out-of-window HitL broadcast for ticket '{ApprovalId}'.", safeApprovalIdForLog);
                        return ValueTask.CompletedTask;
                    }

                    if (!VerifyBroadcastSignature(_hmacKey, broadcast))
                    {
                        _logger.LogWarning("Dropping unverified or tampered HitL broadcast for ticket '{ApprovalId}'.", safeApprovalIdForLog);
                        return ValueTask.CompletedTask;
                    }

                    lock (entry.Lock)
                    {
                        if (entry.Ticket.Status == HitLApprovalStatus.Pending)
                        {
                            var updated = entry.Ticket with
                            {
                                Status = broadcast.IsApproved ? HitLApprovalStatus.Approved : HitLApprovalStatus.Rejected,
                                ApproverSid = broadcast.ApproverSid,
                                RejectionReason = broadcast.IsApproved ? null : (broadcast.Reason ?? "Rejected by cluster decision.")
                            };
                            entry.Ticket = updated with { Signature = ComputeTicketSignature(_hmacKey, updated) };
                            entry.CompletedAt = _timeProvider.GetUtcNow();
                            var result = new HitLApprovalResult(broadcast.IsApproved, entry.Ticket, broadcast.IsApproved ? "Approval granted." : (broadcast.Reason ?? "Approval rejected."));
                            entry.Tcs.TrySetResult(result);
                        }
                    }
                    return ValueTask.CompletedTask;
                }, ct);
            }
            catch (Exception ex)
            {
                var safeApprovalIdForLog = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning(ex, "Failed to register HitL ticket '{ApprovalId}' in cluster state.", safeApprovalIdForLog);
                if (_options.Value.HitLStepUp.FailClosedOnClusterPartition)
                {
                    throw new InvalidOperationException($"Failed to register HitL ticket '{safeApprovalIdForLog}' in cluster state (fail-closed policy active).", ex);
                }
            }
        }

        var safeRequesterSidForLog = requesterSid.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        var safeReqApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        _logger.LogInformation("HitL Step-Up approval requested. ID: {ApprovalId}, Table: {Table}, Requester: {RequesterSid}, Timeout: {Timeout}s",
            safeReqApprovalId, targetTable, safeRequesterSidForLog, timeoutSeconds);

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var delayTask = Task.Delay(TimeSpan.FromSeconds(timeoutSeconds), timeoutCts.Token);
            var completedTask = await Task.WhenAny(entry.Tcs.Task, delayTask).ConfigureAwait(false);

            if (completedTask == entry.Tcs.Task)
            {
                timeoutCts.Cancel();
                return await entry.Tcs.Task.ConfigureAwait(false);
            }
            else
            {
                // VULN-06: Fail-Closed on timeout
                lock (entry.Lock)
                {
                    if (entry.Ticket.Status == HitLApprovalStatus.Pending)
                    {
                        var expired = entry.Ticket with { Status = HitLApprovalStatus.Expired };
                        entry.Ticket = expired with { Signature = ComputeTicketSignature(_hmacKey, expired) };
                    }
                }

                var safeTimeoutApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning("HitL Step-Up approval '{ApprovalId}' timed out after {Timeout}s. Failing closed.", safeTimeoutApprovalId, timeoutSeconds);
                var expiredResult = new HitLApprovalResult(false, entry.Ticket, $"Approval timed out after {timeoutSeconds}s.");
                entry.Tcs.TrySetResult(expiredResult);
                return expiredResult;
            }
        }
        catch (OperationCanceledException)
        {
            lock (entry.Lock)
            {
                if (entry.Ticket.Status == HitLApprovalStatus.Pending)
                {
                    var expired = entry.Ticket with { Status = HitLApprovalStatus.Expired };
                    entry.Ticket = expired with { Signature = ComputeTicketSignature(_hmacKey, expired) };
                }
            }

            var cancelledResult = new HitLApprovalResult(false, entry.Ticket, "Approval request was canceled.");
            entry.Tcs.TrySetResult(cancelledResult);
            return cancelledResult;
        }
        finally
        {
            if (clusterSubscription != null)
            {
                try { await clusterSubscription.DisposeAsync().ConfigureAwait(false); } catch { /* ignore */ }
            }
            // SEC M-09: Mark the ticket as finished so it is purged after the retention window (no unbounded growth).
            lock (entry.Lock)
            {
                entry.CompletedAt ??= _timeProvider.GetUtcNow();
            }
        }
    }

    /// <summary>
    /// SEC M-09: Removes finished tickets after <see cref="CompletedTicketRetention"/> and pending tickets whose
    /// expiry lies further back than the retention window (e.g. orphaned by a crashed request).
    /// </summary>
    internal int PurgeStaleTickets(DateTimeOffset now)
    {
        var removed = 0;
        foreach (var kvp in _tickets)
        {
            var entry = kvp.Value;
            bool stale;
            lock (entry.Lock)
            {
                stale = (entry.CompletedAt.HasValue && now - entry.CompletedAt.Value > CompletedTicketRetention) ||
                        now - entry.Ticket.ExpiresAt > CompletedTicketRetention;
            }

            if (stale && _tickets.TryRemove(kvp.Key, out _))
            {
                removed++;
            }
        }

        return removed;
    }

    internal int TicketCount => _tickets.Count;

    public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default)
    {
        return ApproveStepUpRequestAsync(approvalId, approver, totpCode: null, ct);
    }

    /// <summary>
    /// MCP-2: the decision itself happens under the ticket lock without I/O; the distributed lock, the cluster write
    /// and the broadcast are awaited outside of it (no sync-over-async, no Redis call inside a lock).
    /// ADR-05 / R-62: verifies RFC 6238 TOTP step-up authentication when configured or provided.
    /// </summary>
    public async Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(approvalId))
            throw new ArgumentException("Approval ID cannot be null or whitespace.", nameof(approvalId));

        ArgumentNullException.ThrowIfNull(approver);

        if (string.IsNullOrWhiteSpace(approver.ApproverSid))
            throw new ArgumentException("Approver SID cannot be null or whitespace.", nameof(approver));

        var entry = await GetEntryForApproverAsync(approvalId, approver, ct).ConfigureAwait(false);
        if (entry == null)
        {
            return NotFoundResult(approvalId);
        }

        var (acquired, distLock) = await AcquireDistributedLockAsync(approvalId, ct).ConfigureAwait(false);
        if (!acquired)
        {
            return new HitLApprovalResult(false, entry.Ticket, "Ticket is currently being decided on another cluster node. Please retry.");
        }

        try
        {
            // VULN-05: Replay & Race condition prevention - fast-fail before consuming 2FA code
            var now = _timeProvider.GetUtcNow();
            lock (entry.Lock)
            {
                ExpireIfPastDue(entry, now);

                if (entry.Ticket.Status != HitLApprovalStatus.Pending)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        $"Ticket is already in status '{entry.Ticket.Status}'. Cannot approve."
                    );
                }
            }

            // VULN-04 / SEC C-05: Self-Approval Bypass prevention (Four-Eyes invariant)
            if (_options.Value.HitLStepUp.RequireDifferentApprover && IsSameIdentity(entry.Ticket.RequesterSid, approver))
            {
                var safeRequesterSidForLog = (entry.Ticket.RequesterSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                var safeApprovalIdForWarn = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning("Four-Eyes security violation: Requester '{RequesterSid}' attempted self-approval on ticket '{ApprovalId}'.",
                    safeRequesterSidForLog, safeApprovalIdForWarn);

                return new HitLApprovalResult(
                    false,
                    entry.Ticket,
                    "Four-Eyes security violation: Self-approval is strictly prohibited. Approver cannot be the requester."
                );
            }

            // Step-Up 2FA Validation (RFC 6238 TOTP, ADR-05, R-62)
            var isTotpEnforced = _options.Value.HitLStepUp.RequireTotp2Fa;
            var enrolledSecret = _totpSecretStore != null
                ? await _totpSecretStore.GetSecretAsync(approver.ApproverSid, ct).ConfigureAwait(false)
                : null;
            var hasEnrolledSecret = !string.IsNullOrWhiteSpace(enrolledSecret);
            var codeSupplied = !string.IsNullOrWhiteSpace(totpCode);

            if (isTotpEnforced || hasEnrolledSecret || codeSupplied)
            {
                if (_totpService == null)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        "TOTP 2FA service is not configured.");
                }

                if (!codeSupplied)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        "TOTP 2FA code is required for Step-Up approval.");
                }

                if (!hasEnrolledSecret)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        "Approver has not enrolled in TOTP 2FA or secret is missing.");
                }

                var isTotpValid = await _totpService.VerifyAndConsumeTotpAsync(
                    approver.ApproverSid,
                    enrolledSecret!,
                    totpCode!,
                    ct).ConfigureAwait(false);

                if (!isTotpValid)
                {
                    var safeTotpApproverSid = (approver.ApproverSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    var safeTotpApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    _logger.LogWarning("TOTP verification failed for approver '{ApproverSid}' on ticket '{ApprovalId}'.",
                        safeTotpApproverSid, safeTotpApprovalId);

                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        "TOTP 2FA verification failed or one-time code was already used.");
                }
            }

            HitLApprovalResult approvedResult;
            lock (entry.Lock)
            {
                var decisionNow = _timeProvider.GetUtcNow();
                ExpireIfPastDue(entry, decisionNow);

                // VULN-05: Replay & Race condition prevention under lock
                if (entry.Ticket.Status != HitLApprovalStatus.Pending)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        $"Ticket is already in status '{entry.Ticket.Status}'. Cannot approve."
                    );
                }

                // VULN-04 / SEC C-05: Self-Approval Bypass prevention under lock
                if (_options.Value.HitLStepUp.RequireDifferentApprover && IsSameIdentity(entry.Ticket.RequesterSid, approver))
                {
                    var safeRequesterSidForLog = (entry.Ticket.RequesterSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    var safeApprovalIdForWarn = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    _logger.LogWarning("Four-Eyes security violation: Requester '{RequesterSid}' attempted self-approval on ticket '{ApprovalId}'.",
                        safeRequesterSidForLog, safeApprovalIdForWarn);

                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        "Four-Eyes security violation: Self-approval is strictly prohibited. Approver cannot be the requester."
                    );
                }

                var approved = entry.Ticket with
                {
                    Status = HitLApprovalStatus.Approved,
                    ApproverSid = approver.ApproverSid
                };
                entry.Ticket = approved with { Signature = ComputeTicketSignature(_hmacKey, approved) };
                entry.CompletedAt = _timeProvider.GetUtcNow();

                approvedResult = new HitLApprovalResult(true, entry.Ticket, "Approval granted.");
                entry.Tcs.TrySetResult(approvedResult);
            }

            var issuedAt = _timeProvider.GetUtcNow();
            await BroadcastDecisionAsync(approvalId, approvedResult.Ticket, new HitLApprovalBroadcast(approvalId, approver.ApproverSid, true, null, issuedAt), ct).ConfigureAwait(false);
            var safeApprovalIdForLog = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            var safeApproverSidForLog = (approver.ApproverSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogInformation("HitL ticket '{ApprovalId}' approved by '{ApproverSid}'.", safeApprovalIdForLog, safeApproverSidForLog);
            return approvedResult;
        }
        finally
        {
            await ReleaseDistributedLockAsync(distLock).ConfigureAwait(false);
        }
    }

    public async Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(approvalId))
            throw new ArgumentException("Approval ID cannot be null or whitespace.", nameof(approvalId));

        ArgumentNullException.ThrowIfNull(approver);

        if (string.IsNullOrWhiteSpace(approver.ApproverSid))
            throw new ArgumentException("Approver SID cannot be null or whitespace.", nameof(approver));

        var entry = await GetEntryForApproverAsync(approvalId, approver, ct).ConfigureAwait(false);
        if (entry == null)
        {
            return NotFoundResult(approvalId);
        }

        var (acquired, distLock) = await AcquireDistributedLockAsync(approvalId, ct).ConfigureAwait(false);
        if (!acquired)
        {
            return new HitLApprovalResult(false, entry.Ticket, "Ticket is currently being decided on another cluster node. Please retry.", HitLDecisionOutcome.Contended);
        }

        try
        {
            HitLApprovalResult rejectedResult;
            lock (entry.Lock)
            {
                if (entry.Ticket.Status != HitLApprovalStatus.Pending)
                {
                    return new HitLApprovalResult(
                        false,
                        entry.Ticket,
                        $"Ticket is already in status '{entry.Ticket.Status}'. Cannot reject.",
                        HitLDecisionOutcome.AlreadyDecided
                    );
                }

                var rejected = entry.Ticket with
                {
                    Status = HitLApprovalStatus.Rejected,
                    ApproverSid = approver.ApproverSid,
                    RejectionReason = reason ?? "Rejected by data steward."
                };
                entry.Ticket = rejected with { Signature = ComputeTicketSignature(_hmacKey, rejected) };
                entry.CompletedAt = _timeProvider.GetUtcNow();

                rejectedResult = new HitLApprovalResult(false, entry.Ticket, entry.Ticket.RejectionReason, HitLDecisionOutcome.Applied);
                entry.Tcs.TrySetResult(rejectedResult);
            }

            var issuedAt = _timeProvider.GetUtcNow();
            await BroadcastDecisionAsync(approvalId, rejectedResult.Ticket,
                new HitLApprovalBroadcast(approvalId, approver.ApproverSid, false, rejectedResult.Ticket.RejectionReason, issuedAt), ct).ConfigureAwait(false);
            var safeRejectApprovalIdForLog = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            var safeRejectApproverSidForLog = (approver.ApproverSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            var safeRejectReasonForLog = (rejectedResult.Ticket.RejectionReason ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogInformation("HitL ticket '{ApprovalId}' rejected by '{ApproverSid}'. Reason: {Reason}",
                safeRejectApprovalIdForLog, safeRejectApproverSidForLog, safeRejectReasonForLog);
            return rejectedResult;
        }
        finally
        {
            await ReleaseDistributedLockAsync(distLock).ConfigureAwait(false);
        }
    }

    /// <summary>Acquired is false only when another node holds the lock; an unavailable cluster state does not block.</summary>
    private async Task<(bool Acquired, IAsyncDisposable? Lock)> AcquireDistributedLockAsync(string approvalId, CancellationToken ct)
    {
        if (_clusterState == null)
        {
            return (true, null);
        }

        try
        {
            var distLock = await _clusterState.TryAcquireLockAsync($"hitl:lock:{approvalId}", TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            return (distLock != null, distLock);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var safeLockApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogWarning(ex, "Failed to acquire distributed lock for ticket '{ApprovalId}'.", safeLockApprovalId);
            if (_options.Value.HitLStepUp.FailClosedOnClusterPartition)
            {
                return (false, null);
            }
            return (true, null);
        }
    }

    private static async Task ReleaseDistributedLockAsync(IAsyncDisposable? distLock)
    {
        if (distLock == null)
        {
            return;
        }

        try
        {
            await distLock.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // ignore
        }
    }

    private async Task BroadcastDecisionAsync(string approvalId, HitLApprovalTicket ticket, HitLApprovalBroadcast broadcast, CancellationToken ct)
    {
        if (_clusterState == null)
        {
            return;
        }

        try
        {
            var signedTicket = ticket with { Signature = ComputeTicketSignature(_hmacKey, ticket) };
            var signedBroadcast = broadcast with { Signature = ComputeBroadcastSignature(_hmacKey, broadcast) };
            await _clusterState.SetAsync($"hitl:ticket:{approvalId}", signedTicket, CompletedTicketRetention, ct).ConfigureAwait(false);
            await _clusterState.PublishEventAsync($"hitl:events:{approvalId}", signedBroadcast, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var safeBroadcastApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogWarning(ex, "Failed to broadcast HitL decision for ticket '{ApprovalId}' to cluster.", safeBroadcastApprovalId);
        }
    }

    /// <summary>
    /// SEC C-05: Tickets of foreign tenants are reported as "not found" (no existence oracle) unless the approver is a cross-tenant admin.
    /// </summary>
    private async Task<TicketEntry?> GetEntryForApproverAsync(string approvalId, HitLApproverContext approver, CancellationToken ct)
    {
        PurgeStaleTickets(_timeProvider.GetUtcNow());

        if (!_tickets.TryGetValue(approvalId, out var entry))
        {
            if (_clusterState != null)
            {
                try
                {
                    var remoteTicket = await _clusterState.GetAsync<HitLApprovalTicket>($"hitl:ticket:{approvalId}", ct).ConfigureAwait(false);
                    if (remoteTicket != null)
                    {
                        if (!VerifyTicketSignature(_hmacKey, remoteTicket))
                        {
                            var safeFetchApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            _logger.LogWarning("Dropping unverified or tampered remote HitL ticket '{ApprovalId}' from cluster state.", safeFetchApprovalId);
                        }
                        else
                        {
                            entry = _tickets.GetOrAdd(approvalId, _ => new TicketEntry(remoteTicket));
                        }
                    }
                }
                catch (Exception ex)
                {
                    var safeFetchApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                    _logger.LogWarning(ex, "Failed to fetch remote HitL ticket '{ApprovalId}' from cluster state.", safeFetchApprovalId);
                }
            }
        }

        if (entry == null)
        {
            return null;
        }

        if (!approver.IsCrossTenantAdmin &&
            (string.IsNullOrWhiteSpace(approver.TenantId) ||
             !string.Equals(entry.Ticket.TenantId, approver.TenantId, StringComparison.OrdinalIgnoreCase)))
        {
            var safeApproverSidForLog = (approver.ApproverSid ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            var safeTenantForLog = (approver.TenantId ?? "none").Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            var safeBlockedApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogWarning("Cross-tenant HitL decision blocked: approver '{ApproverSid}' (tenant '{ApproverTenant}') attempted to act on ticket '{ApprovalId}' of another tenant.",
                safeApproverSidForLog, safeTenantForLog, safeBlockedApprovalId);
            return null;
        }

        return entry;
    }

    internal static bool IsSameIdentity(string requesterSid, HitLApproverContext approver)
    {
        if (string.IsNullOrWhiteSpace(requesterSid))
        {
            return false;
        }

        var requester = requesterSid.Trim();
        if (!string.IsNullOrWhiteSpace(approver.ApproverSid) &&
            string.Equals(requester, approver.ApproverSid.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var id in approver.Identifiers)
        {
            if (!string.IsNullOrWhiteSpace(id) && string.Equals(requester, id.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static HitLApprovalResult NotFoundResult(string approvalId)
    {
        return new HitLApprovalResult(
            false,
            new HitLApprovalTicket(approvalId, "Unknown", "Unknown", "Unknown", TableIdentifier.Parse("public.unknown"), null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, HitLApprovalStatus.Rejected),
            "Approval ticket not found.",
            HitLDecisionOutcome.NotFound
        );
    }

    public async Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        if (_tickets.TryGetValue(approvalId, out var entry))
        {
            lock (entry.Lock)
            {
                ExpireIfPastDue(entry, now);
                return entry.Ticket;
            }
        }

        if (_clusterState != null)
        {
            try
            {
                var ticket = await _clusterState.GetAsync<HitLApprovalTicket>($"hitl:ticket:{approvalId}", ct).ConfigureAwait(false);
                if (ticket != null)
                {
                    if (!VerifyTicketSignature(_hmacKey, ticket))
                    {
                        var safeApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                        _logger.LogWarning("Remote HitL ticket '{ApprovalId}' rejected: invalid or missing HMAC signature.", safeApprovalId);
                        return null;
                    }

                    return ticket;
                }
            }
            catch (Exception ex)
            {
                var safeGetTicketApprovalId = approvalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning(ex, "Failed to fetch remote HitL ticket '{ApprovalId}' from cluster state.", safeGetTicketApprovalId);
            }
        }

        return null;
    }

    public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null)
    {
        var now = _timeProvider.GetUtcNow();
        PurgeStaleTickets(now);

        var result = new List<HitLApprovalTicket>();
        foreach (var entry in _tickets.Values)
        {
            HitLApprovalTicket ticket;
            lock (entry.Lock)
            {
                ExpireIfPastDue(entry, now);
                ticket = entry.Ticket;
            }

            if (ticket.Status == HitLApprovalStatus.Pending &&
                (string.IsNullOrWhiteSpace(tenantId) || string.Equals(ticket.TenantId, tenantId, StringComparison.OrdinalIgnoreCase)))
            {
                result.Add(ticket);
            }
        }

        return result;
    }
}
