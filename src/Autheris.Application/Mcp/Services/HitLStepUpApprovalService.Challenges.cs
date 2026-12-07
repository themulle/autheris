namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class HitLStepUpApprovalService
{
    private const string ClusterConsumedPrefix = "hitl:consumed:";

    public async Task<HitLApprovalTicket> CreateChallengeAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(toolName);
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
        ArgumentException.ThrowIfNullOrWhiteSpace(requesterSid);

        var now = _timeProvider.GetUtcNow();
        PurgeStaleTickets(now);

        var approvalId = $"hitl-{Guid.NewGuid():N}";
        var timeoutSeconds = Math.Max(1, _options.Value.HitLStepUp.ApprovalTimeoutSeconds);
        var expiresAt = now.AddSeconds(timeoutSeconds);

        var ticket = new HitLApprovalTicket(
            ApprovalId: approvalId,
            ToolName: toolName,
            TenantId: tenantId,
            RequesterSid: requesterSid,
            TargetTable: targetTable,
            Justification: justification,
            CreatedAt: now,
            ExpiresAt: expiresAt,
            Status: HitLApprovalStatus.Pending);
        ticket = ticket with { Signature = ComputeTicketSignature(_hmacKey, ticket) };

        _tickets[approvalId] = new TicketEntry(ticket);

        if (_clusterState != null)
        {
            try
            {
                await _clusterState.SetAsync($"hitl:ticket:{approvalId}", ticket, TimeSpan.FromSeconds(timeoutSeconds + 900), ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                var safeApprovalId = SanitizeForLog(approvalId);
                _logger.LogWarning(ex, "Failed to register HitL challenge ticket '{ApprovalId}' in cluster state.", safeApprovalId);
                if (_options.Value.HitLStepUp.FailClosedOnClusterPartition)
                {
                    _tickets.TryRemove(approvalId, out _);
                    throw new InvalidOperationException($"Failed to register HitL ticket '{safeApprovalId}' in cluster state (fail-closed policy active).", ex);
                }
            }
        }

        _logger.LogInformation(
            "HitL Step-Up challenge created. ID: {ApprovalId}, Table: {Table}, Requester: {RequesterSid}, ExpiresAt: {ExpiresAt:O}",
            SanitizeForLog(approvalId),
            targetTable,
            SanitizeForLog(requesterSid),
            expiresAt);

        return ticket;
    }

    public Task<HitLApprovalTicket?> FindPendingTicketAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        foreach (var entry in _tickets.Values)
        {
            lock (entry.Lock)
            {
                ExpireIfPastDue(entry, now);
                var ticket = entry.Ticket;
                if (!entry.Consumed &&
                    !entry.ConsumedElsewhere &&
                    ticket.Status == HitLApprovalStatus.Pending &&
                    ticket.ExpiresAt > now &&
                    MatchesChallengeBinding(ticket, toolName, tenantId, requesterSid, targetTable, justification) &&
                    VerifyTicketSignature(_hmacKey, ticket))
                {
                    return Task.FromResult<HitLApprovalTicket?>(ticket);
                }
            }
        }

        return Task.FromResult<HitLApprovalTicket?>(null);
    }

    public Task<HitLApprovalTicket?> FindApprovedTicketAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        foreach (var entry in _tickets.Values)
        {
            lock (entry.Lock)
            {
                ExpireIfPastDue(entry, now);
                var ticket = entry.Ticket;
                if (!entry.Consumed &&
                    !entry.ConsumedElsewhere &&
                    ticket.Status == HitLApprovalStatus.Approved &&
                    ticket.ExpiresAt > now &&
                    MatchesChallengeBinding(ticket, toolName, tenantId, requesterSid, targetTable, justification) &&
                    PassesFourEyesInvariant(ticket, requesterSid) &&
                    VerifyTicketSignature(_hmacKey, ticket))
                {
                    return Task.FromResult<HitLApprovalTicket?>(ticket);
                }
            }
        }

        return Task.FromResult<HitLApprovalTicket?>(null);
    }

    public async Task<bool> TryConsumeApprovedTicketAsync(
        string approvalId,
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(approvalId))
        {
            return false;
        }

        var entry = await GetOrLoadEntryAsync(approvalId, ct).ConfigureAwait(false);
        if (entry == null)
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        if (_clusterState == null)
        {
            lock (entry.Lock)
            {
                if (!CanConsumeLocked(entry, now, toolName, tenantId, requesterSid, targetTable, justification))
                {
                    return false;
                }

                entry.Consumed = true;
                entry.CompletedAt ??= now;
                return true;
            }
        }

        lock (entry.Lock)
        {
            if (!CanConsumeLocked(entry, now, toolName, tenantId, requesterSid, targetTable, justification))
            {
                return false;
            }
        }

        var (claimed, alreadyConsumedInCluster, markerWritten) = await TryClaimClusterConsumedCoreAsync(entry.Ticket.ApprovalId, ct).ConfigureAwait(false);
        if (!claimed)
        {
            if (alreadyConsumedInCluster)
            {
                // Another claimant owns the marker. A same-node winner may still be between its marker write and its
                // recheck, so only record the observation here and never touch the local consumed flag.
                lock (entry.Lock)
                {
                    entry.ConsumedElsewhere = true;
                    entry.CompletedAt ??= _timeProvider.GetUtcNow();
                }
            }

            return false;
        }

        var consumeNow = _timeProvider.GetUtcNow();
        lock (entry.Lock)
        {
            if (!CanConsumeLocked(entry, consumeNow, toolName, tenantId, requesterSid, targetTable, justification, holdsClusterMarker: markerWritten))
            {
                return false;
            }

            entry.Consumed = true;
            entry.CompletedAt ??= consumeNow;
            return true;
        }
    }

    internal async Task<(bool Claimed, bool AlreadyConsumedInCluster)> TryClaimClusterConsumedAsync(
        string approvalId,
        CancellationToken ct = default)
    {
        var (claimed, alreadyConsumedInCluster, _) = await TryClaimClusterConsumedCoreAsync(approvalId, ct).ConfigureAwait(false);
        return (claimed, alreadyConsumedInCluster);
    }

    /// <summary>
    /// Claims the cluster-wide consumed marker. <c>MarkerWritten</c> is true only when this call created the marker,
    /// so a caller that has to undo its claim never removes a marker it did not write.
    /// </summary>
    private async Task<(bool Claimed, bool AlreadyConsumedInCluster, bool MarkerWritten)> TryClaimClusterConsumedCoreAsync(
        string approvalId,
        CancellationToken ct)
    {
        if (_clusterState == null)
        {
            return (true, false, false);
        }

        try
        {
            var claimed = await _clusterState
                .SetIfNotExistsAsync(ClusterConsumedPrefix + approvalId, true, CompletedTicketRetention, ct)
                .ConfigureAwait(false);
            return (claimed, !claimed, claimed);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Cluster consumed-state check failed for HitL ticket '{ApprovalId}'.", SanitizeForLog(approvalId));
            if (_options.Value.HitLStepUp.FailClosedOnClusterPartition)
            {
                return (false, false, false);
            }

            return (true, false, false);
        }
    }

    private bool CanConsumeLocked(
        TicketEntry entry,
        DateTimeOffset now,
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification,
        bool holdsClusterMarker = false)
    {
        ExpireIfPastDue(entry, now);
        var ticket = entry.Ticket;
        return !entry.Consumed &&
               (holdsClusterMarker || !entry.ConsumedElsewhere) &&
               ticket.Status == HitLApprovalStatus.Approved &&
               ticket.ExpiresAt > now &&
               MatchesChallengeBinding(ticket, toolName, tenantId, requesterSid, targetTable, justification) &&
               PassesFourEyesInvariant(ticket, requesterSid) &&
               VerifyTicketSignature(_hmacKey, ticket);
    }

    private async Task<TicketEntry?> GetOrLoadEntryAsync(string approvalId, CancellationToken ct)
    {
        if (_tickets.TryGetValue(approvalId, out var existing))
        {
            HitLApprovalStatus localStatus;
            lock (existing.Lock)
            {
                localStatus = existing.Ticket.Status;
            }

            if (localStatus == HitLApprovalStatus.Pending && _clusterState != null)
            {
                try
                {
                    var remoteUpdate = await _clusterState.GetAsync<HitLApprovalTicket>($"hitl:ticket:{approvalId}", ct).ConfigureAwait(false);
                    if (remoteUpdate != null &&
                        remoteUpdate.Status != HitLApprovalStatus.Pending &&
                        VerifyTicketSignature(_hmacKey, remoteUpdate))
                    {
                        lock (existing.Lock)
                        {
                            if (existing.Ticket.Status == HitLApprovalStatus.Pending)
                            {
                                existing.Ticket = remoteUpdate;
                                existing.CompletedAt ??= _timeProvider.GetUtcNow();
                            }
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Failed to refresh pending HitL ticket '{ApprovalId}' from cluster state.", SanitizeForLog(approvalId));
                }
            }

            return existing;
        }

        if (_clusterState == null)
        {
            return null;
        }

        try
        {
            var remote = await _clusterState.GetAsync<HitLApprovalTicket>($"hitl:ticket:{approvalId}", ct).ConfigureAwait(false);
            if (remote == null || !VerifyTicketSignature(_hmacKey, remote))
            {
                return null;
            }

            return _tickets.GetOrAdd(approvalId, _ => new TicketEntry(remote));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Failed to load remote HitL ticket '{ApprovalId}' for consumption.", SanitizeForLog(approvalId));
            return null;
        }
    }

    private bool PassesFourEyesInvariant(HitLApprovalTicket ticket, string requesterSid)
    {
        if (!_options.Value.HitLStepUp.RequireDifferentApprover)
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(ticket.ApproverSid) &&
               !string.Equals(ticket.ApproverSid.Trim(), requesterSid.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesChallengeBinding(
        HitLApprovalTicket ticket,
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification)
    {
        if (!string.Equals(ticket.ToolName, toolName, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(ticket.TenantId, tenantId, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(ticket.RequesterSid, requesterSid, StringComparison.Ordinal) ||
            !ticket.TargetTable.Equals(targetTable))
        {
            return false;
        }

        return justification is null ||
               string.Equals(ticket.Justification, justification, StringComparison.Ordinal);
    }

    private void ExpireIfPastDue(TicketEntry entry, DateTimeOffset now)
    {
        if (entry.Ticket.Status == HitLApprovalStatus.Pending && entry.Ticket.ExpiresAt <= now)
        {
            var expired = entry.Ticket with { Status = HitLApprovalStatus.Expired };
            entry.Ticket = expired with { Signature = ComputeTicketSignature(_hmacKey, expired) };
            entry.CompletedAt ??= now;
            entry.Tcs.TrySetResult(new HitLApprovalResult(false, entry.Ticket, "Ticket has expired."));
        }
    }

    private static string SanitizeForLog(string? value) =>
        (value ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
}
