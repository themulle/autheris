namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Microsoft.Extensions.Logging;

public sealed partial class HitLStepUpApprovalService
{
    // Markers this node's in-flight batches currently hold. A concurrent attempt that loses on such a marker must not
    // burn the shared local entry, otherwise it would invalidate the batch that legitimately holds the claim.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> _batchClaimsInFlight = new(StringComparer.OrdinalIgnoreCase);

    private readonly record struct BatchItem(HitLTicketConsumeRequest Request, TicketEntry Entry);

    /// <summary>
    /// Consumes all tickets or none. Every ticket is validated, every cluster marker is claimed, and every ticket is
    /// validated again before any ticket is committed locally. Markers written by a failed attempt are released.
    /// </summary>
    public async Task<bool> TryConsumeApprovedTicketsAsync(
        IReadOnlyList<HitLTicketConsumeRequest> requests,
        CancellationToken ct = default)
    {
        if (requests is null || requests.Count == 0)
        {
            return false;
        }

        var seen = new HashSet<string>(requests.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var r in requests)
        {
            if (r is null || string.IsNullOrWhiteSpace(r.ApprovalId) || !seen.Add(r.ApprovalId))
            {
                return false;
            }
        }

        if (requests.Count == 1)
        {
            var single = requests[0];
            return await TryConsumeApprovedTicketAsync(
                single.ApprovalId, single.ToolName, single.TenantId, single.RequesterSid, single.TargetTable, single.Justification, ct).ConfigureAwait(false);
        }

        var items = new BatchItem[requests.Count];
        for (var i = 0; i < items.Length; i++)
        {
            var entry = await GetOrLoadEntryAsync(requests[i].ApprovalId, ct).ConfigureAwait(false);
            if (entry == null)
            {
                return false;
            }

            items[i] = new BatchItem(requests[i], entry);
        }

        // The ticket dictionary is case-insensitive, so the lock order must be too; otherwise two batches could
        // order the same entries differently and deadlock.
        Array.Sort(items, static (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Request.ApprovalId, b.Request.ApprovalId));

        if (_clusterState == null)
        {
            return ValidateBatchLocked(items, commit: true, heldMarkers: null);
        }

        if (!ValidateBatchLocked(items, commit: false, heldMarkers: null))
        {
            return false;
        }

        var written = new List<string>(items.Length);
        var heldMarkers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var flagged = new List<string>(items.Length);
        var token = new object();
        var success = false;
        try
        {
            foreach (var item in items)
            {
                var canonicalId = item.Entry.Ticket.ApprovalId;

                // Flag before the write so a concurrent loser can never observe the marker without the flag.
                if (_batchClaimsInFlight.TryAdd(canonicalId, token))
                {
                    flagged.Add(canonicalId);
                }

                var (claimed, alreadyConsumedInCluster, markerWritten) =
                    await TryClaimClusterConsumedCoreAsync(canonicalId, ct).ConfigureAwait(false);
                if (markerWritten)
                {
                    written.Add(canonicalId);
                    heldMarkers.Add(canonicalId);
                }
                else if (flagged.Remove(canonicalId))
                {
                    // We do not hold this marker, so our own flag must not shield it.
                    RemoveInFlightFlag(canonicalId, token);
                }

                if (!claimed)
                {
                    if (alreadyConsumedInCluster && !_batchClaimsInFlight.ContainsKey(canonicalId))
                    {
                        var now = _timeProvider.GetUtcNow();
                        lock (item.Entry.Lock)
                        {
                            item.Entry.ConsumedElsewhere = true;
                            item.Entry.CompletedAt ??= now;
                        }
                    }

                    return false;
                }
            }

            success = ValidateBatchLocked(items, commit: true, heldMarkers);
            return success;
        }
        finally
        {
            try
            {
                if (!success && written.Count > 0)
                {
                    await ReleaseClusterClaimsAsync(written).ConfigureAwait(false);
                }
            }
            finally
            {
                foreach (var id in flagged)
                {
                    RemoveInFlightFlag(id, token);
                }
            }
        }
    }

    // Removes the flag only when it still belongs to this call.
    private void RemoveInFlightFlag(string id, object token) =>
        ((ICollection<KeyValuePair<string, object>>)_batchClaimsInFlight).Remove(new KeyValuePair<string, object>(id, token));

    // Takes all entry locks in the (already sorted) item order. No await happens while the locks are held.
    private bool ValidateBatchLocked(BatchItem[] items, bool commit, HashSet<string>? heldMarkers)
    {
        var now = _timeProvider.GetUtcNow();
        var taken = 0;
        try
        {
            for (; taken < items.Length; taken++)
            {
                Monitor.Enter(items[taken].Entry.Lock);
            }

            foreach (var item in items)
            {
                var r = item.Request;
                if (!CanConsumeLocked(item.Entry, now, r.ToolName, r.TenantId, r.RequesterSid, r.TargetTable, r.Justification,
                        holdsClusterMarker: heldMarkers != null && heldMarkers.Contains(item.Entry.Ticket.ApprovalId)))
                {
                    return false;
                }
            }

            if (commit)
            {
                foreach (var item in items)
                {
                    item.Entry.Consumed = true;
                    item.Entry.CompletedAt ??= now;
                }
            }

            return true;
        }
        finally
        {
            for (var i = taken - 1; i >= 0; i--)
            {
                Monitor.Exit(items[i].Entry.Lock);
            }
        }
    }

    // Removes only markers this call wrote. A failed removal leaves the ticket burned, which is fail-closed.
    private async Task ReleaseClusterClaimsAsync(List<string> writtenIds)
    {
        foreach (var id in writtenIds)
        {
            try
            {
                await _clusterState!.RemoveAsync(ClusterConsumedPrefix + id, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to release cluster consumed marker for HitL ticket '{ApprovalId}'; the ticket stays burned.", SanitizeForLog(id));
            }
        }
    }
}
