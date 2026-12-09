namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>The ids of an owner's newest jobs, shared through the cluster state so every replica can list them.</summary>
public sealed record AsyncJobOwnerIndex(IReadOnlyList<string> JobIds);

/// <summary>Listing of the caller's own jobs.</summary>
public sealed partial class AsyncQueryJobManager
{
    /// <summary>Most job ids the owner index keeps (newest first); older jobs drop out of the cross-node list, not out of the job routes.</summary>
    internal const int MaxOwnerIndexEntries = 100;

    private static readonly TimeSpan OwnerIndexLockTtl = TimeSpan.FromSeconds(5);
    private const int OwnerIndexLockAttempts = 3;

    /// <summary>
    /// The jobs of the caller, newest first: the jobs this node holds plus, in a cluster, the jobs of the owner index. Every job is
    /// checked against the request tenant and the caller exactly like a single-job read, so an index entry never grants access.
    /// A failure of the shared state propagates (an unknown list is never reported as empty).
    /// </summary>
    public async Task<IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(TenantId tenantId, string userSid, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId.Value) || string.IsNullOrWhiteSpace(userSid))
        {
            return [];
        }

        var found = new Dictionary<string, AsyncJobDescriptor>(StringComparer.Ordinal);
        foreach (var job in _jobs.Values)
        {
            if (IsOwnedBy(job.TenantId, job.SubmittedByUserId, tenantId, userSid))
            {
                found[job.JobId] = job;
            }
        }

        if (_cluster is not null)
        {
            var index = await _cluster.GetAsync<AsyncJobOwnerIndex>(OwnerIndexKey(tenantId.Value, userSid), ct).ConfigureAwait(false);
            foreach (var jobId in index?.JobIds ?? [])
            {
                if (found.ContainsKey(jobId) || !Guid.TryParseExact(jobId, "D", out _))
                {
                    continue;
                }

                var record = await _cluster.GetAsync<AsyncJobClusterRecord>(RecordKey(tenantId.Value, jobId), ct).ConfigureAwait(false);
                if (record is null || !IsOwnedBy(record.TenantId, record.OwnerSid, tenantId, userSid))
                {
                    continue;
                }

                var tombstone = await _cluster.GetAsync<AsyncJobCancelTombstone>(TombstoneKey(tenantId.Value, jobId), ct).ConfigureAwait(false);
                if (tombstone is not null && record.State is AsyncJobState.Queued or AsyncJobState.Running)
                {
                    record = record with
                    {
                        State = AsyncJobState.Cancelled,
                        CompletedAt = tombstone.CancelledAt,
                        ErrorMessage = "Job cancelled by user request.",
                        ResultFileName = null
                    };
                }

                found[jobId] = ToDescriptor(record);
            }
        }

        return found.Values
            .OrderByDescending(static j => j.CreatedAt)
            .ThenBy(static j => j.JobId, StringComparer.Ordinal)
            .ToList();
    }

    private static bool IsOwnedBy(string jobTenant, string? jobOwner, TenantId tenantId, string userSid) =>
        string.Equals(jobTenant, tenantId.Value, StringComparison.Ordinal) && IsSameOwnerSid(jobOwner, userSid);

    /// <summary>The index key holds a hash of the owner, never the SID itself; owners that compare equal share one key.</summary>
    internal static string OwnerIndexKey(string tenantId, string ownerSid)
    {
        var canonical = SidFormat.IsCanonicalIgnoreCase(ownerSid) || Guid.TryParse(ownerSid, out _)
            ? ownerSid.ToUpperInvariant()
            : ownerSid;
        return $"asyncjobowner:{tenantId}:{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)))}";
    }

    /// <summary>
    /// Adds a submitted job to its owner's index (newest first, capped). Best effort: the job record itself is authoritative and stays
    /// readable through its id; a failed index write only hides the job from the list on other nodes.
    /// </summary>
    private async ValueTask AddToOwnerIndexAsync(AsyncJobDescriptor descriptor, CancellationToken ct)
    {
        if (_cluster is null)
        {
            return;
        }

        var key = OwnerIndexKey(descriptor.TenantId, descriptor.SubmittedByUserId);
        try
        {
            for (var attempt = 1; attempt <= OwnerIndexLockAttempts; attempt++)
            {
                await using var lease = await _cluster.TryAcquireLockAsync(key + ":lock", OwnerIndexLockTtl, ct).ConfigureAwait(false);
                if (lease is null)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(20 * attempt), ct).ConfigureAwait(false);
                    continue;
                }

                var current = await _cluster.GetAsync<AsyncJobOwnerIndex>(key, ct).ConfigureAwait(false);
                var ids = new List<string>(MaxOwnerIndexEntries) { descriptor.JobId };
                foreach (var id in current?.JobIds ?? [])
                {
                    if (ids.Count == MaxOwnerIndexEntries)
                    {
                        break;
                    }

                    if (!string.Equals(id, descriptor.JobId, StringComparison.Ordinal))
                    {
                        ids.Add(id);
                    }
                }

                await _cluster.SetAsync(key, new AsyncJobOwnerIndex(ids), RecordTtl, ct).ConfigureAwait(false);
                return;
            }

            _logger.LogWarning("The owner index of job {JobId} stayed locked; the job is listed on its own node only.", LogSanitizer.Sanitize(descriptor.JobId));
        }
        catch (ClusterStateUnavailableException ex)
        {
            ClusterWriteFailures.Add(1);
            _logger.LogWarning(ex, "Could not add job {JobId} to its owner index; the job is listed on its own node only.", LogSanitizer.Sanitize(descriptor.JobId));
        }
    }
}
