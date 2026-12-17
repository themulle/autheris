namespace Autheris.Application.Runtime.Hosting;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State;

/// <summary>What happened to one leased run.</summary>
public enum ClusterLeaseOutcome
{
    /// <summary>The work ran to completion under the lease.</summary>
    Ran = 0,

    /// <summary>Another replica holds the lease; the work did not run.</summary>
    Busy = 1,

    /// <summary>The cluster state store is unreachable; the work did not run and the caller decides the fallback.</summary>
    StateUnavailable = 2,

    /// <summary>The lease was lost while the work ran; the work was cancelled or finished without the lease.</summary>
    LeaseLost = 3
}

/// <summary>
/// Runs one unit of work under a renewed, fenced <see cref="IDistributedLease"/> for services that are not periodic singletons
/// (<see cref="ClusterScheduledService{TJob}"/>) but trigger their work themselves, for example on a timer plus a broadcast signal. The
/// semantics match the scheduled service: busy means another replica does the work, a lost lease cancels the work. Unlike the scheduled
/// service it does not decide what an unreachable store means: idempotent work may run anyway, security checks must never be skipped.
/// </summary>
public static class ClusterLeaseRunner
{
    public static async Task<ClusterLeaseOutcome> TryRunAsync(
        IDistributedClusterStateProvider clusterState,
        string leaseKey,
        TimeSpan leaseTtl,
        Func<ClusterJobContext, CancellationToken, Task> work,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(clusterState);
        ArgumentException.ThrowIfNullOrEmpty(leaseKey);
        ArgumentNullException.ThrowIfNull(work);

        IDistributedLease? lease;
        try
        {
            lease = await clusterState.TryAcquireLeaseAsync(leaseKey, leaseTtl, ct).ConfigureAwait(false);
        }
        catch (ClusterStateUnavailableException)
        {
            return ClusterLeaseOutcome.StateUnavailable;
        }

        if (lease is null)
        {
            return ClusterLeaseOutcome.Busy;
        }

        await using (lease.ConfigureAwait(false))
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, lease.LeaseLost);
            try
            {
                await work(new ClusterJobContext(lease.Token, lease), linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested && lease.LeaseLost.IsCancellationRequested)
            {
                return ClusterLeaseOutcome.LeaseLost;
            }

            return lease.LeaseLost.IsCancellationRequested ? ClusterLeaseOutcome.LeaseLost : ClusterLeaseOutcome.Ran;
        }
    }
}
