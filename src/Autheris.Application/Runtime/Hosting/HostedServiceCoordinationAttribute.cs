namespace Autheris.Application.Runtime.Hosting;

using System;

/// <summary>
/// Declares how a <see cref="Microsoft.Extensions.Hosting.BackgroundService"/> coordinates across replicas in a multi-node cluster.
/// </summary>
public enum HostedServiceCoordinationMode
{
    /// <summary>Runs independently on every node (e.g. local cache refresh, local warmup, per-node metrics).</summary>
    PerNode,

    /// <summary>Runs on a single replica at a time under a renewed, fenced <see cref="State.IDistributedLease"/>.</summary>
    Leased,

    /// <summary>Shards work across replicas using per-partition distributed leases.</summary>
    Partitioned,

    /// <summary>Coordinates across replicas using atomic database claims, row leases, or idempotent database upserts.</summary>
    DbClaimed,

    /// <summary>Coordinates across replicas by claiming a shared time-interval slot and publishing a signed verdict.</summary>
    IntervalSlot
}

/// <summary>
/// Documents and enforces the multi-replica coordination mode of a <see cref="Microsoft.Extensions.Hosting.BackgroundService"/>.
/// </summary>
[AttributeUsage(AttributeTargets.Class, Inherited = true, AllowMultiple = false)]
public sealed class HostedServiceCoordinationAttribute : Attribute
{
    public HostedServiceCoordinationAttribute(HostedServiceCoordinationMode mode, string rationale)
    {
        if (string.IsNullOrWhiteSpace(rationale))
        {
            throw new ArgumentException("Coordination rationale must be a non-empty explanation.", nameof(rationale));
        }

        Mode = mode;
        Rationale = rationale;
    }

    public HostedServiceCoordinationMode Mode { get; }

    public string Rationale { get; }
}
