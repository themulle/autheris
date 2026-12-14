using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

namespace Autheris.Application.Common.Interfaces;

/// <summary>
/// Reads the governance epochs committed since a point in time. Both epochs are bumped inside the governance write transaction, so a
/// committed change is visible here even when its post-commit cache invalidation never ran (the writer stopped after the commit).
/// </summary>
public interface IPolicyEpochChangeReader
{
    /// <summary>The per-table policy epochs and the domain governance epoch whose row was written at or after <paramref name="since"/>.</summary>
    Task<PolicyEpochChanges> GetChangesSinceAsync(DateTimeOffset since, CancellationToken ct = default);
}

/// <summary>One committed table policy epoch: the table row id, the table and its epoch.</summary>
public sealed record PolicyEpochStamp(string TableId, TableIdentifier Table, long Epoch);

/// <summary>
/// The committed epochs read by <see cref="IPolicyEpochChangeReader"/>. <paramref name="DomainEpoch"/> is the domain governance epoch
/// (access profiles, access policy settings and other domain-wide governance) when it was written in the read window, otherwise null.
/// </summary>
public sealed record PolicyEpochChanges(IReadOnlyList<PolicyEpochStamp> Tables, long? DomainEpoch)
{
    public static readonly PolicyEpochChanges Empty = new([], null);
}
