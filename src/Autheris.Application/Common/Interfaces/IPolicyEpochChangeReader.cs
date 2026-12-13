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
    /// <summary>The per-table policy epochs and the per-tenant governance epochs whose row was written at or after <paramref name="since"/>.</summary>
    Task<PolicyEpochChanges> GetChangesSinceAsync(DateTimeOffset since, CancellationToken ct = default);
}

/// <summary>One committed table policy epoch: the table row id, the table and its epoch.</summary>
public sealed record PolicyEpochStamp(string TableId, TableIdentifier Table, long Epoch);

/// <summary>One committed tenant governance epoch (access profiles, access policy settings and other tenant-wide governance).</summary>
public sealed record TenantEpochStamp(string TenantId, long Epoch);

/// <summary>The committed epochs read by <see cref="IPolicyEpochChangeReader"/>.</summary>
public sealed record PolicyEpochChanges(IReadOnlyList<PolicyEpochStamp> Tables, IReadOnlyList<TenantEpochStamp> Tenants)
{
    public static readonly PolicyEpochChanges Empty = new([], []);
}
