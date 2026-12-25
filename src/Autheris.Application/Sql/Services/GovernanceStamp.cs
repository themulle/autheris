namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The state of everything a write can change a decision with: the governance epoch (settings, classifications, containers), the log of table
/// invalidations (a grant raises the epoch of its table only, never the governance epoch) and the generation of the row policies. A grant that
/// ends by its date writes nothing and does not change the stamp.
/// </summary>
internal sealed record GovernanceStamp(long GovernanceEpoch, long InvalidationGeneration, long ClusterSequence, long RowPolicyGeneration)
{
    /// <summary>The current stamp, or null when one of its parts cannot be read or trusted.</summary>
    public static async ValueTask<GovernanceStamp?> TryReadAsync(IServiceProvider services, CancellationToken ct)
    {
        if (services.GetService<GovernanceEpochProvider>() is not { } governance || services.GetService<IEpochValidationService>() is not { } tables)
        {
            return null;
        }

        try
        {
            // The local log is read first and the cluster sequence last: a concurrent write makes the stamp look older, never newer.
            if (tables.InvalidationGeneration is not { } generation)
            {
                return null;
            }

            var epoch = await governance.GetEpochAsync(ct).ConfigureAwait(false);
            var rowPolicies = services.GetService<IVirtualFilterSnapshotProvider>() is { } filters
                ? (await filters.GetAsync(ct).ConfigureAwait(false)).Generation
                : 0;
            return await tables.GetClusterInvalidationSequenceAsync(ct).ConfigureAwait(false) is { } cluster
                ? new GovernanceStamp(epoch, generation, cluster, rowPolicies)
                : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>
    /// True when nothing was written between this stamp and <paramref name="current"/> that concerns <paramref name="tables"/> (null: any
    /// table). Also false when the log cannot prove it.
    /// </summary>
    public bool IsUnchanged(GovernanceStamp current, IServiceProvider services, IEnumerable<TableIdentifier>? tables)
    {
        if (GovernanceEpoch != current.GovernanceEpoch || RowPolicyGeneration != current.RowPolicyGeneration
            || current.InvalidationGeneration - InvalidationGeneration < Math.Max(0, current.ClusterSequence - ClusterSequence))
        {
            return false;
        }

        if (InvalidationGeneration == current.InvalidationGeneration)
        {
            return true;
        }

        return services.GetService<IEpochValidationService>()?.GetInvalidatedSince(InvalidationGeneration) is { } invalidated
            && (tables is null
                ? invalidated.Count == 0
                : !invalidated.Contains(PolicyInvalidationLog.AllTables) && !tables.Any(t => invalidated.Contains(t.ToString().ToLowerInvariant())));
    }
}
