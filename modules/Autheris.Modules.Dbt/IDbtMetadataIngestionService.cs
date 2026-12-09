namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The authenticated caller of a direct dbt governance import. Virtual filters and access profiles are saved as
/// <see cref="Actor"/> (never as the sync, so the approval workflow and the managed-resource lock apply) in <see cref="Tenant"/>,
/// the server-resolved request tenant. A payload tenant other than <see cref="Tenant"/> is accepted only when
/// <see cref="IsClusterAdmin"/> (canonical ClusterAdmin) is set. <see cref="RebindOrphaned"/> is permitted only when
/// <see cref="IsClusterAdmin"/> is set. <see cref="UpdateDisplayNames"/> sets the display name of every synced entry the caller may
/// administer to the node name; <see cref="DeactivateOrphaned"/> deactivates the orphaned entries the sync reports (issues #1717, #1718).
/// </summary>
public sealed record DbtGovernanceImportCaller(
    VirtualFilterActor Actor,
    TenantId Tenant,
    bool IsClusterAdmin = false,
    bool IsGovernanceAdmin = false,
    bool IsDataOwner = false,
    bool RebindOrphaned = false,
    bool UpdateDisplayNames = false,
    bool DeactivateOrphaned = false);

public interface IDbtMetadataIngestionService
{
    Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default);
    Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default);
    Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default);
    Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default);
    Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default);

    /// <summary>The pending proposals, at most <paramref name="maxRows"/> of them.</summary>
    async Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table, int maxRows, CancellationToken ct)
    {
        var all = await GetPendingProposalsAsync(table, ct).ConfigureAwait(false);
        return all.Count <= maxRows ? all : [.. all.Take(maxRows)];
    }
}

