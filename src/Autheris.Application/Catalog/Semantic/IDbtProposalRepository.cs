namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IDbtProposalRepository
{
    Task<DbtMetadataProposal> AddProposalAsync(DbtMetadataProposal proposal, CancellationToken ct = default);
    Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default);

    /// <summary>The pending proposals, at most <paramref name="maxRows"/> of them; a store should stop loading at the bound.</summary>
    async Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table, int maxRows, CancellationToken ct)
    {
        var all = await GetPendingProposalsAsync(table, ct).ConfigureAwait(false);
        return all.Count <= maxRows ? all : [.. all.Take(maxRows)];
    }

    Task<DbtMetadataProposal?> GetProposalByIdAsync(Guid proposalId, CancellationToken ct = default);
    Task<DbtMetadataProposal> UpdateProposalStatusAsync(Guid proposalId, DbtProposalStatus status, string reviewedBy, CancellationToken ct = default);
}
