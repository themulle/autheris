namespace Autheris.Application.Governance.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Repository store managing persistence, retrieval, and state transitions
/// of table classification proposals across the governance lifecycle.
/// </summary>
public interface IClassificationProposalStore
{
    /// <summary>
    /// Saves or updates a table classification proposal.
    /// </summary>
    Task SaveProposalAsync(TableClassificationProposal proposal, CancellationToken ct = default);

    /// <summary>
    /// Retrieves a proposal by its unique ID within the specified tenant.
    /// </summary>
    Task<TableClassificationProposal?> GetProposalByIdAsync(Guid proposalId, TenantId tenantId, CancellationToken ct = default);

    /// <summary>
    /// Retrieves pending proposals awaiting review for the specified tenant, optionally filtered by reviewer role or owner SID.
    /// </summary>
    Task<IReadOnlyList<TableClassificationProposal>> GetPendingProposalsAsync(
        TenantId tenantId,
        string? reviewerRole = null,
        Sid? ownerSid = null,
        CancellationToken ct = default);

    /// <summary>
    /// Retrieves the most recent proposal for a specific table within the specified tenant.
    /// </summary>
    Task<TableClassificationProposal?> GetProposalByTableAsync(TableIdentifier table, TenantId tenantId, CancellationToken ct = default);
}
