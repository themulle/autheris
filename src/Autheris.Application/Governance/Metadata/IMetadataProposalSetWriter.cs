namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

/// <summary>Who decides, when and why. <paramref name="BulkId"/> names the bulk run the decision belongs to.</summary>
public sealed record MetadataDecision(Sid DecidedBy, DateTimeOffset DecidedAt, string? Reason, string? BulkId = null);

/// <summary>Why a proposal of a set was not decided.</summary>
public sealed record MetadataProposalConflict(string ProposalId, MetadataDecisionStatus Status);

/// <summary>
/// Decides sets of proposals. Each call is one transaction: the decisions, the catalog write they stand for and one audit entry per table commit
/// together or not at all. A host-only port: modules cannot register or replace it.
/// </summary>
public interface IMetadataProposalSetWriter
{
    /// <summary>Most tables one <see cref="ApproveTextsAsync"/> covers. The caller splits a larger set.</summary>
    int MaxTablesPerSet { get; }

    /// <summary>
    /// Approves text proposals (see <see cref="MetadataProposalKinds.TextOf"/>) and writes them to the catalog. A text whose stored value is neither the
    /// one the proposal was based on nor the proposed one stays pending and is reported.
    /// </summary>
    Task<IReadOnlyList<MetadataProposalConflict>> ApproveTextsAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default);

    /// <summary>Rejects proposals of any kind. A proposal somebody else decided meanwhile is reported.</summary>
    Task<IReadOnlyList<MetadataProposalConflict>> RejectAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default);
}
