namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;

/// <summary>The audit entries of proposal decisions: ids, kinds and counts, never a current or proposed value or the text of a reason.</summary>
public static class MetadataProposalAudit
{
    /// <summary>One entry per table with the proposals decided on it.</summary>
    public static IEnumerable<AuditLogEntry> PerTable(IEnumerable<MetadataProposal> decided, MetadataProposalStatus status, MetadataDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decided);
        ArgumentNullException.ThrowIfNull(decision);
        return decided.GroupBy(p => p.TableKey, StringComparer.Ordinal).Select(table =>
        {
            var proposals = table.ToList();
            return new AuditLogEntry
            {
                Id = Guid.NewGuid(),
                OccurredAt = decision.DecidedAt,
                EventType = AuditEventTypes.MetadataProposalDecided,
                ActorSid = decision.DecidedBy,
                TargetTable = table.Key,
                Decision = status == MetadataProposalStatus.Approved ? "APPROVED" : "REJECTED",
                DetailsJson = JsonSerializer.Serialize(new
                {
                    ProposalId = proposals.Count == 1 ? proposals[0].Id : null,
                    ProposalsHash = MetadataStateHash.Compute([.. proposals.Select(p => p.Id).Order(StringComparer.Ordinal)]),
                    decision.BulkId,
                    RunIds = proposals.Select(p => p.RunId).Distinct(StringComparer.Ordinal),
                    SubmittedBy = proposals.Select(p => p.SubmittedBy).Distinct(StringComparer.Ordinal),
                    Changes = proposals.GroupBy(p => p.ChangeKind, StringComparer.Ordinal).ToDictionary(k => k.Key, k => k.Count()),
                    ReasonGiven = decision.Reason is not null
                })
            };
        });
    }
}
