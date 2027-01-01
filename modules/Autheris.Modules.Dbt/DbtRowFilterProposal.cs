namespace Autheris.Modules.Dbt;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>The proposal for a row filter the manifest declares for a column or, with the column <c>*</c>, for the whole model.</summary>
internal static class DbtRowFilterProposal
{
    internal static DbtMetadataProposal Create(TableIdentifier table, string column, string filter, string? ownerTeam) => new(
        Id: Guid.NewGuid(),
        Table: table,
        ColumnName: column,
        SuggestedRuleType: $"RLS_FILTER:{filter}",
        SuggestedSensitivity: "HIGH",
        SuggestedOwnerTeam: ownerTeam,
        SourceDbtTag: "meta.rls_filter",
        Status: DbtProposalStatus.PendingReview,
        CreatedAt: DateTimeOffset.UtcNow);
}
