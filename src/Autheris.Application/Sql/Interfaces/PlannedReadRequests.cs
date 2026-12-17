namespace Autheris.Application.Sql.Interfaces;

using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Issue #1860: the governed request of a gateway-planned single-table read. It carries the typed channel and the caller's read decision,
/// so the rewriter applies that decision instead of asking the decision point a second time with a different transport. The rewriter
/// honors the decision only under its own provenance checks (a SELECT, a planned read, decided by the decision point, not as a product
/// definer, for exactly this table); otherwise it decides itself.
/// </summary>
internal static class PlannedReadRequests
{
    public static GovernedSqlQueryRequest Create(
        string sql,
        IReadOnlyDictionary<string, object?> parameters,
        string? transport,
        IngressChannel? channel,
        TableMetadata metadata,
        TableAccessDecision decision) =>
        new(sql, parameters.Count > 0 ? parameters : null, Transport: transport, PlannedTableRead: true)
        {
            Channel = channel,
            PlannedTableDecisions = DecisionOf(metadata, decision)
        };

    /// <summary>The caller's decision as a planned-read decision, or null when it lacks the provenance the rewriter requires.</summary>
    public static IReadOnlyDictionary<TableIdentifier, TableAccessDecision>? DecisionOf(TableMetadata metadata, TableAccessDecision decision) =>
        decision is { IsAllowed: true, EvaluatedByPdp: true, EvaluatedAsProductDefiner: false } && decision.Table == metadata.Identifier
            ? new Dictionary<TableIdentifier, TableAccessDecision>(1) { [metadata.Identifier] = decision }
            : null;
}
