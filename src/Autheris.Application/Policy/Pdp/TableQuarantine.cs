namespace Autheris.Application.Policy.Pdp;

using Autheris.Domain.Interfaces;

/// <summary>
/// The rows of a table whose dbt model or tests failed are not handed out: the last step of a read decision, so it holds on every channel and
/// for stored results. Only a caller who may read the table learns of it; the table stays in the catalog, and writes (which repair it) stay allowed.
/// </summary>
public static class TableQuarantine
{
    /// <summary>The reason code of the denial, the same as the error code of the GraphQL channel.</summary>
    public const string Code = "TABLE_IN_QUARANTINE";

    internal static TableAccessDecision Apply(TableAccessDecision decision, AccessRequest request) =>
        !decision.IsAllowed || !request.Object.Table.Quarantined || request.Operation is not (AccessOperation.Read or AccessOperation.Execute) || request.Transport == AccessTransport.Discovery
            ? decision
            : TableAccessDecision.Denied(decision.Table, "The table is quarantined because its data quality tests failed.") with
            {
                Reasons = [new DecisionReason(DecisionStep.Precondition, Code, "DataHealth", null)],
                EvaluatedByPdp = true
            };

    /// <summary>True when the caller may read the table and only its quarantine refuses the read.</summary>
    public static bool Denies(TableAccessDecision decision) => decision is { IsAllowed: false, Reasons: [{ Code: Code }] };
}
