namespace Autheris.Application.Policy.Pdp;

using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using TrinoSqlEngine.Governance;

/// <summary>Row policies of one table that cannot be combined deny that table; the other tables of a batch are decided on their own.</summary>
internal static class RowPolicyConflict
{
    public const string ReasonCode = "ROW_POLICY_CONFLICT";

    public static async ValueTask<TableAccessDecision> DenyAsync(TableIdentifier table, ValueTask<TableAccessDecision> decision)
    {
        try
        {
            return await decision.ConfigureAwait(false);
        }
        catch (PolicyConflictException)
        {
            return TableAccessDecision.Denied(table, "Access denied: the row policies of the table cannot be combined.") with
            {
                DenialKind = TableAccessDenialKind.Policy,
                Reasons = [new DecisionReason(DecisionStep.DefaultDeny, ReasonCode, "RowScope", null)],
                EvaluatedByPdp = true
            };
        }
    }
}
