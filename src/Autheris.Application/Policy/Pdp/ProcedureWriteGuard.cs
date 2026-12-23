namespace Autheris.Application.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Security;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The checks of a write procedure that run on top of its write grant: a procedure decides no rows, so a deny or a plugin restriction
/// that only applies to some rows refuses the call, and the schema contract and the authorization hooks apply as they do to a read.
/// </summary>
internal static class ProcedureWriteGuard
{
    /// <summary>The allowed decision (no columns, no rows) carrying the write grant when every check passes, otherwise the denial.</summary>
    internal static async ValueTask<TableAccessDecision> CheckAsync(
        AccessRequest request,
        ClaimsPrincipal principal,
        bool denyWithRowFilterApplies,
        TableWriteDecision writeGrant,
        ISchemaContractManager? contractManager,
        IAuthPluginHost? authorizationHooks,
        RowPolicyFactory? rowPolicies,
        IPAddress clientIp,
        CancellationToken ct)
    {
        var subject = request.Subject;
        var table = request.Object.Identifier;
        if (denyWithRowFilterApplies)
        {
            return TableAccessDecision.Denied(table, "Access denied: a DENY consent with a row filter applies to the product and cannot be enforced on a write procedure.") with
            {
                DenialKind = TableAccessDenialKind.ConsentDeny,
                Reasons = [new DecisionReason(DecisionStep.ExplicitDeny, "CONSENT_DENY", "Consent", null)],
                EvaluatedByPdp = true
            };
        }

        var query = new TableAccessQuery(
            subject.UserSid,
            subject.GroupSids,
            new HashSet<string>(subject.Roles, StringComparer.OrdinalIgnoreCase),
            request.Object,
            Claims: subject.Claims,
            RequestedColumns: request.Columns,
            ClientIp: clientIp,
            ObjectKind: FilterObjectKinds.Relation,
            AllUserSids: principal.GetAllUserSids(),
            Principal: principal);
        if (TableAccessPolicy.CheckSchemaContract(query, contractManager) is { } contractDenial)
        {
            return contractDenial with
            {
                Reasons = [new DecisionReason(DecisionStep.Precondition, "CONTRACT_DENY", "SchemaContract", null)],
                EvaluatedByPdp = true
            };
        }

        var result = TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: false);
        if (authorizationHooks is { HasAuthorizationHooks: true })
        {
            result = await TableAccessPolicy.ApplyAuthorizationHooksAsync(result, query, authorizationHooks, ct, rowPolicies).ConfigureAwait(false);
            if (!result.IsAllowed)
            {
                return result with { EvaluatedByPdp = true };
            }

            if (result.HasRowFilter)
            {
                return TableAccessDecision.Denied(table, "Access denied: an authorization plugin restricts rows, which a write procedure cannot enforce.") with { EvaluatedByPdp = true };
            }
        }

        return result with { WriteGrant = writeGrant, EvaluatedByPdp = true };
    }
}
