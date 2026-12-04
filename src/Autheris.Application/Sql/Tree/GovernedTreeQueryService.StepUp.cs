using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;

namespace Autheris.Application.Sql.Tree;

public sealed partial class GovernedTreeQueryService
{
    private readonly IHitLStepUpEnforcer? _hitlStepUpEnforcer;

    private async Task EnforceTreeStepUpAsync(
        ClaimsPrincipal? principal,
        string tenantId,
        string userSid,
        TreeQueryNode root,
        IReadOnlyDictionary<TableIdentifier, ResolvedTableAccess> resolved,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        CancellationToken ct)
    {
        if (_hitlStepUpEnforcer is null || resolved.Count == 0)
        {
            return;
        }

        string? suppliedHeaderTicket = null;
        if (requestHeaders != null)
        {
            foreach (var kv in requestHeaders)
            {
                if (string.Equals(kv.Key, HitLStepUpTicketContext.TicketHeaderName, StringComparison.OrdinalIgnoreCase) &&
                    kv.Value.Length > 0 && !string.IsNullOrWhiteSpace(kv.Value[0]))
                {
                    suppliedHeaderTicket = HitLStepUpTicketContext.NormalizeTicketId(kv.Value[0]);
                    break;
                }
            }
        }

        var targets = new List<HitLStepUpTableTarget>(resolved.Count);
        foreach (var kv in resolved)
        {
            targets.Add(new HitLStepUpTableTarget(kv.Key, kv.Value.Decision, kv.Value.Metadata));
        }

        var payload = BuildTreeStepUpPayload(root);
        await _hitlStepUpEnforcer.EnforceAsync(
            new HitLStepUpRequest(
                Surface: "http:graphql",
                Principal: principal,
                TenantId: tenantId,
                RequesterSid: userSid,
                Tables: targets,
                SuppliedTicketId: suppliedHeaderTicket,
                CanonicalPayload: payload),
            ct).ConfigureAwait(false);
    }

    private static string BuildTreeStepUpPayload(TreeQueryNode root)
    {
        var sb = new StringBuilder();
        AppendTreeSignature(sb, root);
        return sb.ToString();
    }

    private static void AppendTreeSignature(StringBuilder sb, TreeQueryNode node)
    {
        sb.Append(node.Table).Append('[');
        if (node.Columns.Count > 0)
        {
            sb.Append(string.Join(",", node.Columns.OrderBy(static c => c, StringComparer.OrdinalIgnoreCase)));
        }
        sb.Append("]|l=").Append(node.Limit).Append("|o=").Append(node.Offset);
        if (node.Where is not null)
        {
            sb.Append("|w=");
            AppendFilterSignature(sb, node.Where);
        }
        foreach (var rel in node.Relations.OrderBy(static r => r.ResponseKey, StringComparer.Ordinal))
        {
            sb.Append("|r=").Append(rel.ResponseKey).Append(':');
            AppendTreeSignature(sb, rel.Child);
        }
    }

    private static void AppendFilterSignature(StringBuilder sb, TreeFilter filter)
    {
        switch (filter)
        {
            case TreeAndFilter and:
                sb.Append("AND(");
                for (int i = 0; i < and.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendFilterSignature(sb, and.Items[i]);
                }
                sb.Append(')');
                break;
            case TreeOrFilter or:
                sb.Append("OR(");
                for (int i = 0; i < or.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendFilterSignature(sb, or.Items[i]);
                }
                sb.Append(')');
                break;
            case TreeNotFilter not:
                sb.Append("NOT(");
                AppendFilterSignature(sb, not.Item);
                sb.Append(')');
                break;
            case TreeComparison cmp:
                sb.Append(cmp.Column).Append(':').Append(cmp.Operator).Append(':').Append(cmp.Value);
                break;
            default:
                sb.Append(filter.GetType().Name);
                break;
        }
    }
}
