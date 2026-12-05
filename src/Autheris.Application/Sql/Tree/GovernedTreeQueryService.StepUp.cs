using System;
using System.Collections.Generic;
using System.Globalization;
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

    internal static string BuildTreeStepUpPayload(TreeQueryNode root)
    {
        ArgumentNullException.ThrowIfNull(root);
        var sb = new StringBuilder(256);
        sb.Append("v3|");
        AppendTreeSignature(sb, root);
        return sb.ToString();
    }

    private static void AppendTreeSignature(StringBuilder sb, TreeQueryNode node)
    {
        sb.Append("t=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, node.Table.ToString());
        sb.Append("|cols=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedList(sb, node.Columns, sorted: true);
        sb.Append("|l=").Append(node.Limit.ToString(CultureInfo.InvariantCulture))
            .Append("|off=").Append(node.Offset.ToString(CultureInfo.InvariantCulture));
        sb.Append("|o=").Append(node.OrderBy.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
        for (int i = 0; i < node.OrderBy.Count; i++)
        {
            if (i > 0) sb.Append(',');
            StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, node.OrderBy[i].Column);
            sb.Append(':').Append(node.OrderBy[i].Descending ? "DESC" : "ASC");
        }

        sb.Append("|w=");
        if (node.Where is null)
        {
            sb.Append("none");
        }
        else
        {
            StepUpPayloadCanonicalizer.AppendTreeFilter(sb, node.Where);
        }

        sb.Append("|args=");
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, node.OperationArguments);

        sb.Append("|rels=").Append(node.Relations.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
        foreach (var rel in node.Relations.OrderBy(static r => r.ResponseKey, StringComparer.Ordinal))
        {
            sb.Append("[k=");
            StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, rel.ResponseKey);
            sb.Append("|p=");
            StepUpPayloadCanonicalizer.AppendLengthPrefixedList(sb, rel.ParentColumns, sorted: false);
            sb.Append("|c=");
            StepUpPayloadCanonicalizer.AppendLengthPrefixedList(sb, rel.ChildColumns, sorted: false);
            sb.Append("|list=").Append(rel.IsList ? '1' : '0').Append('|');
            AppendTreeSignature(sb, rel.Child);
            sb.Append(']');
        }
    }
}
