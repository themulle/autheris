using System.Globalization;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;

namespace Autheris.Application.Services;

public sealed partial class GatewayExecutionService
{
    /// <summary>
    /// Canonical, injective text of a flat table read for the step-up ticket binding. It covers the table, fields, filter predicate and
    /// parameter values, order, paging, total-count flag and query arguments. The text is only ever hashed.
    /// </summary>
    internal static string BuildTableStepUpPayload(
        TableIdentifier table,
        IReadOnlyList<string>? requestedFields,
        TableFilterClause? filter,
        IReadOnlyList<TableOrderBy>? orderBy,
        int? first,
        int? after,
        bool countTotal,
        IReadOnlyDictionary<string, object?>? queryArguments)
    {
        var sb = new StringBuilder(256);
        sb.Append("v2|t=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, table.ToString());

        sb.Append("|f=");
        if (requestedFields is { Count: > 0 })
        {
            StepUpPayloadCanonicalizer.AppendLengthPrefixedList(sb, requestedFields, sorted: true);
        }
        else
        {
            sb.Append('*');
        }

        sb.Append("|w=");
        if (filter is null)
        {
            sb.Append("none");
        }
        else
        {
            StepUpPayloadCanonicalizer.AppendTableFilterClause(sb, filter);
        }

        sb.Append("|o=");
        if (orderBy is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(orderBy.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < orderBy.Count; i++)
            {
                if (i > 0) sb.Append(',');
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, orderBy[i].Column);
                sb.Append(':').Append(orderBy[i].Descending ? "DESC" : "ASC");
            }
        }

        sb.Append("|first=");
        StepUpPayloadCanonicalizer.AppendIntOrNull(sb, first);
        sb.Append("|after=");
        StepUpPayloadCanonicalizer.AppendIntOrNull(sb, after);
        sb.Append("|count=").Append(countTotal ? '1' : '0');
        sb.Append("|args=");
        StepUpPayloadCanonicalizer.AppendSortedTaggedMap(sb, queryArguments);
        return sb.ToString();
    }
}
