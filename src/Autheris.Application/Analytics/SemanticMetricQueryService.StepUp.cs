namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Application.Security;

public sealed partial class SemanticMetricQueryService
{
    internal static string BuildStepUpPayload(MetricQueryRequest request, string? normalizedPreferredBackend)
    {
        ArgumentNullException.ThrowIfNull(request);

        var sb = new StringBuilder(256);

        // 1. Metrics (canonicalized order)
        sb.Append("metrics=");
        var sortedMetrics = request.Metrics
            .OrderBy(static m => m, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static m => m, StringComparer.Ordinal)
            .ToList();
        sb.Append(sortedMetrics.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
        for (int i = 0; i < sortedMetrics.Count; i++)
        {
            if (i > 0) sb.Append(',');
            StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, sortedMetrics[i]);
        }

        // 2. GroupBy (order preserved)
        sb.Append("|groups=");
        if (request.GroupBy is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(request.GroupBy.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < request.GroupBy.Count; i++)
            {
                if (i > 0) sb.Append(',');
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, request.GroupBy[i]);
            }
        }

        // 3. TimeGranularity & Limit
        sb.Append("|grain=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, request.TimeGranularity);
        sb.Append("|limit=");
        sb.Append(request.Limit.HasValue ? request.Limit.Value.ToString(CultureInfo.InvariantCulture) : "null");

        // 4. Where / TypedWhere (predicate text + sorted type-tagged parameters or canonical typed filter AST)
        sb.Append("|where=");
        if (request.Where is { } where)
        {
            StepUpPayloadCanonicalizer.AppendTableFilterClause(sb, where);
        }
        else if (request.TypedWhere is { } typedWhere)
        {
            sb.Append("tw(");
            StepUpPayloadCanonicalizer.AppendTreeFilter(sb, typedWhere, depth: 0);
            sb.Append(')');
        }
        else
        {
            sb.Append("none");
        }

        // 5. OrderBy (order preserved with directions)
        sb.Append("|order=");
        if (request.OrderBy is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(request.OrderBy.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < request.OrderBy.Count; i++)
            {
                if (i > 0) sb.Append(',');
                var item = request.OrderBy[i];
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, item.Column);
                sb.Append(':').Append(item.Descending ? "DESC" : "ASC");
            }
        }

        // 6. PreferredBackend (normalized) & SmallGroupStrategyOverride
        sb.Append("|backend=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, normalizedPreferredBackend ?? "auto");
        sb.Append("|strategy=");
        sb.Append(request.SmallGroupStrategyOverride.HasValue
            ? ((int)request.SmallGroupStrategyOverride.Value).ToString(CultureInfo.InvariantCulture)
            : "null");

        return sb.ToString();
    }
}
