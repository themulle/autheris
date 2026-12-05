namespace Autheris.Application.Analytics;

using System.Globalization;
using System.Text;
using Autheris.Application.Security;

public sealed partial class GovernedAggregationService
{
    /// <summary>
    /// Canonical, injective text of an aggregation request for the step-up ticket binding. It excludes only the transport label, the
    /// consent bypass flag and the pre-evaluated decision, which do not change what data is read. The text is only ever hashed.
    /// </summary>
    internal static string BuildAggregationStepUpPayload(AggregationQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);

        var sb = new StringBuilder(256);
        sb.Append("v2|t=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, query.Table.ToString());

        sb.Append("|groups=");
        StepUpPayloadCanonicalizer.AppendLengthPrefixedList(sb, query.GroupBy, sorted: false);

        sb.Append("|aggs=");
        if (query.Aggregates is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(query.Aggregates.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < query.Aggregates.Count; i++)
            {
                if (i > 0) sb.Append(',');
                var agg = query.Aggregates[i];
                sb.Append(((int)agg.Function).ToString(CultureInfo.InvariantCulture)).Append(':');
                StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, agg.Column);
                sb.Append(':');
                StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, agg.Alias);
            }
        }

        sb.Append("|w=");
        if (query.Where is null)
        {
            sb.Append("none");
        }
        else
        {
            StepUpPayloadCanonicalizer.AppendTableFilterClause(sb, query.Where);
        }

        sb.Append("|o=");
        if (query.OrderBy is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(query.OrderBy.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < query.OrderBy.Count; i++)
            {
                if (i > 0) sb.Append(',');
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, query.OrderBy[i].Column);
                sb.Append(':').Append(query.OrderBy[i].Descending ? "DESC" : "ASC");
            }
        }

        sb.Append("|limit=");
        StepUpPayloadCanonicalizer.AppendIntOrNull(sb, query.Limit);

        sb.Append("|buckets=");
        if (query.TimeBuckets is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append(query.TimeBuckets.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < query.TimeBuckets.Count; i++)
            {
                if (i > 0) sb.Append(',');
                var bucket = query.TimeBuckets[i];
                StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, bucket.Column);
                sb.Append(':').Append(((int)bucket.Interval).ToString(CultureInfo.InvariantCulture)).Append(':');
                StepUpPayloadCanonicalizer.AppendLengthPrefixedOrNull(sb, bucket.TimeZone);
            }
        }

        sb.Append("|mingroup=");
        StepUpPayloadCanonicalizer.AppendIntOrNull(sb, query.MinGroupSizeOverride);
        sb.Append("|strategy=");
        StepUpPayloadCanonicalizer.AppendIntOrNull(sb, query.SmallGroupStrategyOverride.HasValue ? (int)query.SmallGroupStrategyOverride.Value : null);
        return sb.ToString();
    }
}
