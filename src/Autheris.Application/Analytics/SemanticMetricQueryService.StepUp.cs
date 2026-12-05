namespace Autheris.Application.Analytics;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using TrinoSqlEngine.Governance;

public sealed partial class SemanticMetricQueryService
{
    private const int MaxStepUpCanonicalizationDepth = 256;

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
            AppendLengthPrefixed(sb, sortedMetrics[i]);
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
                AppendLengthPrefixed(sb, request.GroupBy[i]);
            }
        }

        // 3. TimeGranularity & Limit
        sb.Append("|grain=");
        AppendLengthPrefixedOrNull(sb, request.TimeGranularity);
        sb.Append("|limit=");
        sb.Append(request.Limit.HasValue ? request.Limit.Value.ToString(CultureInfo.InvariantCulture) : "null");

        // 4. Where / TypedWhere (predicate text + sorted type-tagged parameters or canonical typed filter AST)
        sb.Append("|where=");
        if (request.Where is { } where)
        {
            AppendTableFilterClause(sb, where);
        }
        else if (request.TypedWhere is { } typedWhere)
        {
            sb.Append("tw(");
            AppendTreeFilter(sb, typedWhere, depth: 0);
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
                AppendLengthPrefixed(sb, item.Column);
                sb.Append(':').Append(item.Descending ? "DESC" : "ASC");
            }
        }

        // 6. PreferredBackend (normalized) & SmallGroupStrategyOverride
        sb.Append("|backend=");
        AppendLengthPrefixed(sb, normalizedPreferredBackend ?? "auto");
        sb.Append("|strategy=");
        sb.Append(request.SmallGroupStrategyOverride.HasValue
            ? ((int)request.SmallGroupStrategyOverride.Value).ToString(CultureInfo.InvariantCulture)
            : "null");

        return sb.ToString();
    }

    private static void AppendTableFilterClause(StringBuilder sb, TableFilterClause where)
    {
        sb.Append("w(sql=");
        AppendLengthPrefixedOrNull(sb, where.SqlPredicate);
        sb.Append("|trino=");
        if (where.TrinoSqlFactory is { } factory)
        {
            AppendLengthPrefixedOrNull(sb, factory(static col => col));
        }
        else
        {
            sb.Append("null");
        }

        sb.Append("|params=");
        if (where.Parameters is not { Count: > 0 })
        {
            sb.Append("0:");
        }
        else
        {
            var sortedParams = where.Parameters
                .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .ThenBy(static kv => kv.Key, StringComparer.Ordinal)
                .ToList();
            sb.Append(sortedParams.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
            for (int i = 0; i < sortedParams.Count; i++)
            {
                if (i > 0) sb.Append(',');
                AppendLengthPrefixed(sb, sortedParams[i].Key);
                sb.Append('=');
                AppendTaggedValue(sb, sortedParams[i].Value, depth: 0);
            }
        }

        sb.Append(')');
    }

    private static void AppendTreeFilter(StringBuilder sb, TreeFilter filter, int depth)
    {
        if (depth > MaxStepUpCanonicalizationDepth)
        {
            throw new ArgumentException("Typed filter nesting depth exceeds maximum canonicalization limit.", nameof(filter));
        }

        switch (filter)
        {
            case TreeAndFilter and:
                sb.Append("and(").Append(and.Items.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
                for (int i = 0; i < and.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendTreeFilter(sb, and.Items[i], depth + 1);
                }

                sb.Append(')');
                break;

            case TreeOrFilter or:
                sb.Append("or(").Append(or.Items.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
                for (int i = 0; i < or.Items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendTreeFilter(sb, or.Items[i], depth + 1);
                }

                sb.Append(')');
                break;

            case TreeNotFilter not:
                sb.Append("not(");
                AppendTreeFilter(sb, not.Item, depth + 1);
                sb.Append(')');
                break;

            case TreeComparison cmp:
                sb.Append("cmp(col=");
                AppendLengthPrefixed(sb, cmp.Column);
                sb.Append("|op=").Append(cmp.Operator.ToString());
                sb.Append("|dk=").Append(cmp.DeclaredKind.HasValue ? cmp.DeclaredKind.Value.ToString() : "null");
                sb.Append("|null=").Append(cmp.BindNullOperand ? '1' : '0');
                sb.Append("|ci=").Append(cmp.CaseInsensitive ? '1' : '0');
                sb.Append("|val=");
                AppendTaggedValue(sb, cmp.Value, depth: 0);
                sb.Append(')');
                break;

            default:
                sb.Append("unknown(");
                AppendLengthPrefixed(sb, filter.GetType().FullName ?? filter.GetType().Name);
                sb.Append(')');
                break;
        }
    }

    private static void AppendTaggedValue(StringBuilder sb, object? value, int depth)
    {
        if (depth > 16)
        {
            throw new ArgumentException("Filter parameter value nesting depth exceeds maximum limit.", nameof(value));
        }

        switch (value)
        {
            case null:
                sb.Append("null");
                break;
            case PolicyValue pv:
                if (pv.Value is PolicyValue)
                {
                    throw new ArgumentException("Nested PolicyValue is not supported.", nameof(value));
                }

                sb.Append("pv:").Append(pv.Type.ToString()).Append(':');
                AppendTaggedValue(sb, pv.Value, depth + 1);
                break;
            case string s:
                sb.Append("str:");
                AppendLengthPrefixed(sb, s);
                break;
            case bool b:
                sb.Append(b ? "bool:1" : "bool:0");
                break;
            case sbyte i8:
                sb.Append("i8:").Append(i8.ToString(CultureInfo.InvariantCulture));
                break;
            case byte u8:
                sb.Append("u8:").Append(u8.ToString(CultureInfo.InvariantCulture));
                break;
            case short i16:
                sb.Append("i16:").Append(i16.ToString(CultureInfo.InvariantCulture));
                break;
            case ushort u16:
                sb.Append("u16:").Append(u16.ToString(CultureInfo.InvariantCulture));
                break;
            case int i32:
                sb.Append("i32:").Append(i32.ToString(CultureInfo.InvariantCulture));
                break;
            case uint u32:
                sb.Append("u32:").Append(u32.ToString(CultureInfo.InvariantCulture));
                break;
            case long i64:
                sb.Append("i64:").Append(i64.ToString(CultureInfo.InvariantCulture));
                break;
            case ulong u64:
                sb.Append("u64:").Append(u64.ToString(CultureInfo.InvariantCulture));
                break;
            case decimal dec:
                sb.Append("dec:").Append(dec.ToString(CultureInfo.InvariantCulture));
                break;
            case double f64:
                sb.Append("f64:").Append(BitConverter.DoubleToInt64Bits(f64).ToString(CultureInfo.InvariantCulture));
                break;
            case float f32:
                sb.Append("f32:").Append(BitConverter.SingleToInt32Bits(f32).ToString(CultureInfo.InvariantCulture));
                break;
            case DateTime dt:
                sb.Append("dt:")
                    .Append(dt.Ticks.ToString(CultureInfo.InvariantCulture))
                    .Append(':')
                    .Append(((int)dt.Kind).ToString(CultureInfo.InvariantCulture));
                break;
            case DateTimeOffset dto:
                sb.Append("dto:")
                    .Append(dto.UtcTicks.ToString(CultureInfo.InvariantCulture))
                    .Append(':')
                    .Append(dto.Offset.Ticks.ToString(CultureInfo.InvariantCulture));
                break;
            case DateOnly d:
                sb.Append("d:").Append(d.DayNumber.ToString(CultureInfo.InvariantCulture));
                break;
            case TimeOnly t:
                sb.Append("t:").Append(t.Ticks.ToString(CultureInfo.InvariantCulture));
                break;
            case TimeSpan ts:
                sb.Append("ts:").Append(ts.Ticks.ToString(CultureInfo.InvariantCulture));
                break;
            case Guid g:
                sb.Append("guid:").Append(g.ToString("N", CultureInfo.InvariantCulture));
                break;
            case byte[] bytes:
                sb.Append("bytes:")
                    .Append(bytes.Length.ToString(CultureInfo.InvariantCulture))
                    .Append(':')
                    .Append(Convert.ToHexString(bytes));
                break;
            case Enum e:
                sb.Append("enum:");
                AppendLengthPrefixed(sb, e.GetType().FullName ?? e.GetType().Name);
                sb.Append(':').Append(e.ToString("D"));
                break;
            case IEnumerable seq:
                var items = new List<object?>();
                foreach (var item in seq)
                {
                    items.Add(item);
                }

                sb.Append("list(").Append(items.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
                for (int i = 0; i < items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendTaggedValue(sb, items[i], depth + 1);
                }

                sb.Append(')');
                break;
            default:
                var typeName = value.GetType().FullName ?? value.GetType().Name;
                var text = Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
                sb.Append("obj:");
                AppendLengthPrefixed(sb, typeName);
                sb.Append(':');
                AppendLengthPrefixed(sb, text);
                break;
        }
    }

    private static void AppendLengthPrefixedOrNull(StringBuilder sb, string? value)
    {
        if (value is null)
        {
            sb.Append("null");
            return;
        }

        AppendLengthPrefixed(sb, value);
    }

    private static void AppendLengthPrefixed(StringBuilder sb, string value) =>
        sb.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
}
