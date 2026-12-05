namespace Autheris.Application.Security;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using TrinoSqlEngine.Governance;

/// <summary>
/// Injective, culture-invariant canonical text for human-in-the-loop step-up payloads. Every string is length-prefixed, every value
/// is type-tagged, and maps are rendered in a sorted order, so two different requests can never share a payload.
/// </summary>
internal static class StepUpPayloadCanonicalizer
{
    internal const int MaxTreeDepth = 256;

    internal static void AppendTableFilterClause(StringBuilder sb, TableFilterClause where)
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
        AppendSortedTaggedMap(sb, where.Parameters);

        sb.Append(')');
    }

    /// <summary>
    /// Appends a parameter map as <c>n:key=value,...</c>: sorted by key (OrdinalIgnoreCase, then Ordinal), keys length-prefixed and
    /// values type-tagged. A null or empty map renders as <c>0:</c>.
    /// </summary>
    internal static void AppendSortedTaggedMap(StringBuilder sb, IReadOnlyDictionary<string, object?>? map)
    {
        if (map is not { Count: > 0 })
        {
            sb.Append("0:");
            return;
        }

        var sorted = map
            .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static kv => kv.Key, StringComparer.Ordinal)
            .ToList();
        sb.Append(sorted.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
        for (int i = 0; i < sorted.Count; i++)
        {
            if (i > 0) sb.Append(',');
            AppendLengthPrefixed(sb, sorted[i].Key);
            sb.Append('=');
            AppendTaggedValue(sb, sorted[i].Value, depth: 0);
        }
    }

    internal static void AppendTreeFilter(StringBuilder sb, TreeFilter filter, int depth = 0)
    {
        if (depth > MaxTreeDepth)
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

    internal static void AppendTaggedValue(StringBuilder sb, object? value, int depth = 0)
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
            case char ch:
                sb.Append("chr:").Append(((int)ch).ToString(CultureInfo.InvariantCulture));
                break;
            case Int128 i128:
                sb.Append("i128:").Append(i128.ToString(CultureInfo.InvariantCulture));
                break;
            case UInt128 u128:
                sb.Append("u128:").Append(u128.ToString(CultureInfo.InvariantCulture));
                break;
            case System.Numerics.BigInteger big:
                sb.Append("big:").Append(big.ToString(CultureInfo.InvariantCulture));
                break;
            case DBNull:
                sb.Append("dbnull");
                break;
            case System.Text.Json.JsonElement je:
                sb.Append("json:").Append(je.ValueKind.ToString()).Append(':');
                AppendLengthPrefixed(sb, je.GetRawText());
                break;
            case IDictionary dict:
                var entries = new List<(string Key, object? Value)>(dict.Count);
                foreach (DictionaryEntry entry in dict)
                {
                    if (entry.Key is not string key)
                    {
                        throw new InvalidOperationException("Step-up parameter value type is not supported for canonicalization.");
                    }

                    entries.Add((key, entry.Value));
                }

                entries.Sort(static (x, y) =>
                {
                    var c = StringComparer.OrdinalIgnoreCase.Compare(x.Key, y.Key);
                    return c != 0 ? c : StringComparer.Ordinal.Compare(x.Key, y.Key);
                });
                sb.Append("map(").Append(entries.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
                for (int i = 0; i < entries.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    AppendLengthPrefixed(sb, entries[i].Key);
                    sb.Append('=');
                    AppendTaggedValue(sb, entries[i].Value, depth + 1);
                }

                sb.Append(')');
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
                // Fail closed: a type without an explicit, injective tag must never be rendered through a lossy text conversion.
                throw new InvalidOperationException("Step-up parameter value type is not supported for canonicalization.");
        }
    }

    /// <summary>Appends <c>n:lp,lp,...</c> (optionally sorted OrdinalIgnoreCase, then Ordinal) or <c>null</c> for a null list.</summary>
    internal static void AppendLengthPrefixedList(StringBuilder sb, IReadOnlyList<string>? values, bool sorted)
    {
        if (values is null)
        {
            sb.Append("null");
            return;
        }

        IReadOnlyList<string> items = values;
        if (sorted)
        {
            items = values
                .OrderBy(static v => v, StringComparer.OrdinalIgnoreCase)
                .ThenBy(static v => v, StringComparer.Ordinal)
                .ToList();
        }

        sb.Append(items.Count.ToString(CultureInfo.InvariantCulture)).Append(':');
        for (int i = 0; i < items.Count; i++)
        {
            if (i > 0) sb.Append(',');
            AppendLengthPrefixed(sb, items[i]);
        }
    }

    /// <summary>Appends the invariant decimal text of <paramref name="value"/> or <c>null</c>.</summary>
    internal static void AppendIntOrNull(StringBuilder sb, int? value) =>
        sb.Append(value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "null");

    internal static void AppendLengthPrefixedOrNull(StringBuilder sb, string? value)
    {
        if (value is null)
        {
            sb.Append("null");
            return;
        }

        AppendLengthPrefixed(sb, value);
    }

    internal static void AppendLengthPrefixed(StringBuilder sb, string value) =>
        sb.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
}
