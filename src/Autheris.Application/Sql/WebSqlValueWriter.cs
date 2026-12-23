namespace Autheris.Application.Sql;

using System;
using System.Globalization;
using System.Text.Json;

/// <summary>
/// Writes provider values as JSON for WebSQL result streams. All formatting is culture-invariant
/// with fixed ISO formats.
/// </summary>
public static class WebSqlValueWriter
{
    private const string TimestampFormat = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'";
    private const string LocalTimestampFormat = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF";
    private const string DateFormat = "yyyy-MM-dd";
    private const string TimeFormat = "HH:mm:ss.FFFFFFF";

    /// <summary>The deepest nesting of array values written as JSON arrays; a deeper value is written as null.</summary>
    private const int MaxArrayDepth = 8;

    public static void Write(Utf8JsonWriter writer, object? val) => Write(writer, val, 0);

    private static void Write(Utf8JsonWriter writer, object? val, int depth)
    {
        if (val is null or DBNull)
        {
            writer.WriteNullValue();
            return;
        }

        switch (val)
        {
            case bool b:
                writer.WriteBooleanValue(b);
                break;
            case sbyte sb:
                writer.WriteNumberValue(sb);
                break;
            case byte by:
                writer.WriteNumberValue(by);
                break;
            case short s:
                writer.WriteNumberValue(s);
                break;
            case int i:
                writer.WriteNumberValue(i);
                break;
            case long l:
                writer.WriteNumberValue(l);
                break;
            case ushort us:
                writer.WriteNumberValue(us);
                break;
            case uint ui:
                writer.WriteNumberValue(ui);
                break;
            case ulong ul:
                writer.WriteNumberValue(ul);
                break;
            case float f:
                if (float.IsFinite(f))
                {
                    writer.WriteNumberValue(f);
                }
                else
                {
                    writer.WriteStringValue(f.ToString(CultureInfo.InvariantCulture));
                }

                break;
            case double d:
                if (double.IsFinite(d))
                {
                    writer.WriteNumberValue(d);
                }
                else
                {
                    writer.WriteStringValue(d.ToString(CultureInfo.InvariantCulture));
                }

                break;
            case decimal dec:
                writer.WriteNumberValue(dec);
                break;
            case DateTime { Kind: DateTimeKind.Unspecified } local:
                // Zone-less timestamp (for example a convert_timezone result): a wall-clock value, not an instant.
                writer.WriteStringValue(local.ToString(LocalTimestampFormat, CultureInfo.InvariantCulture));
                break;
            case DateTime dt:
                writer.WriteStringValue(ToUtc(dt).ToString(TimestampFormat, CultureInfo.InvariantCulture));
                break;
            case DateTimeOffset dto:
                writer.WriteStringValue(dto.UtcDateTime.ToString(TimestampFormat, CultureInfo.InvariantCulture));
                break;
            case DateOnly date:
                writer.WriteStringValue(date.ToString(DateFormat, CultureInfo.InvariantCulture));
                break;
            case TimeOnly time:
                writer.WriteStringValue(time.ToString(TimeFormat, CultureInfo.InvariantCulture));
                break;
            case TimeSpan ts:
                writer.WriteStringValue(ts.ToString("c", CultureInfo.InvariantCulture));
                break;
            case Guid g:
                writer.WriteStringValue(g.ToString("D", CultureInfo.InvariantCulture));
                break;
            case byte[] bytes:
                writer.WriteBase64StringValue(bytes);
                break;
            case string str:
                writer.WriteStringValue(str);
                break;
            case System.Collections.IEnumerable items when val is not System.Collections.IDictionary:
                if (depth >= MaxArrayDepth)
                {
                    writer.WriteNullValue();
                    break;
                }

                // A database array column (for example a PostgreSQL int[]) is a JSON array of its elements under the same value rules.
                writer.WriteStartArray();
                foreach (var item in items)
                {
                    Write(writer, item, depth + 1);
                }

                writer.WriteEndArray();
                break;
            case IFormattable formattable:
                writer.WriteStringValue(formattable.ToString(null, CultureInfo.InvariantCulture));
                break;
            default:
                WriteFallback(writer, val);
                break;
        }
    }

    private static DateTime ToUtc(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc),
    };

    private static void WriteFallback(Utf8JsonWriter writer, object val)
    {
        var text = Convert.ToString(val, CultureInfo.InvariantCulture);
        if (text is null || string.Equals(text, val.GetType().ToString(), StringComparison.Ordinal))
        {
            // Default Object.ToString() would leak the CLR type name.
            writer.WriteNullValue();
            return;
        }

        writer.WriteStringValue(text);
    }
}
