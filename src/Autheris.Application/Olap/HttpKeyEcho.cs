namespace Autheris.Application.Olap;

using System;
using System.Globalization;
using System.Text.Json;
using Autheris.Application.Services;

/// <summary>
/// Canonical key form of HTTP key binding (#2011 M-3): a driving key and the value an upstream echoes for it are compared in one
/// form. The echoed value is first converted to the CLR type of the driving key (an upstream echoes JSON text or numbers), then
/// both sides are formatted canonically: GUIDs (also GUID-shaped text) lower-case, decimals without trailing zeros, dates ISO and
/// instants as UTC ticks. A value that does not convert to the key type matches no key.
/// </summary>
internal static class HttpKeyEcho
{
    /// <summary>The canonical text of a driving key.</summary>
    public static string KeyText(object key) => key switch
    {
        string s => Guid.TryParseExact(s, "D", out var guidText) ? guidText.ToString("D") : s,
        Guid g => g.ToString("D"),
        DateOnly d => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        DateTime dt => InstantText(AsUtc(dt)),
        DateTimeOffset dto => InstantText(dto.UtcDateTime),
        decimal m => DecimalText(m),
        byte or sbyte or short or ushort or int or uint or long or ulong => DecimalText(Convert.ToDecimal(key, CultureInfo.InvariantCulture)),
        double or float => FloatingText(Convert.ToDouble(key, CultureInfo.InvariantCulture)),
        _ => DeclarativeHttpDataSourceExecutor.FormatArgumentValue(key),
    };

    /// <summary>The canonical text of an echoed value read as the type of <paramref name="keyType"/>; null when it does not convert.</summary>
    public static string? EchoText(object echoed, Type keyType)
    {
        if (echoed is JsonElement element)
        {
            echoed = element.ValueKind switch
            {
                JsonValueKind.String => element.GetString()!,
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number => element.GetRawText(),
                _ => element.GetRawText(),
            };
        }

        if (echoed.GetType() == keyType || keyType == typeof(string))
        {
            return KeyText(echoed);
        }

        var converted = ToKeyType(echoed, keyType);
        return converted is null ? null : KeyText(converted);
    }

    private static object? ToKeyType(object echoed, Type keyType)
    {
        if (keyType == typeof(Guid))
        {
            return echoed is string s && Guid.TryParse(s, out var g) ? g : null;
        }

        if (keyType == typeof(DateOnly))
        {
            return ToDateOnly(echoed);
        }

        if (keyType == typeof(DateTime) || keyType == typeof(DateTimeOffset))
        {
            return ToInstant(echoed);
        }

        if (IsNumeric(keyType))
        {
            return ToNumber(echoed);
        }

        if (keyType == typeof(bool))
        {
            return echoed switch
            {
                bool b => b,
                string s when bool.TryParse(s, out var parsed) => parsed,
                _ => null,
            };
        }

        return null;
    }

    private static object? ToDateOnly(object echoed)
    {
        switch (echoed)
        {
            case DateOnly d:
                return d;
            case DateTime dt when dt.TimeOfDay == TimeSpan.Zero:
                return DateOnly.FromDateTime(dt);
            case DateTimeOffset dto when dto.TimeOfDay == TimeSpan.Zero:
                return DateOnly.FromDateTime(dto.DateTime);
            case string s when DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed):
                return parsed;
            case string s when DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var instant)
                && instant.TimeOfDay == TimeSpan.Zero:
                return DateOnly.FromDateTime(instant.DateTime);
            default:
                return null;
        }
    }

    private static object? ToInstant(object echoed) => echoed switch
    {
        DateTime dt => AsUtc(dt),
        DateTimeOffset dto => dto,
        DateOnly d => d.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc),
        string s when DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed) => parsed,
        _ => null,
    };

    private static object? ToNumber(object echoed) => echoed switch
    {
        string s when decimal.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var m) => m,
        string s when double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
        string => null,
        _ when IsNumeric(echoed.GetType()) => echoed,
        _ => null,
    };

    private static bool IsNumeric(Type type) =>
        type == typeof(decimal) || type == typeof(double) || type == typeof(float) ||
        type == typeof(byte) || type == typeof(sbyte) || type == typeof(short) || type == typeof(ushort) ||
        type == typeof(int) || type == typeof(uint) || type == typeof(long) || type == typeof(ulong);

    /// <summary>A key without a kind is read as UTC, like an echoed instant without an offset.</summary>
    private static DateTime AsUtc(DateTime dt) => dt.Kind switch
    {
        DateTimeKind.Utc => dt,
        DateTimeKind.Local => dt.ToUniversalTime(),
        _ => DateTime.SpecifyKind(dt, DateTimeKind.Utc),
    };

    private static string InstantText(DateTime utc) => utc.Ticks.ToString(CultureInfo.InvariantCulture);

    /// <summary>A decimal without trailing zeros (1.50 and 1.5 are one key).</summary>
    private static string DecimalText(decimal value) =>
        (value / 1.000000000000000000000000000000000m).ToString(CultureInfo.InvariantCulture);

    /// <summary>A floating value that a decimal represents exactly shares the decimal form, so 2.0 matches the integer key 2.</summary>
    private static string FloatingText(double value)
    {
        if (double.IsFinite(value) && Math.Abs(value) < 7.9e27)
        {
            var asDecimal = (decimal)value;
            if ((double)asDecimal == value)
            {
                return DecimalText(asDecimal);
            }
        }

        return value.ToString("R", CultureInfo.InvariantCulture);
    }
}
