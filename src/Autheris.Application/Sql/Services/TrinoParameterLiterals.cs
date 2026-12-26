namespace Autheris.Application.Sql.Services;

using System;
using System.Globalization;
using System.Linq;

/// <summary>
/// The literals a Trino client writes after <c>USING</c>, read into CLR values that are bound with their type. A value the gateway cannot
/// represent exactly is refused, never rounded.
/// </summary>
internal static class TrinoParameterLiterals
{
    private static readonly CultureInfo Culture = CultureInfo.InvariantCulture;

    private static readonly string[] TimestampFormats = ["yyyy-MM-dd HH:mm:ss.FFFFFFF", "yyyy-MM-dd HH:mm", "yyyy-MM-dd"];
    private static readonly string[] TimeFormats = ["HH:mm:ss.FFFFFFF", "HH:mm"];

    public static object Number(bool isDouble, string text)
    {
        if (isDouble)
        {
            return Double(text);
        }

        // digit groups (1_000) are accepted; hexadecimal, octal and binary spellings are not sent by a client and are refused
        text = text.Replace("_", string.Empty, StringComparison.Ordinal);
        return long.TryParse(text, NumberStyles.AllowLeadingSign, Culture, out var whole) ? whole : (object)Decimal(text);
    }

    public static byte[] Binary(string token)
    {
        // X'0a ff': the grammar admits spaces between the digits
        var digits = token[2..^1].Replace(" ", string.Empty, StringComparison.Ordinal);
        try
        {
            return Convert.FromHexString(digits);
        }
        catch (FormatException)
        {
            throw Invalid("VARBINARY");
        }
    }

    /// <summary>A literal with a type name in front, for example <c>BIGINT '5'</c> or <c>TIMESTAMP '2026-01-01 00:00:00 UTC'</c>.</summary>
    public static object Typed(string type, string text)
    {
        var name = type.ToUpperInvariant();
        if (name is "VARCHAR" or "CHAR")
        {
            return text;
        }

        text = text.Trim();
        switch (name)
        {
            case "TINYINT" or "SMALLINT" or "INTEGER" or "INT" or "BIGINT":
                var (low, high) = name switch
                {
                    "TINYINT" => (sbyte.MinValue, sbyte.MaxValue),
                    "SMALLINT" => (short.MinValue, short.MaxValue),
                    "BIGINT" => (long.MinValue, long.MaxValue),
                    _ => ((long)int.MinValue, (long)int.MaxValue)
                };
                return long.TryParse(text, NumberStyles.AllowLeadingSign, Culture, out var whole) && whole >= low && whole <= high ? whole : throw Invalid(name);
            case "REAL" or "DOUBLE":
                return Double(text);
            case "DECIMAL":
                return Decimal(text);
            case "BOOLEAN":
                return bool.TryParse(text, out var flag) ? flag : throw Invalid(name);
            case "UUID":
                return Guid.TryParseExact(text, "D", out var id) ? id : throw Invalid(name);
            case "DATE":
                return DateOnly.TryParseExact(text, "yyyy-MM-dd", Culture, DateTimeStyles.None, out var date) ? date : throw Invalid(name);
            case "TIME":
                return TimeOnly.TryParseExact(text, TimeFormats, Culture, DateTimeStyles.None, out var time) ? time : throw Invalid(name);
            case "TIMESTAMP":
                return Timestamp(text);
            default:
                throw TrinoStatementException.NotSupported($"A parameter of type {name}");
        }
    }

    private static double Double(string text) =>
        double.TryParse(text, NumberStyles.Float, Culture, out var value) && double.IsFinite(value) ? value : throw Invalid("DOUBLE");

    private static decimal Decimal(string text) =>
        decimal.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, Culture, out var value) &&
        // decimal.TryParse rounds digits beyond its precision
        value.ToString(Culture).TrimStart('-').Replace(".", string.Empty, StringComparison.Ordinal).TrimStart('0') ==
        text.TrimStart('-', '+').Replace(".", string.Empty, StringComparison.Ordinal).TrimStart('0')
            ? value
            : throw Invalid("DECIMAL");

    /// <summary>A timestamp without a zone, or with an offset (<c>+02:00</c>) or an IANA zone name after a space.</summary>
    private static object Timestamp(string text)
    {
        var zoneAt = text.Length > 11 && text.AsSpan(11).IndexOf(' ') is >= 0 and var space ? space + 11 : -1;
        var local = zoneAt < 0 ? text : text[..zoneAt];
        if (!DateTime.TryParseExact(local, TimestampFormats, Culture, DateTimeStyles.None, out var value))
        {
            throw Invalid("TIMESTAMP");
        }

        if (zoneAt < 0)
        {
            return value;
        }

        var zone = text[(zoneAt + 1)..].Trim();
        if (zone.StartsWith("UTC", StringComparison.Ordinal) && zone.Length > 3 && zone[3] is '+' or '-')
        {
            zone = zone[3..];
        }

        if (zone is ['+' or '-', ..])
        {
            return TimeSpan.TryParseExact(zone[1..], @"hh\:mm", Culture, out var offset) && offset <= TimeSpan.FromHours(14)
                ? new DateTimeOffset(value, zone[0] == '-' ? -offset : offset)
                : throw Invalid("TIMESTAMP");
        }

        if (zone.Length > 64 || !TimeZoneInfo.TryFindSystemTimeZoneById(zone, out var info) || (!info.HasIanaId && zone != "UTC") || info.IsInvalidTime(value))
        {
            throw Invalid("TIMESTAMP");
        }

        // a local time that occurs twice (end of daylight saving time) is the first of the two
        return new DateTimeOffset(value, info.IsAmbiguousTime(value) ? info.GetAmbiguousTimeOffsets(value).Max() : info.GetUtcOffset(value));
    }

    private static TrinoStatementException Invalid(string type) => new("INVALID_LITERAL", $"A parameter is not a valid {type} literal.");
}
