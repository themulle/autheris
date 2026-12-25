namespace TrinoSqlEngine.Ast.Security;

using System;
using System.Globalization;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The value a database stores for a client value written to a column of a given catalog type, as far as it can be decided in memory
/// without depending on the dialect: an exact conversion is returned, a value that the column would round, truncate, reinterpret or
/// refuse (a fraction for an integer column, a text that does not parse, a value outside the range of the type) throws
/// <see cref="FormatException"/> or <see cref="OverflowException"/>, so a row check never judges a value the database would store differently.
/// <see cref="InsertCheckPolicy"/> evaluates the same rule inside the statement by casting to the native type (see <see cref="CatalogTypeMap"/>).
/// </summary>
internal static class CatalogValueNormalizer
{
    internal enum Kind { Unsupported, Text, Integer, Decimal, Float, Boolean, Uuid, Date, DateTime }

    public static Kind KindOf(string? catalogType)
    {
        if (string.IsNullOrWhiteSpace(catalogType)) return Kind.Unsupported;
        var lower = catalogType.Trim().ToLowerInvariant();
        if (lower.Contains("uuid", StringComparison.Ordinal) || lower.Contains("guid", StringComparison.Ordinal) || lower.StartsWith("uniqueidentifier", StringComparison.Ordinal))
        {
            return Kind.Uuid;
        }

        if (lower.Contains("timestamp", StringComparison.Ordinal) || lower.Contains("datetime", StringComparison.Ordinal))
        {
            return Kind.DateTime;
        }

        return BaseName(lower) switch
        {
            "char" or "nchar" or "varchar" or "nvarchar" or "character" or "text" or "ntext" or "string" or "clob" or "nclob" or "citext"
                or "varchar2" or "nvarchar2" or "bpchar" or "name" or "tinytext" or "mediumtext" or "longtext" => Kind.Text,
            "tinyint" or "smallint" or "int2" or "int" or "integer" or "int4" or "bigint" or "int8" or "long" or "serial" or "bigserial" or "smallserial" or "mediumint" => Kind.Integer,
            "decimal" or "numeric" or "number" or "dec" or "money" or "smallmoney" => Kind.Decimal,
            "float" or "real" or "double" or "float4" or "float8" or "binary_double" or "binary_float" => Kind.Float,
            "bool" or "boolean" or "bit" => Kind.Boolean,
            "date" => Kind.Date,
            _ => Kind.Unsupported
        };
    }

    /// <summary>True for the character types: the only kind whose comparison depends on a collation.</summary>
    public static bool IsText(string? catalogType) => KindOf(catalogType) == Kind.Text;

    private static string BaseName(string lower)
    {
        int end = lower.IndexOfAny(['(', ' ', '[']);
        return end < 0 ? lower : lower[..end];
    }

    public static object? Normalize(object? value, string? catalogType)
    {
        if (value is null or DBNull) return null;
        var kind = KindOf(catalogType);
        switch (kind)
        {
            case Kind.Text:
                return value switch
                {
                    string s => s,
                    char c => c.ToString(),
                    Guid g => g.ToString("D"),
                    _ => throw new FormatException()
                };
            case Kind.Integer:
                return NormalizeInteger(value, catalogType!);
            case Kind.Decimal:
                return NormalizeDecimal(value, catalogType!);
            case Kind.Float:
                return (double)ToDecimal(value);
            case Kind.Boolean:
                if (value is bool flag) return flag;
                var bit = ToDecimal(value);
                return bit is 0m or 1m ? bit == 1m : throw new FormatException();
            case Kind.Uuid:
                return value switch
                {
                    Guid g => g,
                    string s when Guid.TryParseExact(s, "D", out var parsed) => parsed,
                    _ => throw new FormatException()
                };
            case Kind.Date:
                if (value is string dateText && HasNonZeroOffset(dateText)) throw new FormatException();
                // The databases read a text with an offset differently for a date (and Oracle keeps a time of day): only a value
                // that is a plain date, or midnight at offset zero, is judged; any other form is refused.
                return ToTemporal(value) switch
                {
                    DateOnly d => d,
                    DateTime dt when dt.TimeOfDay == TimeSpan.Zero => DateOnly.FromDateTime(dt),
                    DateTimeOffset dto when dto.Offset == TimeSpan.Zero && dto.TimeOfDay == TimeSpan.Zero => DateOnly.FromDateTime(dto.DateTime),
                    _ => throw new FormatException()
                };
            case Kind.DateTime:
                if (value is string stampText && HasNonZeroOffset(stampText) && !IsZoneAware(catalogType!)) throw new FormatException();
                return ToTemporal(value) switch
                {
                    DateOnly d => d.ToDateTime(TimeOnly.MinValue),
                    DateTime dt => dt,
                    // A column without a zone ignores the offset of a text on some databases and applies it on others: refused unless the offset is zero.
                    DateTimeOffset dto when dto.Offset != TimeSpan.Zero && !IsZoneAware(catalogType!) => throw new FormatException(),
                    DateTimeOffset dto => dto,
                    _ => throw new FormatException()
                };
            default:
                throw new FormatException();
        }
    }

    private static bool HasNonZeroOffset(string text) =>
        text.Length >= 6 && text[^3] == ':' && text[^6] is '+' or '-' && !text.EndsWith("+00:00", StringComparison.Ordinal) && !text.EndsWith("-00:00", StringComparison.Ordinal);

    internal static bool IsZoneAware(string catalogType)
    {
        var lower = catalogType.Trim().ToLowerInvariant();
        return lower.Contains("datetimeoffset", StringComparison.Ordinal) || lower.Contains("timestamptz", StringComparison.Ordinal)
            || (lower.Contains("with time zone", StringComparison.Ordinal) && !lower.Contains("without time zone", StringComparison.Ordinal));
    }

    private static object ToTemporal(object value)
    {
        if (value is DateTime or DateTimeOffset or DateOnly) return value;
        if (value is string text && ClientBindFamilyCheck.TryConform(BindFamily.Temporal, text, ColumnTemporalKind.Unknown, out var conformed) && conformed is DateTime or DateTimeOffset or DateOnly)
        {
            return conformed!;
        }

        throw new FormatException();
    }

    private static decimal ToDecimal(object value) => value switch
    {
        sbyte or byte or short or ushort or int or uint or long or ulong => Convert.ToDecimal(value, CultureInfo.InvariantCulture),
        decimal d => d,
        float f when float.IsFinite(f) => (decimal)f,
        double d when double.IsFinite(d) => (decimal)d,
        string s when decimal.TryParse(s, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var parsed) => parsed,
        _ => throw new FormatException()
    };

    private static object NormalizeInteger(object value, string catalogType)
    {
        var number = ToDecimal(value);
        if (number != decimal.Truncate(number)) throw new FormatException();
        var (min, max) = BaseName(catalogType.Trim().ToLowerInvariant()) switch
        {
            "tinyint" => (0m, 255m),
            "smallint" or "int2" or "smallserial" => (-32768m, 32767m),
            "int" or "integer" or "int4" or "mediumint" or "serial" => (-2147483648m, 2147483647m),
            _ => (-9223372036854775808m, 9223372036854775807m)
        };
        if (number < min || number > max) throw new OverflowException();
        return (long)number;
    }

    private static object NormalizeDecimal(object value, string catalogType)
    {
        var number = ToDecimal(value);
        var lower = catalogType.Trim().ToLowerInvariant();
        int? scale = BaseName(lower) is "money" or "smallmoney" ? 4 : null;
        int open = lower.IndexOf('(', StringComparison.Ordinal);
        if (open >= 0)
        {
            var args = lower[(open + 1)..lower.IndexOf(')', open, StringComparison.Ordinal)].Split(',', StringSplitOptions.TrimEntries);
            scale = args.Length == 2 && int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var s) ? s : 0;
        }

        // The stored value is rounded to the scale of the column (away from zero, as the databases do).
        return scale is int places and <= 28 ? Math.Round(number, places, MidpointRounding.AwayFromZero) : number;
    }
}
