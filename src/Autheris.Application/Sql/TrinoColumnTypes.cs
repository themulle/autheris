namespace Autheris.Application.Sql;

using System;
using System.Collections.Generic;
using System.Globalization;

/// <summary>
/// A Trino column type: the type string (<c>decimal(18,2)</c>) plus the parts of the client type signature
/// (<c>rawType</c> and its numeric arguments).
/// </summary>
public sealed record TrinoColumnType(string Name, string RawType, IReadOnlyList<long> Arguments)
{
    /// <summary>The unbounded <c>varchar</c>, also the type of every column that cannot be mapped.</summary>
    public static readonly TrinoColumnType Varchar = new("varchar", "varchar", [UnboundedVarcharLength]);

    internal const long UnboundedVarcharLength = 2147483647;
}

/// <summary>
/// WebSQL findings 2.2: maps the CLR types of a result to Trino types and encodes the values the way the Trino client
/// protocol does (numbers and booleans as JSON values; decimal, date, time and timestamp as strings in Trino format;
/// varbinary as Base64). A column whose values do not all fit the mapped type is announced as <c>varchar</c>.
/// </summary>
public static class TrinoColumnTypes
{
    private const int TimestampPrecision = 3;
    private const int MaxDecimalPrecision = 38;

    private static readonly TrinoColumnType Boolean = Simple("boolean");
    private static readonly TrinoColumnType TinyInt = Simple("tinyint");
    private static readonly TrinoColumnType SmallInt = Simple("smallint");
    private static readonly TrinoColumnType Integer = Simple("integer");
    private static readonly TrinoColumnType BigInt = Simple("bigint");
    private static readonly TrinoColumnType Real = Simple("real");
    private static readonly TrinoColumnType Double = Simple("double");
    private static readonly TrinoColumnType Date = Simple("date");
    private static readonly TrinoColumnType Uuid = Simple("uuid");
    private static readonly TrinoColumnType Varbinary = Simple("varbinary");
    private static readonly TrinoColumnType Time = new($"time({TimestampPrecision})", "time", [TimestampPrecision]);
    private static readonly TrinoColumnType Timestamp = new($"timestamp({TimestampPrecision})", "timestamp", [TimestampPrecision]);
    private static readonly TrinoColumnType TimestampWithTimeZone =
        new($"timestamp({TimestampPrecision}) with time zone", "timestamp with time zone", [TimestampPrecision]);

    /// <summary>Trino type of <paramref name="column"/>; <paramref name="values"/> are the column's values in the result.</summary>
    public static TrinoColumnType Map(SqlResultColumn column, IEnumerable<object?> values)
    {
        ArgumentNullException.ThrowIfNull(column);
        ArgumentNullException.ThrowIfNull(values);

        Type? clrType = column.ClrType;
        int? precision = column.NumericPrecision;
        int? scale = column.NumericScale;
        if (clrType == null)
        {
            (clrType, var parsedPrecision, var parsedScale) = ResolveDeclaredType(column.DataTypeName, values);
            precision ??= parsedPrecision;
            scale ??= parsedScale;
            if (clrType == null)
            {
                return TrinoColumnType.Varchar;
            }
        }

        // Every value must have the reported type.
        int maxScale = 0;
        bool hasTimeOfDay = false;
        foreach (var value in values)
        {
            if (value is null or DBNull)
            {
                continue;
            }

            if (value.GetType() != clrType)
            {
                return TrinoColumnType.Varchar;
            }

            if (value is decimal d)
            {
                maxScale = Math.Max(maxScale, d.Scale);
            }

            // A source "date" that carries a time of day (an Oracle DATE) is a timestamp.
            if (value is DateTime stamp && stamp.TimeOfDay != TimeSpan.Zero)
            {
                hasTimeOfDay = true;
            }

            // SQLA-18: a duration outside [0, 24h) (a PostgreSQL interval) is not a time of day; the whole column is sent as text.
            if (value is TimeSpan span && (span < TimeSpan.Zero || span >= TimeSpan.FromHours(24)))
            {
                return TrinoColumnType.Varchar;
            }
        }

        string dataTypeName = column.DataTypeName ?? string.Empty;
        if (clrType == typeof(TimeSpan) && dataTypeName.Contains("interval", StringComparison.OrdinalIgnoreCase))
        {
            return TrinoColumnType.Varchar;
        }

        return clrType switch
        {
            _ when clrType == typeof(bool) => Boolean,
            _ when clrType == typeof(sbyte) => TinyInt,
            _ when clrType == typeof(byte) || clrType == typeof(short) => SmallInt,
            _ when clrType == typeof(ushort) || clrType == typeof(int) => Integer,
            _ when clrType == typeof(uint) || clrType == typeof(long) => BigInt,
            _ when clrType == typeof(float) => Real,
            _ when clrType == typeof(double) => Double,
            _ when clrType == typeof(decimal) => Decimal(precision, scale, maxScale),
            _ when clrType == typeof(string) || clrType == typeof(char) => TrinoColumnType.Varchar,
            _ when clrType == typeof(DateOnly) => Date,
            _ when clrType == typeof(DateTime) && !hasTimeOfDay && dataTypeName.Equals("date", StringComparison.OrdinalIgnoreCase) => Date,
            _ when clrType == typeof(DateTime) && dataTypeName.Contains("with time zone", StringComparison.OrdinalIgnoreCase) => TimestampWithTimeZone,
            _ when clrType == typeof(DateTime) => Timestamp,
            _ when clrType == typeof(DateTimeOffset) => TimestampWithTimeZone,
            _ when clrType == typeof(TimeSpan) || clrType == typeof(TimeOnly) => Time,
            _ when clrType == typeof(Guid) => Uuid,
            _ when clrType == typeof(byte[]) => Varbinary,
            _ => TrinoColumnType.Varchar
        };
    }

    /// <summary>The value of a column of type <paramref name="type"/> in Trino's JSON encoding.</summary>
    public static object? Encode(object? value, TrinoColumnType type)
    {
        ArgumentNullException.ThrowIfNull(type);

        return value switch
        {
            null or DBNull => null,
            double d when !double.IsFinite(d) => d.ToString(CultureInfo.InvariantCulture),
            float f when !float.IsFinite(f) => f.ToString(CultureInfo.InvariantCulture),
            decimal m => m.ToString(CultureInfo.InvariantCulture),
            DateTime dt when type.RawType == "date" => dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            DateTime dt when type.RawType == "timestamp with time zone" => FormatWithZone(new DateTimeOffset(
                dt.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(dt, DateTimeKind.Utc) : dt.ToUniversalTime())),
            DateTime dt => dt.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
            DateTimeOffset dto => FormatWithZone(dto),
            DateOnly date => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            TimeSpan ts when type.RawType == "varchar" => ts.ToString("c", CultureInfo.InvariantCulture),
            TimeSpan ts => ts.ToString(@"hh\:mm\:ss\.fff", CultureInfo.InvariantCulture),
            TimeOnly t => t.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture),
            Guid g => g.ToString("D"),
            byte[] bytes => Convert.ToBase64String(bytes),
            IFormattable formattable when type.RawType == "varchar" => formattable.ToString(null, CultureInfo.InvariantCulture),
            _ => value
        };
    }

    private static string FormatWithZone(DateTimeOffset value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.fff zzz", CultureInfo.InvariantCulture);

    private static TrinoColumnType Decimal(int? precision, int? scale, int observedScale)
    {
        // Providers report 255 or 0 when the precision is unknown (PostgreSQL numeric without precision).
        bool known = precision is > 0 and <= MaxDecimalPrecision && scale is >= 0 && scale <= precision;
        long p = known ? precision!.Value : MaxDecimalPrecision;
        long s = known ? scale!.Value : Math.Min(observedScale, MaxDecimalPrecision);
        return new TrinoColumnType(
            string.Create(CultureInfo.InvariantCulture, $"decimal({p},{s})"), "decimal", [p, s]);
    }

    private static TrinoColumnType Simple(string name) => new(name, name, []);

    private static (Type? ClrType, int? Precision, int? Scale) ResolveDeclaredType(string? dataTypeName, IEnumerable<object?> values)
    {
        if (string.IsNullOrWhiteSpace(dataTypeName))
        {
            return (null, null, null);
        }

        string lower = dataTypeName.Trim().ToLowerInvariant();
        if (lower.Contains("interval", StringComparison.Ordinal))
        {
            return (typeof(string), null, null);
        }

        int splitIdx = lower.IndexOfAny(['(', '[', ' ']);
        string baseType = splitIdx >= 0 ? lower[..splitIdx] : lower;

        if (lower.Contains("with time zone", StringComparison.Ordinal) || baseType is "datetimeoffset" or "timestamptz")
        {
            return (typeof(DateTimeOffset), null, null);
        }

        return baseType switch
        {
            "bit" or "bool" or "boolean" => (typeof(bool), null, null),
            "tinyint" => (typeof(sbyte), null, null),
            "smallint" or "int2" => (typeof(short), null, null),
            "int" or "integer" or "int4" => (typeof(int), null, null),
            "bigint" or "int8" or "long" => (typeof(long), null, null),
            "real" or "float4" => (typeof(float), null, null),
            "float" or "double" or "float8" => (typeof(double), null, null),
            "decimal" or "numeric" or "money" or "smallmoney" => ResolveDecimalType(lower),
            "date" => ResolveDateType(values),
            "datetime" or "datetime2" or "smalldatetime" or "timestamp" => (typeof(DateTime), null, null),
            "time" => (typeof(TimeOnly), null, null),
            "uniqueidentifier" or "uuid" or "guid" => (typeof(Guid), null, null),
            "varbinary" or "binary" or "bytea" or "blob" or "image" => (typeof(byte[]), null, null),
            _ => (null, null, null)
        };
    }

    private static (Type? ClrType, int? Precision, int? Scale) ResolveDateType(IEnumerable<object?> values)
    {
        foreach (var value in values)
        {
            if (value is DateTime)
            {
                return (typeof(DateTime), null, null);
            }
        }

        return (typeof(DateOnly), null, null);
    }

    private static (Type? ClrType, int? Precision, int? Scale) ResolveDecimalType(string lower)
    {
        int open = lower.IndexOf('(', StringComparison.Ordinal);
        if (open >= 0)
        {
            var rest = lower.AsSpan(open + 1);
            int closeOffset = rest.IndexOf(')');
            if (closeOffset > 0)
            {
                var inner = rest[..closeOffset];
                int comma = inner.IndexOf(',');
                if (comma < 0 && int.TryParse(inner.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int pOnly))
                {
                    return (typeof(decimal), pOnly, 0);
                }

                if (comma > 0 &&
                    int.TryParse(inner[..comma].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) &&
                    int.TryParse(inner[(comma + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int s))
                {
                    return (typeof(decimal), p, s);
                }
            }
        }

        return (typeof(decimal), null, null);
    }
}
