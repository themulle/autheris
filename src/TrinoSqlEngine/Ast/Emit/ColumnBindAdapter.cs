namespace TrinoSqlEngine.Ast.Emit;

using System;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

/// <summary>Coarse class of a cataloged column type (provider-neutral).</summary>
public enum ColumnTypeClass
{
    Unknown,
    /// <summary>nvarchar, nchar, ntext, nvarchar2, nclob.</summary>
    UnicodeText,
    /// <summary>varchar, char, text, varchar2, clob, citext.</summary>
    AnsiText,
    /// <summary>int, bigint, decimal, number, float ...</summary>
    Numeric,
    Other
}

/// <summary>Whether a cataloged temporal column type carries a time zone (decides the typed bind of an offset timestamp).</summary>
public enum ColumnTemporalKind
{
    Unknown,
    WithoutZone,
    WithZone
}

/// <summary>How a binder follows the catalog column type of a compared column (16 item 2, CR-ADG-09).</summary>
public enum ColumnBindStyle
{
    /// <summary>The bind type follows the value only.</summary>
    None,
    /// <summary>SQL Server: a string compared with a <c>varchar</c> column is bound as <c>varchar</c> (an <c>nvarchar</c> bind forces CONVERT_IMPLICIT on the column and turns the seek into a scan).</summary>
    SqlServer,
    /// <summary>Oracle: the bind follows the column (a numeric value against a VARCHAR2 column is bound as text, a numeric-looking string against a NUMBER column as a number), so the column is never converted (no ORA-01722 side channel).</summary>
    Oracle,
    /// <summary>PostgreSQL: a string user literal, and a string or null client value, compared with a non-text column is sent untyped, so the server types it from the column (the column is never cast and a text bind never fails with "operator does not exist").</summary>
    PostgreSql
}

/// <summary>The bind shape of one parameter after the column type was taken into account.</summary>
public readonly record struct AdaptedBind(SqlParameterType Type, object? Value, bool AnsiString, int DeclaredLength, bool ServerInferredType = false);

/// <summary>
/// Maps the catalog data type of the column a gateway-bound value is compared with to a provider bind type (CR-ADG-09). Applies to
/// policy binds and, since WP-X0q, to user literals compared with a catalog column (annotated by
/// <c>LiteralColumnTypeAnnotator</c>; a numeric literal against a text column is rejected by the generator before it gets here).
/// </summary>
public static class ColumnBindAdapter
{
    private static readonly Regex TypeRegex = new(
        @"\A\s*(?<name>[A-Za-z][A-Za-z0-9_ ]*?)\s*(?:\(\s*(?<arg>max|[0-9]{1,5})\s*(?:,\s*[0-9]{1,3})?\s*\))?\s*\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));

    /// <summary>Classifies the catalog type of a column as with or without a zone; anything not listed is <see cref="ColumnTemporalKind.Unknown"/>.</summary>
    public static ColumnTemporalKind TemporalKind(TargetSqlDialect dialect, string? columnType)
    {
        if (string.IsNullOrWhiteSpace(columnType) || columnType.Length > 128) return ColumnTemporalKind.Unknown;
        var name = columnType.ToLowerInvariant();
        int open;
        while ((open = name.IndexOf('(', StringComparison.Ordinal)) >= 0)
        {
            int close = name.IndexOf(")", open, StringComparison.Ordinal);
            if (close < 0) return ColumnTemporalKind.Unknown;
            name = name.Remove(open, close - open + 1);
        }

        name = string.Join(' ', name.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        switch (name)
        {
            case "timestamptz" or "timestamp with time zone" or "timestamp with local time zone" or "datetimeoffset" or "timestamp_ltz":
                return ColumnTemporalKind.WithZone;
            case "timestamp" when dialect == TargetSqlDialect.Databricks:
                return ColumnTemporalKind.WithZone;
            case "timestamp" or "timestamp without time zone" or "datetime" or "datetime2" or "smalldatetime" or "date" or "timestamp_ntz":
                return ColumnTemporalKind.WithoutZone;
            default:
                return ColumnTemporalKind.Unknown;
        }
    }

    public static ColumnTypeClass Classify(string? dataType) => Parse(dataType).Class;

    public static AdaptedBind Adapt(ColumnBindStyle style, SqlParameterType type, object? value, string? columnType)
    {
        var unchanged = new AdaptedBind(type, value, false, 0);
        if (style == ColumnBindStyle.None || columnType is null || value is null or DBNull)
        {
            return unchanged;
        }

        var (cls, length) = Parse(columnType);
        switch (style)
        {
            case ColumnBindStyle.SqlServer:
                // Only pure ASCII values may bind as AnsiString (varchar): non-ASCII strings stay nvarchar so providers never
                // substitute '?' or best-fit characters (for example 'Ł' -> 'L') before comparison.
                return type == SqlParameterType.String && cls == ColumnTypeClass.AnsiText && IsAsciiText(value)
                    ? new AdaptedBind(type, value, AnsiString: true, length)
                    : unchanged;

            case ColumnBindStyle.Oracle:
                if (type == SqlParameterType.String && cls == ColumnTypeClass.Numeric &&
                    value is string text && decimal.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var number))
                {
                    return new AdaptedBind(SqlParameterType.Decimal, number, false, 0);
                }

                if ((type is SqlParameterType.Int32 or SqlParameterType.Int64 or SqlParameterType.Decimal) && (cls is ColumnTypeClass.AnsiText or ColumnTypeClass.UnicodeText))
                {
                    return new AdaptedBind(SqlParameterType.String, Convert.ToString(value, CultureInfo.InvariantCulture), false, 0);
                }

                return unchanged;

            case ColumnBindStyle.PostgreSql:
                // The caller applies this style to user literals and client values only: a policy value keeps its text bind (a citext column must
                // be compared as text, an inferred citext bind would be case-insensitive).
                return type == SqlParameterType.String && cls is ColumnTypeClass.Numeric or ColumnTypeClass.Other
                    ? unchanged with { ServerInferredType = true }
                    : unchanged;

            default:
                return unchanged;
        }
    }

    /// <summary>A null of the client takes the type of a column that is no text: PostgreSQL does not compare a null typed as text with it.</summary>
    internal static bool NullFollowsColumn(string? columnType) => Classify(columnType) is ColumnTypeClass.Numeric or ColumnTypeClass.Other;

    /// <summary>
    /// The column type as part of the identity of a client bind. All numeric types bind alike, so one parameter that is compared with several
    /// numeric columns stays one bind.
    /// </summary>
    internal static string? ClientBindType(string? columnType) => Classify(columnType) == ColumnTypeClass.Numeric ? "numeric" : columnType;

    /// <summary>
    /// A typed client value in the form of the column it is compared with: a uuid as a uuid, and an instant in UTC as such for a column with a zone
    /// or as its wall time (PostgreSQL refuses a UTC value for a column without a zone).
    /// </summary>
    internal static (object? Value, SqlParameterType Type) ClientValue(object? value, SqlParameterType type, TargetSqlDialect dialect, string? columnType) => value switch
    {
        Guid when Security.CatalogValueNormalizer.KindOf(columnType) == Security.CatalogValueNormalizer.Kind.Uuid => (value, SqlParameterType.Uuid),
        DateTime { Kind: DateTimeKind.Utc } instant => TemporalKind(dialect, columnType) == ColumnTemporalKind.WithZone
            ? ((object?)new DateTimeOffset(instant), SqlParameterType.TimestampTz)
            : ((object?)DateTime.SpecifyKind(instant, DateTimeKind.Unspecified), type),
        _ => (value, type),
    };

    private static bool IsAsciiText(object? value) =>
        (value is string text ? text : Convert.ToString(value, CultureInfo.InvariantCulture)) is { } str &&
        Ascii.IsValid(str);

    private static readonly TrinoSqlEngine.Ast.BoundedMemo<(ColumnTypeClass Class, int Length)> ParseMemo = new();

    private static (ColumnTypeClass Class, int Length) Parse(string? dataType)
    {
        if (string.IsNullOrWhiteSpace(dataType)) return (ColumnTypeClass.Unknown, 0);
        return ParseMemo.GetOrCompute(dataType, static t => ParseCore(t));
    }

    private static (ColumnTypeClass Class, int Length) ParseCore(string dataType)
    {
        var match = TypeRegex.Match(dataType);
        if (!match.Success) return (ColumnTypeClass.Unknown, 0);

        string name = match.Groups["name"].Value.Trim().ToLowerInvariant();
        string arg = match.Groups["arg"].Value;
        int length = arg.Length == 0 || arg.Equals("max", StringComparison.OrdinalIgnoreCase) ? 0 : int.Parse(arg, CultureInfo.InvariantCulture);

        var cls = name switch
        {
            "nvarchar" or "nchar" or "ntext" or "nvarchar2" or "nclob" or "national character varying" or "national char" => ColumnTypeClass.UnicodeText,
            "varchar" or "char" or "text" or "varchar2" or "clob" or "character varying" or "character" or "citext" => ColumnTypeClass.AnsiText,
            "int" or "integer" or "bigint" or "smallint" or "tinyint" or "decimal" or "numeric" or "number" or "float" or "real"
                or "double" or "double precision" or "money" or "smallmoney" or "binary_float" or "binary_double" => ColumnTypeClass.Numeric,
            _ => ColumnTypeClass.Other
        };
        return (cls, length);
    }
}
