namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Globalization;
using TrinoSqlEngine.Ast.Security;
using Kind = TrinoSqlEngine.Ast.Security.MaskedAggregateTypeKind;

/// <summary>
/// Reads a type spelling into a <see cref="MaskedAggregateType"/>: the native type of a catalog column, or the Trino target of a CAST. A type
/// without a counterpart in the closed list has no answer (null). Types that only exist under a native name follow the usual Trino mapping
/// (SQL Server <c>money</c> is <c>decimal(19,4)</c>, <c>datetime</c> is <c>timestamp(3)</c>); a native <c>decimal</c> without arguments has the
/// precision the database gives it.
/// </summary>
internal static class MaskedAggregateColumnTypes
{
    private readonly record struct Spelling(string Name, int? First, int? Second, bool HasOther, string Suffix);

    public static MaskedAggregateType? FromCatalog(string? dataType, TargetSqlDialect dialect)
    {
        if (!TryRead(dataType, out var s)) return null;
        var type = dialect switch
        {
            TargetSqlDialect.SqlServer => SqlServer(s),
            TargetSqlDialect.PostgreSql => PostgreSql(s),
            TargetSqlDialect.Oracle => Oracle(s),
            TargetSqlDialect.Databricks => Databricks(s),
            TargetSqlDialect.DuckDb => DuckDb(s),
            _ => null
        };
        return Validated(type, dialect);
    }

    /// <summary>The target of a client CAST. As in the emitter, a bare <c>decimal</c> is <c>decimal(38,0)</c>.</summary>
    public static MaskedAggregateType? FromCast(string targetType, TargetSqlDialect dialect)
    {
        if (!TryRead(targetType, out var s) || s.HasOther) return null;
        MaskedAggregateType? type = s.Name switch
        {
            "boolean" when Plain(s) => new(Kind.Boolean),
            "smallint" when Plain(s) => new(Kind.SmallInt),
            "integer" or "int" when Plain(s) => new(Kind.Integer),
            "bigint" when Plain(s) => new(Kind.BigInt),
            "real" when Plain(s) => new(Kind.Real),
            "double" or "double precision" when Plain(s) => new(Kind.Double),
            "decimal" or "numeric" when s.Suffix.Length == 0 => MaskedAggregateType.Decimal(s.First ?? MaskedAggregateType.MaxDecimalPrecision, s.Second ?? 0),
            "varchar" when s.Suffix.Length == 0 && s.Second is null => new(Kind.Varchar),
            "date" when Plain(s) => new(Kind.Date),
            "time" when s.Suffix.Length == 0 && s.Second is null => new(Kind.Time),
            "timestamp" when s.Second is null => Timestamp(s, dialect),
            _ => null
        };
        return Validated(type, dialect);
    }

    private static MaskedAggregateType? SqlServer(Spelling s) => s.Suffix.Length > 0 ? null : s.Name switch
    {
        // tinyint is unsigned here, so its Trino counterpart is smallint.
        "tinyint" or "smallint" when Plain(s) => new(Kind.SmallInt),
        "int" or "integer" when Plain(s) => new(Kind.Integer),
        "bigint" when Plain(s) => new(Kind.BigInt),
        "bit" when Plain(s) => new(Kind.Boolean),
        "real" when Plain(s) => new(Kind.Real),
        "float" when s.Second is null && !s.HasOther => new(s.First is <= 24 ? Kind.Real : Kind.Double),
        "decimal" or "numeric" or "dec" when !s.HasOther => MaskedAggregateType.Decimal(s.First ?? 18, s.Second ?? 0),
        "money" when Plain(s) => MaskedAggregateType.Decimal(19, 4),
        "smallmoney" when Plain(s) => MaskedAggregateType.Decimal(10, 4),
        "char" or "varchar" or "nchar" or "nvarchar" => new(Kind.Varchar),
        "date" when Plain(s) => new(Kind.Date),
        "time" when s.Second is null && !s.HasOther => new(Kind.Time),
        "datetime2" when s.Second is null && !s.HasOther => new(Kind.Timestamp, s.First),
        "datetime" when Plain(s) => new(Kind.Timestamp, 3),
        "smalldatetime" when Plain(s) => new(Kind.Timestamp, 0),
        "datetimeoffset" when s.Second is null && !s.HasOther => new(Kind.TimestampWithTimeZone),
        _ => null
    };

    private static MaskedAggregateType? PostgreSql(Spelling s) => s.HasOther ? null : s.Name switch
    {
        "smallint" or "int2" when Plain(s) => new(Kind.SmallInt),
        "integer" or "int" or "int4" when Plain(s) => new(Kind.Integer),
        "bigint" or "int8" when Plain(s) => new(Kind.BigInt),
        "real" or "float4" when Plain(s) => new(Kind.Real),
        "double precision" or "float8" or "float" when Plain(s) => new(Kind.Double),
        "boolean" or "bool" when Plain(s) => new(Kind.Boolean),
        "numeric" or "decimal" when s.Suffix.Length == 0 => Unconstrainable(s),
        "character varying" or "varchar" or "text" or "character" or "char" or "bpchar" when s.Suffix.Length == 0 => new(Kind.Varchar),
        "date" when Plain(s) => new(Kind.Date),
        "time" when s.Second is null && s.Suffix is "" or "without time zone" => new(Kind.Time),
        "timestamp" when s.Second is null => Timestamp(s, TargetSqlDialect.PostgreSql),
        "timestamptz" when s.Second is null && s.Suffix.Length == 0 => new(Kind.TimestampWithTimeZone),
        _ => null
    };

    private static MaskedAggregateType? Oracle(Spelling s) => s.Name switch
    {
        // The length may carry a unit: VARCHAR2(200 CHAR). CLOB has no MIN, MAX or aggregate concatenation; it is not in the list.
        "varchar2" or "nvarchar2" or "varchar" or "char" or "nchar" when s.Suffix.Length == 0 => new(Kind.Varchar),
        _ when s.HasOther => null,
        "number" when s.Suffix.Length == 0 => Unconstrainable(s),
        "integer" or "int" or "smallint" when Plain(s) => MaskedAggregateType.Decimal(38, 0),
        "float" when s.Second is null && s.Suffix.Length == 0 => new(Kind.Decimal),
        "binary_float" when Plain(s) => new(Kind.Real),
        "binary_double" when Plain(s) => new(Kind.Double),
        "date" when Plain(s) => new(Kind.Date),
        "timestamp" when s.Second is null => Timestamp(s, TargetSqlDialect.Oracle),
        _ => null
    };

    private static MaskedAggregateType? Databricks(Spelling s) => s.HasOther || s.Suffix.Length > 0 ? null : s.Name switch
    {
        "tinyint" or "byte" when Plain(s) => new(Kind.TinyInt),
        "smallint" or "short" when Plain(s) => new(Kind.SmallInt),
        "int" or "integer" when Plain(s) => new(Kind.Integer),
        "bigint" or "long" when Plain(s) => new(Kind.BigInt),
        "float" or "real" when Plain(s) => new(Kind.Real),
        "double" when Plain(s) => new(Kind.Double),
        "decimal" or "numeric" or "dec" => MaskedAggregateType.Decimal(s.First ?? 10, s.Second ?? 0),
        "boolean" when Plain(s) => new(Kind.Boolean),
        "string" or "varchar" or "char" => new(Kind.Varchar),
        "date" when Plain(s) => new(Kind.Date),
        // The native timestamp is an instant; the emitter spells the zoned type TIMESTAMP and the plain one TIMESTAMP_NTZ.
        "timestamp" or "timestamp_ltz" when Plain(s) => new(Kind.TimestampWithTimeZone),
        "timestamp_ntz" when Plain(s) => new(Kind.Timestamp),
        _ => null
    };

    private static MaskedAggregateType? DuckDb(Spelling s) => s.HasOther ? null : s.Name switch
    {
        "tinyint" or "int1" when Plain(s) => new(Kind.TinyInt),
        "smallint" or "int2" when Plain(s) => new(Kind.SmallInt),
        "integer" or "int" or "int4" when Plain(s) => new(Kind.Integer),
        "bigint" or "int8" or "long" when Plain(s) => new(Kind.BigInt),
        "float" or "float4" or "real" when Plain(s) => new(Kind.Real),
        "double" or "float8" or "double precision" when Plain(s) => new(Kind.Double),
        "decimal" or "numeric" when s.Suffix.Length == 0 => s.First is null ? MaskedAggregateType.Decimal(18, 3) : MaskedAggregateType.Decimal(s.First.Value, s.Second ?? 0),
        "boolean" or "bool" when Plain(s) => new(Kind.Boolean),
        "varchar" or "text" or "string" or "char" or "bpchar" when s.Suffix.Length == 0 => new(Kind.Varchar),
        "date" when Plain(s) => new(Kind.Date),
        "time" when Plain(s) || s is { First: null, Suffix: "without time zone" } => new(Kind.Time),
        "timestamp" or "datetime" when s.Second is null => Timestamp(s, TargetSqlDialect.DuckDb),
        "timestamptz" when Plain(s) => new(Kind.TimestampWithTimeZone),
        _ => null
    };

    private static bool Plain(Spelling s) => s.First is null && s.Second is null && !s.HasOther && s.Suffix.Length == 0;

    private static MaskedAggregateType Unconstrainable(Spelling s) =>
        s.First is { } p ? MaskedAggregateType.Decimal(p, s.Second ?? 0) : new MaskedAggregateType(Kind.Decimal);

    private static MaskedAggregateType? Timestamp(Spelling s, TargetSqlDialect dialect) => s.Suffix switch
    {
        "with time zone" => new(Kind.TimestampWithTimeZone),
        "" or "without time zone" => new(Kind.Timestamp, dialect is TargetSqlDialect.DuckDb or TargetSqlDialect.Databricks ? null : s.First),
        _ => null
    };

    private static MaskedAggregateType? Validated(MaskedAggregateType? type, TargetSqlDialect dialect) =>
        type is { } t && (t.Kind == Kind.TinyInt || t.IsSupportedOn(dialect)) ? t : null;

    /// <summary><c>name [ '(' argument [ ',' argument ] ')' ] [ suffix ]</c>; anything else (arrays, quotes) is not a type of the list.</summary>
    private static bool TryRead(string? text, out Spelling spelling)
    {
        spelling = default;
        if (string.IsNullOrWhiteSpace(text) || text.Length > 128) return false;
        string lower = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant();
        foreach (char c in lower)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or ' ' or '(' or ')' or ',' or '-' or '*')) return false;
        }

        int open = lower.IndexOf('(', StringComparison.Ordinal);
        if (open < 0)
        {
            // The zone suffix belongs to the type name in the catalog spelling "timestamp with time zone".
            int zone = lower.IndexOf(" with", StringComparison.Ordinal);
            spelling = zone < 0 ? new Spelling(lower, null, null, false, string.Empty) : new Spelling(lower[..zone], null, null, false, lower[(zone + 1)..]);
            return true;
        }

        int close = lower.IndexOf(")", open, StringComparison.Ordinal);
        if (close < 0) return false;
        string[] arguments = lower[(open + 1)..close].Split(',');
        if (arguments.Length > 2) return false;
        int? first = Number(arguments[0]);
        int? second = arguments.Length == 2 ? Number(arguments[1]) : null;
        spelling = new Spelling(lower[..open].TrimEnd(), first, second, first is null || (arguments.Length == 2 && second is null), lower[(close + 1)..].Trim());
        return true;
    }

    private static int? Number(string text) =>
        int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value) ? value : null;
}
