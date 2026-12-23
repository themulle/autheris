namespace TrinoSqlEngine.Ast.Security;

using System;
using System.Globalization;

internal enum MaskedAggregateTypeKind
{
    Boolean,

    /// <summary>Known as an argument type only; it is not in the closed list, so no replacement can carry it.</summary>
    TinyInt,
    SmallInt,
    Integer,
    BigInt,
    Real,
    Double,
    Decimal,
    Varchar,
    Date,
    Time,
    Timestamp,
    TimestampWithTimeZone
}

/// <summary>
/// The closed list of types a <see cref="Nodes.MaskedAggregateNullExpression"/> can carry, in the engine's Trino spelling:
/// <c>boolean, smallint, integer, bigint, real, double, decimal[(p,s)], varchar, date, time, timestamp[(p)], timestamp with time zone</c>.
/// <c>decimal</c> without arguments is the unconstrained native type and exists on PostgreSQL and Oracle only.
/// </summary>
internal readonly record struct MaskedAggregateType(MaskedAggregateTypeKind Kind, int? Precision = null, int? Scale = null)
{
    public const int MaxDecimalPrecision = 38;

    public static MaskedAggregateType Decimal(int precision, int scale) => new(MaskedAggregateTypeKind.Decimal, precision, scale);

    /// <summary>True when the type is in the closed list and <paramref name="dialect"/> has a spelling for it.</summary>
    public bool IsSupportedOn(TargetSqlDialect dialect)
    {
        if (dialect is not (TargetSqlDialect.SqlServer or TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle or TargetSqlDialect.Databricks
            or TargetSqlDialect.DuckDb))
        {
            return false;
        }

        return Kind switch
        {
            MaskedAggregateTypeKind.TinyInt => false,
            MaskedAggregateTypeKind.Boolean => dialect != TargetSqlDialect.Oracle,
            MaskedAggregateTypeKind.Time => dialect is TargetSqlDialect.SqlServer or TargetSqlDialect.PostgreSql or TargetSqlDialect.DuckDb,
            MaskedAggregateTypeKind.Decimal => Precision is null
                ? Scale is null && dialect is TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle
                : Precision is >= 1 and <= MaxDecimalPrecision && Scale is >= 0 && Scale <= Precision,
            MaskedAggregateTypeKind.Timestamp => Precision is null || Precision <= MaxTimestampPrecision(dialect),
            _ => Enum.IsDefined(Kind)
        };
    }

    private static int MaxTimestampPrecision(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.SqlServer => 7,
        TargetSqlDialect.PostgreSql => 6,
        TargetSqlDialect.Oracle => 9,
        _ => -1   // DuckDB and Databricks spell the type without a precision
    };

    public string ToTypeName() => Kind switch
    {
        MaskedAggregateTypeKind.TimestampWithTimeZone => "timestamp with time zone",
        MaskedAggregateTypeKind.Decimal when Precision is { } p => string.Create(CultureInfo.InvariantCulture, $"decimal({p},{Scale ?? 0})"),
        MaskedAggregateTypeKind.Timestamp when Precision is { } p => string.Create(CultureInfo.InvariantCulture, $"timestamp({p})"),
        _ => Kind.ToString().ToLowerInvariant()
    };

    /// <summary>
    /// Reads a canonical type name of the closed list for <paramref name="dialect"/>. Any other text, including another spelling of a
    /// listed type, is refused, so the name in a node can never be request text.
    /// </summary>
    public static bool TryParseCanonical(string? typeName, TargetSqlDialect dialect, out MaskedAggregateType type)
    {
        type = default;
        if (string.IsNullOrEmpty(typeName) || typeName.Length > 32) return false;

        int open = typeName.IndexOf('(', StringComparison.Ordinal);
        string name = open < 0 ? typeName : typeName[..open];
        MaskedAggregateTypeKind? kind = name switch
        {
            "boolean" => MaskedAggregateTypeKind.Boolean,
            "smallint" => MaskedAggregateTypeKind.SmallInt,
            "integer" => MaskedAggregateTypeKind.Integer,
            "bigint" => MaskedAggregateTypeKind.BigInt,
            "real" => MaskedAggregateTypeKind.Real,
            "double" => MaskedAggregateTypeKind.Double,
            "decimal" => MaskedAggregateTypeKind.Decimal,
            "varchar" => MaskedAggregateTypeKind.Varchar,
            "date" => MaskedAggregateTypeKind.Date,
            "time" => MaskedAggregateTypeKind.Time,
            "timestamp" => MaskedAggregateTypeKind.Timestamp,
            "timestamp with time zone" => MaskedAggregateTypeKind.TimestampWithTimeZone,
            _ => null
        };
        if (kind is null) return false;

        int? first = null, second = null;
        if (open >= 0)
        {
            if (typeName[^1] != ')') return false;
            string[] arguments = typeName[(open + 1)..^1].Split(',');
            if (arguments.Length > 2 || !TryReadNumber(arguments[0], out first) || (arguments.Length == 2 && !TryReadNumber(arguments[1], out second)))
            {
                return false;
            }
        }

        var parsed = new MaskedAggregateType(kind.Value, first, second);
        if (!parsed.IsSupportedOn(dialect) || !string.Equals(parsed.ToTypeName(), typeName, StringComparison.Ordinal)) return false;
        type = parsed;
        return true;
    }

    private static bool TryReadNumber(string text, out int? number)
    {
        bool read = int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value);
        number = read ? value : null;
        return read;
    }
}
