namespace TrinoSqlEngine;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Single source of truth for keyset-eligible types across page-1 shape analysis (<see cref="GovernedSqlCompiler"/>)
/// and page-2 seek value validation. Rejecting unsupported types (such as boolean/bit, float/real/double, time, binary,
/// and unknown types) on page 1 keeps offset paging consistent instead of issuing cursors that page 2 must refuse.
/// </summary>
internal static class KeysetTypePolicy
{
    private static readonly FrozenDictionary<string, SqlParameterType> CatalogTypeMap =
        new Dictionary<string, SqlParameterType>(StringComparer.Ordinal)
        {
            // Disallowed by keyset seek validation (explicitly mapped so both checks share IsSupportedParameterType)
            ["bit"] = SqlParameterType.Boolean,
            ["bool"] = SqlParameterType.Boolean,
            ["boolean"] = SqlParameterType.Boolean,
            ["bit varying"] = SqlParameterType.Boolean,
            ["varbit"] = SqlParameterType.Boolean,

            ["float"] = SqlParameterType.Double,
            ["float4"] = SqlParameterType.Double,
            ["float8"] = SqlParameterType.Double,
            ["real"] = SqlParameterType.Double,
            ["double"] = SqlParameterType.Double,
            ["double precision"] = SqlParameterType.Double,
            ["binary_float"] = SqlParameterType.Double,
            ["binary_double"] = SqlParameterType.Double,

            ["time"] = SqlParameterType.Time,
            ["timetz"] = SqlParameterType.Time,
            ["time_tz"] = SqlParameterType.Time,
            ["time with time zone"] = SqlParameterType.Time,
            ["time without time zone"] = SqlParameterType.Time,

            ["binary"] = SqlParameterType.Binary,
            ["varbinary"] = SqlParameterType.Binary,
            ["bytea"] = SqlParameterType.Binary,
            ["blob"] = SqlParameterType.Binary,
            ["tinyblob"] = SqlParameterType.Binary,
            ["mediumblob"] = SqlParameterType.Binary,
            ["longblob"] = SqlParameterType.Binary,
            ["raw"] = SqlParameterType.Binary,
            ["long raw"] = SqlParameterType.Binary,
            ["image"] = SqlParameterType.Binary,
            ["rowversion"] = SqlParameterType.Binary,

            // Supported keyset types
            ["int"] = SqlParameterType.Int32,
            ["integer"] = SqlParameterType.Int32,
            ["int1"] = SqlParameterType.Int32,
            ["int2"] = SqlParameterType.Int32,
            ["int4"] = SqlParameterType.Int32,
            ["int16"] = SqlParameterType.Int32,
            ["int32"] = SqlParameterType.Int32,
            ["smallint"] = SqlParameterType.Int32,
            ["tinyint"] = SqlParameterType.Int32,
            ["short"] = SqlParameterType.Int32,
            ["byte"] = SqlParameterType.Int32,
            ["mediumint"] = SqlParameterType.Int32,
            ["serial"] = SqlParameterType.Int32,
            ["smallserial"] = SqlParameterType.Int32,
            ["usmallint"] = SqlParameterType.Int32,
            ["utinyint"] = SqlParameterType.Int32,

            ["bigint"] = SqlParameterType.Int64,
            ["int8"] = SqlParameterType.Int64,
            ["int64"] = SqlParameterType.Int64,
            ["long"] = SqlParameterType.Int64,
            ["bigserial"] = SqlParameterType.Int64,
            ["hugeint"] = SqlParameterType.Int64,
            ["uinteger"] = SqlParameterType.Int64,
            ["ubigint"] = SqlParameterType.Int64,

            ["decimal"] = SqlParameterType.Decimal,
            ["numeric"] = SqlParameterType.Decimal,
            ["number"] = SqlParameterType.Decimal,
            ["dec"] = SqlParameterType.Decimal,
            ["money"] = SqlParameterType.Decimal,
            ["smallmoney"] = SqlParameterType.Decimal,

            ["date"] = SqlParameterType.Date,

            ["timestamp"] = SqlParameterType.Timestamp,
            ["timestamp_ntz"] = SqlParameterType.Timestamp,
            ["timestamp without time zone"] = SqlParameterType.Timestamp,
            ["datetime"] = SqlParameterType.Timestamp,
            ["datetime2"] = SqlParameterType.Timestamp,
            ["smalldatetime"] = SqlParameterType.Timestamp,

            ["timestamptz"] = SqlParameterType.TimestampTz,
            ["timestamp_ltz"] = SqlParameterType.TimestampTz,
            ["timestamp with time zone"] = SqlParameterType.TimestampTz,
            ["timestamp with local time zone"] = SqlParameterType.TimestampTz,
            ["datetimeoffset"] = SqlParameterType.TimestampTz,

            ["char"] = SqlParameterType.String,
            ["nchar"] = SqlParameterType.String,
            ["varchar"] = SqlParameterType.String,
            ["nvarchar"] = SqlParameterType.String,
            ["varchar2"] = SqlParameterType.String,
            ["nvarchar2"] = SqlParameterType.String,
            ["character"] = SqlParameterType.String,
            ["character varying"] = SqlParameterType.String,
            ["national char"] = SqlParameterType.String,
            ["national character"] = SqlParameterType.String,
            ["national character varying"] = SqlParameterType.String,
            ["text"] = SqlParameterType.String,
            ["ntext"] = SqlParameterType.String,
            ["string"] = SqlParameterType.String,
            ["clob"] = SqlParameterType.String,
            ["nclob"] = SqlParameterType.String,
            ["citext"] = SqlParameterType.String,
            ["bpchar"] = SqlParameterType.String,
            ["name"] = SqlParameterType.String,
            ["tinytext"] = SqlParameterType.String,
            ["mediumtext"] = SqlParameterType.String,
            ["longtext"] = SqlParameterType.String,
            ["uuid"] = SqlParameterType.String,
            ["uniqueidentifier"] = SqlParameterType.String,
            ["guid"] = SqlParameterType.String,
            ["sysname"] = SqlParameterType.String,
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>True when a non-null seek parameter value of <paramref name="type"/> is valid for keyset continuation.</summary>
    public static bool IsSupportedParameterType(SqlParameterType type) => type is
        SqlParameterType.String
        or SqlParameterType.Int32
        or SqlParameterType.Int64
        or SqlParameterType.Decimal
        or SqlParameterType.Date
        or SqlParameterType.Timestamp
        or SqlParameterType.TimestampTz;

    /// <summary>True when a catalog column of <paramref name="dataType"/> maps to a keyset-supported parameter type.</summary>
    public static bool IsSupportedCatalogType(string? dataType) =>
        TryMapCatalogType(dataType, out var paramType) && IsSupportedParameterType(paramType);

    internal static bool TryMapCatalogType(string? dataType, out SqlParameterType parameterType)
    {
        parameterType = default;
        if (string.IsNullOrWhiteSpace(dataType) || dataType.Length > 128)
        {
            return false;
        }

        var normalized = dataType.ToLowerInvariant();
        int open;
        while ((open = normalized.IndexOf('(', StringComparison.Ordinal)) >= 0)
        {
            int close = normalized.IndexOf(")", open, StringComparison.Ordinal);
            if (close < 0)
            {
                return false;
            }

            normalized = normalized.Remove(open, close - open + 1);
        }

        normalized = string.Join(' ', normalized.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return CatalogTypeMap.TryGetValue(normalized, out parameterType);
    }
}
