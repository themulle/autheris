namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Interfaces;

/// <summary>
/// The answer to <c>DESCRIBE OUTPUT</c>: the columns of a statement that ran through the governed path, so a column the caller may not
/// read is refused exactly like in the statement itself. The rows of the statement are dropped.
/// </summary>
internal static class TrinoDescribeOutput
{
    private static readonly SqlResultColumn[] Columns =
    [
        new("Column Name", null), new("Catalog", null), new("Schema", null), new("Table", null), new("Type", null),
        new("Type Size", null, DataTypeName: "bigint"), new("Aliased", null, DataTypeName: "boolean")
    ];

    public static GovernedSqlResult Apply(GovernedSqlQueryRequest request, GovernedSqlResult result)
    {
        if (request.TrinoSession is not { DescribeOutput: true })
        {
            return result;
        }

        var rows = result.Columns.Select((name, i) =>
        {
            var type = result.ColumnDescriptions is { } described && described.Count == result.Columns.Count
                ? TrinoColumnTypes.Map(described[i], [])
                : TrinoColumnType.Varchar;
            // the origin of a column is not reported: it is not known behind expressions, views and masks
            return (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
            {
                ["Column Name"] = name,
                ["Catalog"] = string.Empty,
                ["Schema"] = string.Empty,
                ["Table"] = string.Empty,
                ["Type"] = type.Name,
                ["Type Size"] = SizeOf(type),
                ["Aliased"] = false
            };
        }).ToList();
        return new GovernedSqlResult(result.OriginalSql, [.. Columns.Select(static c => c.Name)], rows, rows.Count, result.ElapsedMilliseconds, ColumnDescriptions: Columns);
    }

    /// <summary>The size in bytes of a fixed-width type, 0 for every other type.</summary>
    private static long SizeOf(TrinoColumnType type) => type.RawType switch
    {
        "boolean" or "tinyint" => 1,
        "smallint" => 2,
        "integer" or "real" or "date" => 4,
        "bigint" or "double" or "time" or "timestamp" or "timestamp with time zone" => 8,
        "decimal" => type.Arguments[0] <= 18 ? 8 : 16,
        "uuid" => 16,
        _ => 0
    };
}
