using System;

namespace Autheris.Domain.Common;

/// <summary>
/// Canonical column address <c>domain.schema.table.column</c>: the dataset form of <see cref="DatasetId"/> followed by the column name.
/// The split is at the third dot, so the column name may itself contain dots. There is no two-part dataset sugar for columns.
/// Callers use <see cref="Format"/> output (never the raw input) for responses, audit and logging.
/// </summary>
public static class ColumnId
{
    /// <summary>Maximum accepted length of a column name.</summary>
    public const int MaxColumnNameLength = 256;

    /// <summary>Maximum accepted length of the raw (routed) identifier.</summary>
    public const int MaxLength = DatasetId.MaxLength + 1 + MaxColumnNameLength;

    /// <summary>The canonical string of a column of <paramref name="table"/>.</summary>
    public static string Format(TableIdentifier table, string column) => DatasetId.Format(table) + "." + column;

    /// <summary>
    /// Parses an already-routed identifier. Nothing is decoded or trimmed: <c>%</c>, <c>/</c>, <c>\</c>, <c>?</c>, <c>#</c>,
    /// control characters and outer whitespace are rejected.
    /// </summary>
    public static bool TryParse(string? raw, out TableIdentifier table, out string column)
    {
        table = default;
        column = string.Empty;
        if (string.IsNullOrEmpty(raw) || raw.Length > MaxLength)
        {
            return false;
        }

        foreach (var c in raw)
        {
            if (c < 0x20 || c == 0x7F || c == '\\' || c == '?' || c == '#' || c == '/' || c == '%')
            {
                return false;
            }
        }

        var span = raw.AsSpan();
        var third = -1;
        var dots = 0;
        for (var i = 0; i < span.Length; i++)
        {
            if (span[i] == '.' && ++dots == 3)
            {
                third = i;
                break;
            }
        }

        if (third < 0)
        {
            return false;
        }

        var name = span[(third + 1)..];
        if (name.Length == 0 || name.Length > MaxColumnNameLength || char.IsWhiteSpace(name[0]) || char.IsWhiteSpace(name[^1]))
        {
            return false;
        }

        if (!DatasetId.TryParse(span[..third].ToString(), out table))
        {
            table = default;
            return false;
        }

        column = name.ToString();
        return true;
    }
}
