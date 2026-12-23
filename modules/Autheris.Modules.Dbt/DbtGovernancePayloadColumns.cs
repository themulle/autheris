namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The columns of one table entry of a governance import payload. Names match the catalog case-insensitively (like the manifest sync); a
/// payload column that carries protection and matches no column of the table rejects the import instead of being dropped.
/// </summary>
internal static class DbtGovernancePayloadColumns
{
    internal static Dictionary<string, JsonElement> Read(
        JsonElement item, TableMetadata table, TableIdentifier tableId, List<string> rejections, List<string> warnings)
    {
        var payloadColumns = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (item.TryGetProperty("columns", out var element))
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var payloadColumn in element.EnumerateObject())
                {
                    payloadColumns.TryAdd(payloadColumn.Name, payloadColumn.Value);
                }
            }
            else if (element.ValueKind != JsonValueKind.Null)
            {
                rejections.Add($"Table '{tableId}': 'columns' must be an object.");
            }
        }

        foreach (var (name, value) in payloadColumns)
        {
            if (table.Columns.Any(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var protects = value.ValueKind == JsonValueKind.Object &&
                (value.TryGetProperty("masking_rule", out _) || value.TryGetProperty("sensitivity", out _));
            if (protects)
            {
                rejections.Add($"Column '{tableId}.{name}': the table has no such column, so its declared protection cannot be applied.");
            }
            else
            {
                warnings.Add($"Column '{tableId}.{name}' does not match a column of the table and was ignored.");
            }
        }

        return payloadColumns;
    }
}
