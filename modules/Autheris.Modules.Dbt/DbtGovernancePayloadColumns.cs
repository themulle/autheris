namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The columns of one table entry of a governance import payload. Names match the catalog case-insensitively (like the manifest sync); a
/// payload column that carries protection and matches no column of the table rejects the import instead of being dropped.
/// </summary>
internal static class DbtGovernancePayloadColumns
{
    private const int MaxReported = 500;

    internal static Dictionary<string, JsonElement> Read(JsonElement item, TableIdentifier tableId, List<string> rejections)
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

        return payloadColumns;
    }

    /// <summary>
    /// Reports the payload columns the table does not have. One without protection is ignored with a warning. For one with protection the
    /// source is asked: a column it knows is missing only until the next manifest sync, which a dry run takes as given (the returned table
    /// then carries it the way the sync adds it, so the rest of the entry is checked against it). Everything else rejects the import.
    /// </summary>
    internal static async Task<TableMetadata> ReconcileAsync(
        Dictionary<string, JsonElement> payloadColumns,
        TableMetadata table,
        ISourceColumnProbe probe,
        bool dryRun,
        List<string> rejections,
        List<string> warnings,
        List<DbtUnknownColumn> unknown,
        CancellationToken ct)
    {
        var tableId = table.Identifier;
        var missing = DbtNewColumns.Missing(table, payloadColumns.Keys);
        var protects = missing.Where(name => Protects(payloadColumns[name])).ToList();
        foreach (var name in missing.Except(protects, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"Column '{tableId}.{name}' does not match a column of the table and was ignored.");
        }

        if (protects.Count == 0)
        {
            return table;
        }

        var answer = await probe.ProbeAsync(table, protects, ct).ConfigureAwait(false);
        var awaited = new List<TableColumn>();
        foreach (var name in protects)
        {
            var column = $"Column '{tableId}.{DbtIdentifierSanitizer.ForLog(name)}'";
            string code;
            if (answer.Known.Contains(name) && DbtCatalogTableFactory.IsValidCatalogIdentifier(name))
            {
                code = DbtUnknownColumnCodes.AwaitsSync;
                if (dryRun)
                {
                    awaited.Add(new TableColumn { Id = Guid.NewGuid(), TableId = table.Table.Id, ColumnName = name, DataType = "string" });
                    warnings.Add($"{column}: not in the catalog yet; the next manifest sync that declares it adds it ({code}).");
                }
                else
                {
                    rejections.Add($"{column}: the source has the column, but the catalog does not yet; run the manifest sync that declares it first ({code}).");
                }
            }
            else if (answer.Status == SourceColumnProbeStatus.Answered)
            {
                code = DbtUnknownColumnCodes.Unknown;
                rejections.Add($"{column}: the table has no such column, so its declared protection cannot be applied ({code}).");
            }
            else
            {
                code = DbtUnknownColumnCodes.Unverified;
                rejections.Add($"{column}: the table has no such column in the catalog and its source could not be asked, so its declared protection cannot be applied ({code}).");
            }

            if (unknown.Count < MaxReported)
            {
                unknown.Add(new DbtUnknownColumn(tableId.ToString(), DbtIdentifierSanitizer.ForLog(name), code));
            }
        }

        return DbtNewColumns.With(table, awaited);
    }

    private static bool Protects(JsonElement value) =>
        value.ValueKind == JsonValueKind.Object && (value.TryGetProperty("masking_rule", out _) || value.TryGetProperty("sensitivity", out _));
}
