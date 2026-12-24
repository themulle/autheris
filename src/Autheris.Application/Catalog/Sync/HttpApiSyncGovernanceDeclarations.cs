namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;
using YamlDotNet.RepresentationModel;

/// <summary>
/// #1940: the part of a table's declared governance that travels in the table payload itself (description, PII flags, masking rules).
/// The payload is merged through <see cref="CatalogGovernanceRatchet"/> like every Git-synced table, so PII flags and masking rules can only
/// be added or tightened; a declared lowering is rejected by the governance plan before anything is written.
/// </summary>
internal static class HttpApiSyncGovernanceDeclarations
{
    /// <summary>
    /// The extracted <paramref name="metadata"/> with the declared description, PII flags and masking rules. A declared column that the table
    /// does not have rejects the commit (a typo must not leave a column unprotected).
    /// </summary>
    internal static TableMetadata ApplyToMetadata(TableMetadata metadata, ParsedTableGovernance? governance, int fileIndex)
    {
        if (governance is null)
        {
            return metadata;
        }

        var columns = metadata.Columns.ToDictionary(static c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
        var piiColumns = new List<TableColumn>();
        var maskingRules = new Dictionary<string, MaskingRule>(metadata.ColumnMaskingRules, StringComparer.OrdinalIgnoreCase);
        foreach (var (name, column) in governance.Columns ?? new Dictionary<string, ParsedColumnGovernance>())
        {
            if (!columns.TryGetValue(name, out var tableColumn))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    fileIndex,
                    $"tables.{metadata.Identifier.TableName}.columns.{name} does not match a column of the table.");
            }

            if (column.Pii == true)
            {
                piiColumns.Add(tableColumn);
            }

            if (column.MaskingRule is { } rule)
            {
                maskingRules[tableColumn.ColumnName] = rule;
            }
        }

        return metadata with
        {
            Table = governance.Description is { } description ? metadata.Table with { Description = description } : metadata.Table,
            ColumnClassifications = piiColumns.Count == 0
                ? metadata.ColumnClassifications
                : ClassificationMetadata.Merge(metadata.ColumnClassifications, ClassificationMetadata.AssignPii(piiColumns, ClassificationSource.Ingestion)),
            ColumnMaskingRules = maskingRules
        };
    }

    /// <summary>Declared protection must never be dropped by a misspelled or renamed table key: such a key rejects the commit.</summary>
    internal static void RejectUnmatched(ParsedTableGovernance? governance, string key, ParsedHttpApiEntry entry)
    {
        if (governance is not null)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                entry.MetadataFileIndex,
                $"tables.{key} in source '{entry.SourceName}' declares governance but does not match a resolved table.");
        }
    }

    /// <summary>Whether two masking rule maps hold the same rule per column (rule type and parameters).</summary>
    internal static bool MaskingRulesEqual(IReadOnlyDictionary<string, MaskingRule> left, IReadOnlyDictionary<string, MaskingRule> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        var lookup = new Dictionary<string, MaskingRule>(right, StringComparer.OrdinalIgnoreCase);
        foreach (var (column, rule) in left)
        {
            if (!lookup.TryGetValue(column, out var other) ||
                CatalogGovernanceRatchet.IsMaskingRelaxation(rule, other) ||
                CatalogGovernanceRatchet.IsMaskingRelaxation(other, rule))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Collects the inline governance keys of one plugin column (<c>classification</c>, <c>pii</c>, <c>maskingRule</c>).</summary>
    internal static void CollectPluginColumn(YamlMappingNode column, string tableName, int index, Dictionary<string, ParsedColumnGovernance> governed)
    {
        var name = HttpApiSyncFileParser.ReadOptionalString(column, "name", index)?.Trim();
        var governance = HttpApiSyncFileParser.ParseColumnGovernance(column, $"tables.{tableName}.columns", index);
        if (governance is not null && !string.IsNullOrEmpty(name) && !governed.TryAdd(name, governance))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.columns declares a column twice.");
        }
    }

    /// <summary>
    /// The governance of a plugin table: its table-level keys plus the inline column keys. The plugin <c>description</c> is part of the table
    /// definition already, so it is not repeated here.
    /// </summary>
    internal static ParsedTableGovernance? BuildPluginGovernance(ParsedTableGovernance? table, Dictionary<string, ParsedColumnGovernance> columns)
    {
        if (table is null && columns.Count == 0)
        {
            return null;
        }

        var result = (table ?? new ParsedTableGovernance(null, null, null, null, null)) with
        {
            Description = null,
            Columns = columns.Count > 0 ? columns : null
        };
        return result.NeedsGovernanceRole ? result : null;
    }
}
