namespace Autheris.Modules.DataProducts.Export;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;

/// <summary>A column of the exported table as the caller sees it.</summary>
public sealed record ExportColumn(string Name, string? PhysicalType, string? Description)
{
    /// <summary>The caller sees the column, but not its texts: it is written without a description and without its rules, which describe it too.</summary>
    public bool WithholdsTexts { get; init; }
}

/// <summary>
/// Writes the ODCS v3.2.0 document of a table contract for one caller. The writer only sees what it is given: the columns the caller may
/// see and whether the caller administers products. It writes no server, no base object, no definition, no lineage, no classification, no mask
/// and no grant; the text of a SQL rule only for a caller who administers products; and a column bound rule only when the column and its texts are visible.
/// Every document carries the fixed marker <see cref="MarkerKey"/>, which the importer does not know, so an exported document is refused on import.
/// </summary>
public static class OdcsExportWriter
{
    /// <summary>The custom property that marks an exported document. Its value is fixed and names no caller.</summary>
    public const string MarkerKey = "autheris_exportedFor";

    public const string MarkerValue = "caller-scoped";

    public static string Write(StoredContract contract, string tableName, IReadOnlyList<ExportColumn> visibleColumns, bool includeRuleSql)
    {
        ArgumentNullException.ThrowIfNull(contract);
        var sb = new StringBuilder();
        sb.Append("apiVersion: v3.2.0\n");
        sb.Append("kind: DataContract\n");
        sb.Append("id: ").Append(Q(contract.SourceContractId ?? contract.Id)).Append('\n');
        sb.Append("version: ").Append(Q(contract.Version)).Append('\n');
        sb.Append("status: ").Append(Status(contract.Status)).Append('\n');
        sb.Append("customProperties:\n  - property: ").Append(MarkerKey).Append("\n    value: ").Append(Q(MarkerValue)).Append('\n');
        sb.Append("schema:\n");
        sb.Append("  - name: ").Append(Q(tableName)).Append('\n');
        sb.Append("    physicalName: ").Append(Q(tableName)).Append('\n');

        var tableRules = contract.Assertions.Where(a => a.Column is null).OrderBy(a => a.AssertionId, StringComparer.Ordinal).ToList();
        if (tableRules.Count > 0)
        {
            sb.Append("    quality:\n");
            foreach (var rule in tableRules)
            {
                AppendRule(sb, rule, "      ", includeRuleSql);
            }
        }

        if (visibleColumns.Count > 0)
        {
            sb.Append("    properties:\n");
            foreach (var column in visibleColumns.OrderBy(c => c.Name, StringComparer.Ordinal))
            {
                sb.Append("      - name: ").Append(Q(column.Name)).Append('\n');
                if (column.PhysicalType is { Length: > 0 } type)
                {
                    sb.Append("        physicalType: ").Append(Q(type)).Append('\n');
                }

                if (column is { WithholdsTexts: false, Description: { Length: > 0 } description })
                {
                    sb.Append("        description: ").Append(Q(description)).Append('\n');
                }

                var rules = contract.Assertions
                    .Where(a => !column.WithholdsTexts && string.Equals(a.Column, column.Name, StringComparison.OrdinalIgnoreCase))
                    .OrderBy(a => a.AssertionId, StringComparer.Ordinal)
                    .ToList();
                if (rules.Count > 0)
                {
                    sb.Append("        quality:\n");
                    foreach (var rule in rules)
                    {
                        AppendRule(sb, rule, "          ", includeRuleSql);
                    }
                }
            }
        }

        return sb.ToString();
    }

    private static void AppendRule(StringBuilder sb, StoredAssertion rule, string indent, bool includeRuleSql)
    {
        var (name, description, expression) = ReadRule(rule.RuleJson);
        name ??= rule.AssertionId;
        var sql = includeRuleSql && rule.Type == AssertionType.SqlExpression && !string.IsNullOrWhiteSpace(expression);
        sb.Append(indent).Append("- name: ").Append(Q(name)).Append('\n');

        // The standard refuses an id with these characters, so the id of a column rule is written as the name.
        if (rule.AssertionId.IndexOfAny(['.', '#']) < 0)
        {
            sb.Append(indent).Append("  id: ").Append(Q(rule.AssertionId)).Append('\n');
        }

        sb.Append(indent).Append("  type: ").Append(sql ? "sql" : "text").Append('\n');
        if (sql)
        {
            sb.Append(indent).Append("  query: ").Append(Q(expression!)).Append('\n');
        }
        else
        {
            sb.Append(indent).Append("  description: ").Append(Q(string.IsNullOrWhiteSpace(description) ? name : description)).Append('\n');
        }

        sb.Append(indent).Append("  severity: ").Append(rule.Severity switch { AssertionSeverity.Critical => "critical", AssertionSeverity.Warning => "warning", _ => "info" }).Append('\n');
    }

    private static (string? Name, string? Description, string? Expression) ReadRule(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return (null, null, null);
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            string? Get(string name) => doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            return (Get("name"), Get("description"), Get("expression"));
        }
        catch (JsonException)
        {
            return (null, null, null);
        }
    }

    private static string Status(DataContractStatus status) => status switch
    {
        DataContractStatus.Active or DataContractStatus.Broken => "active",
        DataContractStatus.Deprecated => "deprecated",
        _ => "draft",
    };

    /// <summary>A JSON string is a valid double quoted YAML scalar, so every value is quoted and escaped the same way.</summary>
    private static string Q(string value) => JsonSerializer.Serialize(value, JsonSerializerOptions.Default);
}
