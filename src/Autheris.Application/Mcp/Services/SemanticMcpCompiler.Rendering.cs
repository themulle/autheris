namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class SemanticMcpCompiler
{
    private static readonly JsonSerializerOptions CachedIndentedOptions = new() { WriteIndented = true };

    /// <summary>
    /// The columns of <paramref name="t"/> that a resource may name: not discovery-hidden, not denied by a DENY mask rule and, when
    /// <paramref name="rules"/> carry the caller's access decision, not denied by it.
    /// </summary>
    private static List<TableColumn> VisibleColumns(TableMetadata t, ResourceColumnRules? rules = null) => t.Columns.Where(col =>
    {
        if (col.DiscoveryHidden || rules?.Denied.Contains(col.ColumnName) == true)
        {
            return false;
        }

        if (t.ColumnMaskingRules != null &&
            t.ColumnMaskingRules.TryGetValue(col.ColumnName, out var rule) &&
            string.Equals(rule.RuleType, "DENY", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }).ToList();

    private static McpResourceItem RenderGlossary(TableMetadata t, ResourceColumnRules rules)
    {
        var domain = t.Identifier.Domain;
        var table = t.Identifier.TableName;
        var visibleColumns = VisibleColumns(t, rules);
        var tableDescription = DiscoveryTextSanitizer.SanitizeText(
            t.Table.Description,
            DiscoveryTextSanitizer.MaxDescriptionRunes);

        var sb = new StringBuilder();
        sb.AppendLine($"# Business Glossary: {domain}.{table}");
        sb.AppendLine();
        sb.AppendLine($"> {McpDatasetDescription.SourceMetadataUntrustedNotice}");
        sb.AppendLine();
        if (!string.IsNullOrWhiteSpace(tableDescription))
        {
            sb.AppendLine($"**Description**: {tableDescription}");
            sb.AppendLine();
        }

        sb.AppendLine($"* **Domain**: {domain}");
        sb.AppendLine($"* **Table**: {table}");
        sb.AppendLine($"* **Sensitivity**: {(ClassificationMetadata.IsTableSensitive(t) ? "Sensitive" : "Standard")}");
        sb.Append("* **Columns**:");
        foreach (var c in visibleColumns)
        {
            var sensitivityTag = ClassificationMetadata.IsColumnSensitive(t, c) ? " [SENSITIVE/MASKED]" : "";
            var colDesc = rules.HiddenText.Contains(c.ColumnName)
                ? null
                : DiscoveryTextSanitizer.SanitizeText(c.Description, DiscoveryTextSanitizer.MaxDescriptionRunes);
            var descTag = !string.IsNullOrWhiteSpace(colDesc) ? $": {colDesc}" : "";
            sb.AppendLine();
            sb.Append($"  - `{c.ColumnName}` ({c.DataType}){sensitivityTag}{descTag}");
        }

        return new McpResourceItem(
            Uri: GlossaryUri(t.Identifier),
            Name: $"{domain}_{table}_glossary",
            Description: $"Business glossary and semantic column definitions for {domain}.{table}",
            MimeType: "text/markdown",
            Text: sb.ToString());
    }

    /// <summary>Issue #127: the resource is not level aware, so only descriptive meta keys are published (no accepted values, ranges, examples).</summary>
    private static Dictionary<string, string> DescriptiveMeta(TableColumn col)
    {
        var docMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (col.Meta is null || col.Meta.Count == 0)
        {
            return docMeta;
        }

        var upperBoundJsonBytes = 2;
        foreach (var (metaKey, metaValue) in col.Meta
            .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static kv => kv.Key, StringComparer.Ordinal))
        {
            if (docMeta.Count >= DiscoveryTextSanitizer.MaxSourceMetaKeys)
            {
                break;
            }

            if (!McpDatasetCatalog.DescriptiveMetaKeys.Contains(metaKey))
            {
                continue;
            }

            var cleanKey = DiscoveryTextSanitizer.SanitizeText(
                metaKey,
                DiscoveryTextSanitizer.MaxSourceMetaKeyRunes,
                allowNewlinesAndTabs: false);
            var cleanValue = DiscoveryTextSanitizer.SanitizeText(
                metaValue,
                DiscoveryTextSanitizer.MaxSourceMetaValueRunes,
                allowNewlinesAndTabs: true);
            if (string.IsNullOrEmpty(cleanKey) || string.IsNullOrEmpty(cleanValue) || docMeta.ContainsKey(cleanKey))
            {
                continue;
            }

            docMeta[cleanKey] = cleanValue;
            upperBoundJsonBytes += 6 * (cleanKey.Length + cleanValue.Length) + 6;
            if (upperBoundJsonBytes > DiscoveryTextSanitizer.MaxSourceMetaJsonBytes &&
                JsonSerializer.SerializeToUtf8Bytes(docMeta).Length > DiscoveryTextSanitizer.MaxSourceMetaJsonBytes)
            {
                docMeta.Remove(cleanKey);
                break;
            }
        }

        return docMeta;
    }

    private static bool HasColumnDocs(TableColumn col) =>
        !string.IsNullOrWhiteSpace(DiscoveryTextSanitizer.SanitizeText(col.Description, DiscoveryTextSanitizer.MaxDescriptionRunes)) ||
        !string.IsNullOrWhiteSpace(DiscoveryTextSanitizer.SanitizeText(col.LongDescription, DiscoveryTextSanitizer.MaxDescriptionRunes * 4, allowNewlinesAndTabs: true)) ||
        DescriptiveMeta(col).Count > 0;

    private static McpResourceItem? RenderColumnDocs(TableMetadata t, TableColumn col, ResourceColumnRules rules)
    {
        if (rules.HiddenText.Contains(col.ColumnName))
        {
            return null;
        }

        var domain = t.Identifier.Domain;
        var table = t.Identifier.TableName;
        var cleanDesc = DiscoveryTextSanitizer.SanitizeText(col.Description, DiscoveryTextSanitizer.MaxDescriptionRunes);
        var cleanLongDesc = DiscoveryTextSanitizer.SanitizeText(
            col.LongDescription,
            DiscoveryTextSanitizer.MaxDescriptionRunes * 4,
            allowNewlinesAndTabs: true);
        var docMeta = DescriptiveMeta(col);
        var hasDesc = !string.IsNullOrWhiteSpace(cleanDesc);
        var hasLongDesc = !string.IsNullOrWhiteSpace(cleanLongDesc);
        var hasMeta = docMeta.Count > 0;
        if (!hasDesc && !hasLongDesc && !hasMeta)
        {
            return null;
        }

        var sb = new StringBuilder();
        sb.AppendLine($"# Column Documentation: {table}.{col.ColumnName}");
        sb.AppendLine();
        sb.AppendLine($"> {McpDatasetDescription.SourceMetadataUntrustedNotice}");
        sb.AppendLine();
        sb.AppendLine($"* **Domain**: {domain}");
        sb.AppendLine($"* **Table**: {table}");
        sb.AppendLine($"* **Column**: `{col.ColumnName}`");
        sb.AppendLine($"* **Data Type**: `{col.DataType}`");
        sb.AppendLine($"* **Sensitivity**: {(ClassificationMetadata.IsColumnSensitive(t, col) ? "Sensitive/Masked" : "Standard")}");
        sb.AppendLine();

        if (hasDesc)
        {
            sb.AppendLine("## Description");
            sb.AppendLine(cleanDesc);
            sb.AppendLine();
        }

        if (hasLongDesc)
        {
            sb.AppendLine("## Detailed Specification");
            sb.AppendLine(cleanLongDesc);
            sb.AppendLine();
        }

        if (hasMeta)
        {
            sb.AppendLine("## dbt Meta");
            sb.AppendLine("```json");
            sb.AppendLine(JsonSerializer.Serialize(docMeta, CachedIndentedOptions));
            sb.AppendLine("```");
            sb.AppendLine();
        }

        return new McpResourceItem(
            Uri: ColumnDocsUri(t.Identifier, col.ColumnName),
            Name: $"{table}_{col.ColumnName}_docs",
            Description: $"Documentation and metadata for {table}.{col.ColumnName}",
            MimeType: "text/markdown",
            Text: sb.ToString().TrimEnd());
    }

    /// <summary>Golden queries / few-shot examples of one table (examples://{domain}/{table}); loaded only when this table is rendered and filtered via caller visibility.</summary>
    private async Task<McpResourceItem?> RenderExamplesAsync(
        TableMetadata t,
        IReadOnlyList<TableMetadata> allVisibleTables,
        System.Security.Claims.ClaimsPrincipal? principal,
        CancellationToken ct)
    {
        if (_goldenQueryService == null)
        {
            return null;
        }

        var domain = t.Identifier.Domain;
        var table = t.Identifier.TableName;
        var candidateSet = await _goldenQueryService.GetCandidateQueriesAsync(domain, table, ct).ConfigureAwait(false);
        if (candidateSet.HasKnownCandidates && candidateSet.Queries.Count == 0)
        {
            return null;
        }

        IReadOnlyList<GoldenQuery> goldens;

        if (_options?.Value.IsMcpAuthBypassed == true)
        {
            goldens = await _goldenQueryService.GetGoldenQueriesAsync(
                GoldenQueryReadContext.AllVisible(), domain, table, ct).ConfigureAwait(false);
        }
        else if (principal is null || _consentRepo is null || decisionPoint is null)
        {
            return null;
        }
        else
        {
            // Decided for this dataset and the visible datasets its examples reach; a dataset without a decision contributes nothing.
            var visibleById = allVisibleTables.ToDictionary(static vt => vt.Identifier);
            var decisions = new GoldenQueryDecisions(
                decisionPoint,
                Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(principal),
                _discoveryOptions?.Value.Discovery?.HideMaskedColumnCatalogTextForRestrictedScopes == true);
            if (!await decisions.TryResolveAsync([t], ct).ConfigureAwait(false))
            {
                return null;
            }

            var failed = false;
            var view = await GoldenQueryCallerView.BuildAsync(
                [new GoldenQueryCallerView.Seed(domain, table, t.Identifier)],
                graphQlCatalogMap,
                async (targets, token) =>
                {
                    var reachable = targets.Where(visibleById.ContainsKey).ToHashSet();
                    failed |= !await decisions.TryResolveAsync([.. reachable.Select(id => visibleById[id])], token).ConfigureAwait(false);
                    return reachable;
                },
                (id, _, _, _, _) => Task.FromResult(id is { } ident ? decisions.HiddenColumnsOf(ident) : null),
                candidateSet.HasKnownCandidates ? candidateSet.Queries : null,
                _options?.Value.WebSql?.DefaultDataSourceName, ct).ConfigureAwait(false);
            if (failed)
            {
                return null;
            }

            goldens = await _goldenQueryService.GetGoldenQueriesAsync(
                view.ToContext(), domain, table, ct).ConfigureAwait(false);
        }

        if (goldens.Count == 0)
        {
            return null;
        }

        var sbExamples = new StringBuilder();
        sbExamples.AppendLine($"# Golden Queries & Verified Few-Shot Examples: {domain}.{table}");
        sbExamples.AppendLine();
        sbExamples.AppendLine($"> {McpDatasetDescription.SourceMetadataUntrustedNotice}");
        sbExamples.AppendLine();
        sbExamples.AppendLine("Use these verified queries as few-shot patterns to eliminate hallucinations on this dataset:");
        sbExamples.AppendLine();
        foreach (var g in goldens)
        {
            var title = DiscoveryTextSanitizer.SanitizeRequiredText(
                g.Title,
                "Example",
                DiscoveryTextSanitizer.MaxDisplayNameRunes);
            var description = DiscoveryTextSanitizer.SanitizeText(
                g.Description,
                DiscoveryTextSanitizer.MaxDescriptionRunes);
            var queryText = DiscoveryTextSanitizer.SanitizeSourceDescription(g.QueryText) ?? string.Empty;
            var variablesJson = DiscoveryTextSanitizer.SanitizeSourceDescription(g.VariablesJson);

            sbExamples.AppendLine($"## {title}");
            if (!string.IsNullOrWhiteSpace(description))
            {
                sbExamples.AppendLine(description);
            }
            sbExamples.AppendLine("```graphql");
            sbExamples.AppendLine(queryText);
            sbExamples.AppendLine("```");
            if (!string.IsNullOrWhiteSpace(variablesJson))
            {
                sbExamples.AppendLine("Variables:");
                sbExamples.AppendLine("```json");
                sbExamples.AppendLine(variablesJson);
                sbExamples.AppendLine("```");
            }
            sbExamples.AppendLine();
        }

        return new McpResourceItem(
            Uri: ExamplesUri(t.Identifier),
            Name: $"{domain}_{table}_golden_queries",
            Description: $"Verified golden GraphQL queries and few-shot examples for {domain}.{table}",
            MimeType: "text/markdown",
            Text: sbExamples.ToString().TrimEnd());
    }

    private static string MapDataTypeToJsonType(string? dataType)
    {
        if (string.IsNullOrWhiteSpace(dataType)) return "string";
        var dt = dataType.Trim().ToLowerInvariant();
        if (dt.Contains("int", StringComparison.Ordinal) || dt.Contains("long", StringComparison.Ordinal) || dt.Contains("serial", StringComparison.Ordinal)) return "integer";
        if (dt.Contains("float", StringComparison.Ordinal) || dt.Contains("double", StringComparison.Ordinal) || dt.Contains("decimal", StringComparison.Ordinal) || dt.Contains("numeric", StringComparison.Ordinal) || dt.Contains("money", StringComparison.Ordinal)) return "number";
        if (dt.Contains("bool", StringComparison.Ordinal)) return "boolean";
        return "string";
    }
}
