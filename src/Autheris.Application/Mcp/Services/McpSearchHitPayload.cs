namespace Autheris.Application.Mcp.Services;

using System;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>One entry of the <c>search_catalog</c> answer. The hit is already limited to what the caller may see.</summary>
internal static class McpSearchHitPayload
{
    public static object Of(CatalogSearchHit h, GatewayOptions? gatewayOptions, bool includeJoins) => new
    {
        table = McpDatasetCatalog.DatasetIdOf(h),
        sqlName = string.Equals(h.Kind, CatalogEntryKey.KindProcedure, StringComparison.Ordinal)
            ? null
            : McpDatasetCatalog.SqlNameOf(h.TableIdentifier, gatewayOptions),
        domain = h.Domain,
        display_name = DiscoveryTextSanitizer.SanitizeText(h.DisplayName, DiscoveryTextSanitizer.MaxDisplayNameRunes),
        description = DiscoveryTextSanitizer.Summarize(h.Description),
        language = h.Language,
        relevance_score = Math.Round(h.CombinedScore, 4),
        accessStatus = h.AccessStatus,
        matched_terms = h.MatchedTerms.Select(t => DiscoveryTextSanitizer.SanitizeRequiredText(t, string.Empty, DiscoveryTextSanitizer.MaxDisplayNameRunes)).ToList(),
        matched_columns = h.RelevantColumns,
        matched_metrics = h.MatchedMetrics,
        matched_concepts = h.MatchedConcepts?.Select(c => new { id = c.Id, label = c.Label, status = c.Status, matched_label = c.MatchedLabel, columns = c.Columns }).ToList(),
        granularity = h.Granularity,
        logical_table = h.LogicalTable,
        table_role = h.TableRole,
        variants = h.Variants?.Select(v => new { table = v.Dataset, display_name = v.DisplayName, table_role = v.Role }).ToList(),
        columns = h.RelevantColumns.Select(c => new { name = c, sqlName = c }).ToList(),
        join_relations = includeJoins
            ? h.RelatedJoinPaths.Select(r => new
            {
                target_table = McpDatasetCatalog.DatasetId(r.ToTable),
                direction = r.Incoming ? "INCOMING" : "OUTGOING",
                join_condition = $"{h.TableIdentifier.TableName}.{r.FromColumn} = {r.ToTable.TableName}.{r.ToColumn}"
            }).ToList()
            : null
    };
}
