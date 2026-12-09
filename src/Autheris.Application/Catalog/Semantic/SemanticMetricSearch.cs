namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Issue #1753: makes the metrics of a semantic model findable through catalog search. The metric texts (name, label, short label,
/// synonyms, description, group path) are attached in memory to the model's virtual table (<see cref="TableMetadata.SemanticMetrics"/>);
/// they are never persisted. A table is only enriched from the semantic catalog partition of the tenant that owns it.
/// </summary>
public static class SemanticMetricSearch
{
    /// <summary>The most matched metric names a search hit reports.</summary>
    public const int MaxMatchedMetrics = 5;

    /// <summary>
    /// Returns <paramref name="tables"/> with the metric texts attached to every semantic virtual table. When
    /// <paramref name="onlyTenant"/> is set, only that tenant's virtual tables are enriched. The input list is returned as is when there is
    /// nothing to enrich. A catalog failure leaves the tables unenriched (no broader match, fail closed).
    /// </summary>
    public static async Task<IReadOnlyList<TableMetadata>> EnrichAsync(
        IReadOnlyList<TableMetadata> tables,
        ISemanticCatalogService? semanticCatalog,
        TenantId? onlyTenant,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tables);
        if (semanticCatalog is null || tables.Count == 0)
        {
            return tables;
        }

        Dictionary<string, List<int>>? indexesByTenant = null;
        for (var i = 0; i < tables.Count; i++)
        {
            var table = tables[i];
            if (TenantOf(table, onlyTenant) is not { } tenant)
            {
                continue;
            }

            indexesByTenant ??= new Dictionary<string, List<int>>(StringComparer.Ordinal);
            if (!indexesByTenant.TryGetValue(tenant.Value, out var list))
            {
                indexesByTenant[tenant.Value] = list = [];
            }

            list.Add(i);
        }

        if (indexesByTenant is null)
        {
            return tables;
        }

        TableMetadata[]? enriched = null;
        foreach (var (tenantValue, indexes) in indexesByTenant)
        {
            var tenant = new TenantId(tenantValue);
            IReadOnlyList<DbtSemanticModel> models;
            IReadOnlyList<DbtMetric> metrics;
            try
            {
                models = await semanticCatalog.ListSemanticModelsAsync(tenant, ct).ConfigureAwait(false);
                metrics = models.Count == 0
                    ? []
                    : await semanticCatalog.ListMetricsAsync(modelOrDataset: null, tenant, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                continue;
            }

            if (models.Count == 0 || metrics.Count == 0)
            {
                continue;
            }

            Dictionary<string, DbtSemanticModel>? modelByName = null;
            foreach (var model in models)
            {
                if (!string.IsNullOrWhiteSpace(model.Name))
                {
                    (modelByName ??= new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase)).TryAdd(model.Name, model);
                }
            }

            foreach (var index in indexes)
            {
                var table = tables[index];
                if (modelByName is null || !modelByName.TryGetValue(table.Identifier.TableName, out var model))
                {
                    continue;
                }

                var modelMetrics = SemanticCubeBuilder.SelectModelMetrics(model, models, metrics);
                if (modelMetrics.Count == 0)
                {
                    continue;
                }

                var texts = new SemanticMetricSearchText[modelMetrics.Count];
                for (var m = 0; m < modelMetrics.Count; m++)
                {
                    texts[m] = ToSearchText(modelMetrics[m]);
                }

                enriched ??= CopyOf(tables);
                enriched[index] = table with { SemanticMetrics = texts };
            }
        }

        return enriched ?? tables;
    }

    /// <summary>The searchable texts of a metric.</summary>
    public static SemanticMetricSearchText ToSearchText(DbtMetric metric)
    {
        ArgumentNullException.ThrowIfNull(metric);
        return new SemanticMetricSearchText(
            metric.Name,
            metric.Label,
            metric.ShortLabel,
            metric.Synonyms ?? [],
            metric.Description,
            metric.Group ?? []);
    }

    /// <summary>Name-like texts of a metric (name, label, short label, synonyms, group path); the description is not included.</summary>
    public static IEnumerable<string> NameTexts(SemanticMetricSearchText metric)
    {
        ArgumentNullException.ThrowIfNull(metric);
        if (!string.IsNullOrWhiteSpace(metric.Name)) yield return metric.Name;
        if (!string.IsNullOrWhiteSpace(metric.Label)) yield return metric.Label;
        if (!string.IsNullOrWhiteSpace(metric.ShortLabel)) yield return metric.ShortLabel;
        foreach (var synonym in metric.Synonyms)
        {
            if (!string.IsNullOrWhiteSpace(synonym)) yield return synonym;
        }

        foreach (var group in metric.Group)
        {
            if (!string.IsNullOrWhiteSpace(group)) yield return group;
        }
    }

    /// <summary>Every searchable text of a metric (<see cref="NameTexts"/> and the description).</summary>
    public static IEnumerable<string> AllTexts(SemanticMetricSearchText metric)
    {
        foreach (var text in NameTexts(metric))
        {
            yield return text;
        }

        if (!string.IsNullOrWhiteSpace(metric.Description)) yield return metric.Description;
    }

    /// <summary>
    /// The names of the <paramref name="metrics"/> that match the most terms of <paramref name="query"/> (at least one), in input order,
    /// at most <see cref="MaxMatchedMetrics"/>. Null when nothing matches.
    /// </summary>
    public static IReadOnlyList<string>? MatchedMetricNames(IReadOnlyList<DiscoverySemanticMetric>? metrics, string? query)
    {
        if (metrics is not { Count: > 0 } || string.IsNullOrWhiteSpace(query))
        {
            return null;
        }

        var texts = new SemanticMetricSearchText[metrics.Count];
        for (var i = 0; i < metrics.Count; i++)
        {
            var m = metrics[i];
            texts[i] = new SemanticMetricSearchText(m.Name, m.Label, m.ShortLabel, m.Synonyms ?? [], m.Description, m.Group ?? []);
        }

        return MatchedMetricNames(texts, SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false));
    }

    /// <summary>The names of the <paramref name="metrics"/> that match the most of <paramref name="terms"/> (at least one); null when none.</summary>
    public static IReadOnlyList<string>? MatchedMetricNames(IReadOnlyList<SemanticMetricSearchText> metrics, IReadOnlyList<string> terms)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(terms);
        if (metrics.Count == 0 || terms.Count == 0)
        {
            return null;
        }

        var best = 0;
        List<string>? matched = null;
        foreach (var metric in metrics)
        {
            var count = MatchingTermCount(terms, metric);
            if (count == 0 || count < best)
            {
                continue;
            }

            if (count > best)
            {
                best = count;
                matched?.Clear();
            }

            matched ??= [];
            if (matched.Count < MaxMatchedMetrics)
            {
                matched.Add(metric.Name);
            }
        }

        return matched is { Count: > 0 } ? matched : null;
    }

    /// <summary>The number of <paramref name="terms"/> found as or inside a token of the metric's texts.</summary>
    internal static int MatchingTermCount(IReadOnlyList<string> terms, SemanticMetricSearchText metric)
    {
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        foreach (var text in AllTexts(metric))
        {
            foreach (var token in SmartSchemaTokenizer.Tokenize(text, expandAbbreviations: false))
            {
                tokens.Add(token);
            }
        }

        var count = 0;
        foreach (var term in terms)
        {
            var lowered = term.ToLowerInvariant();
            foreach (var token in tokens)
            {
                if (token.Contains(lowered, StringComparison.Ordinal))
                {
                    count++;
                    break;
                }
            }
        }

        return count;
    }

    private static TenantId? TenantOf(TableMetadata table, TenantId? onlyTenant)
    {
        if (!SemanticVirtualTables.IsVirtualTable(table))
        {
            return null;
        }

        if (onlyTenant is { } only)
        {
            return SemanticVirtualTables.BelongsToTenant(table, only) ? (TenantId?)only : null;
        }

        if (string.IsNullOrWhiteSpace(table.OwnerTenantId) || !TenantId.TryParse(table.OwnerTenantId, out var owner) || owner.Value is null)
        {
            return null;
        }

        return SemanticVirtualTables.BelongsToTenant(table, owner) ? (TenantId?)owner : null;
    }

    private static TableMetadata[] CopyOf(IReadOnlyList<TableMetadata> tables)
    {
        var copy = new TableMetadata[tables.Count];
        for (var i = 0; i < tables.Count; i++)
        {
            copy[i] = tables[i];
        }

        return copy;
    }
}
