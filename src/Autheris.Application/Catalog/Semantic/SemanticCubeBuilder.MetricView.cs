namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Model;

public static partial class SemanticCubeBuilder
{
    public static DiscoverySemanticInfo BuildForMetricView(TableMetadata mvTable)
    {
        ArgumentNullException.ThrowIfNull(mvTable);
        var descriptor = SemanticBackendResolver.Resolve(model: null, mvTable);

        var dimensionCols = mvTable.Columns
            .Where(static c => c.Role == MetricViewColumnRole.Dimension && !c.DiscoveryHidden)
            .ToList();
        var measureCols = mvTable.Columns
            .Where(static c => c.Role == MetricViewColumnRole.Measure && !c.DiscoveryHidden)
            .ToList();

        var defaultViewGrain = mvTable.Table.SourceMeta is not null &&
                               mvTable.Table.SourceMeta.TryGetValue("grain", out var vg) &&
                               !string.IsNullOrWhiteSpace(vg)
            ? vg.Trim().ToLowerInvariant()
            : null;

        var dimensions = new List<DiscoverySemanticDimension>(dimensionCols.Count);
        foreach (var c in dimensionCols)
        {
            dimensions.Add(BuildMetricViewDimension(c, defaultViewGrain));
        }

        var dimNames = dimensions.Select(static d => d.Name).ToList();
        var timeDims = dimensions.Where(static d => string.Equals(d.Kind, "time", StringComparison.OrdinalIgnoreCase)).ToList();

        var hierarchies = SemanticMetaReader.BuildHierarchies(dimensions);
        var facts = new List<DiscoverySemanticFact>(measureCols.Count);
        var metrics = new List<DiscoverySemanticMetric>(measureCols.Count);

        foreach (var c in measureCols)
        {
            var meta = c.Meta;
            var label = ReadMetaText(meta, "label") ?? c.DisplayName ?? c.ColumnName;
            var shortLabel = ReadMetaText(meta, "short_label");
            var unit = ReadMetaText(meta, "unit");
            var filterText = ReadMetaText(meta, "filter_text");
            var agg = ReadMetaText(meta, "aggregation") ?? ReadMetaText(meta, "agg");
            var column = ReadMetaText(meta, "column") ?? ReadMetaText(meta, "expr") ?? c.ColumnName;
            var group = meta.TryGetValue("group", out var rg) && SemanticMetaReader.TryParseGroupString(rg, out var pg) ? pg : null;
            var format = meta.TryGetValue("format", out var rf) && SemanticMetaReader.TryParseFormatString(rf, out var pf)
                ? SemanticMetaReader.ToDiscoveryFormat(pf)
                : null;
            var synonyms = meta.TryGetValue("synonyms", out var rs) && SemanticMetaReader.TryParseSynonymsString(rs, out var ps, out _)
                ? ps
                : null;
            var kind = NormalizeMetricKind(ReadMetaText(meta, "kind") ?? ReadMetaText(meta, "type"));
            var expr = kind is "ratio" or "derived" or "conversion" ? ReadMetaText(meta, "expr") : null;
            var metricGrains = ResolveMetricViewMetricGranularities(meta, timeDims);

            facts.Add(new DiscoverySemanticFact(
                Name: c.ColumnName,
                Label: label,
                Aggregation: agg?.ToLowerInvariant(),
                Column: column,
                Unit: unit,
                Format: format,
                Group: group));

            metrics.Add(new DiscoverySemanticMetric(
                Name: c.ColumnName,
                Type: kind,
                Description: c.Description,
                Unit: unit,
                AllowedTimeGranularities: metricGrains,
                Label: label,
                ShortLabel: shortLabel,
                Kind: kind,
                Group: group,
                Format: format,
                Aggregation: kind is "simple" or "cumulative" ? agg?.ToLowerInvariant() : null,
                Fact: kind is "simple" or "cumulative" ? c.ColumnName : null,
                Inputs: null,
                Expression: expr,
                FilterText: filterText,
                Dimensions: dimNames,
                Granularities: metricGrains,
                Synonyms: synonyms));
        }

        var entities = ParseMetricViewEntities(mvTable.Table.SourceMeta);
        var examples = ParseMetricViewExamples(mvTable.Table.SourceMeta);
        var primaryEntity = entities?.FirstOrDefault(static e => string.Equals(e.Kind, "primary", StringComparison.OrdinalIgnoreCase))?.Name
            ?? entities?.FirstOrDefault()?.Name;
        var defaultTimeDim = timeDims.FirstOrDefault()?.Name;

        return new DiscoverySemanticInfo(
            Backend: descriptor.Backend,
            Enforcement: descriptor.Enforcement,
            Metrics: metrics,
            Dimensions: dimensions,
            PrimaryEntity: primaryEntity,
            DefaultTimeDimension: defaultTimeDim,
            BaseObjects: [mvTable.Identifier.ToString()],
            Counts: new DiscoverySemanticCounts(metrics.Count, dimensions.Count, facts.Count),
            Hierarchies: hierarchies,
            Facts: facts.Count > 0 ? facts : null,
            Entities: entities,
            Examples: examples);
    }

    private static DiscoverySemanticDimension BuildMetricViewDimension(TableColumn col, string? defaultViewGrain)
    {
        var meta = col.Meta;
        var label = ReadMetaText(meta, "label") ?? col.DisplayName ?? col.ColumnName;
        var explicitType = ReadMetaText(meta, "kind") ?? ReadMetaText(meta, "type");
        var explicitGrain = ReadMetaText(meta, "time_granularity") ?? ReadMetaText(meta, "grain");
        var isTime = string.Equals(explicitType, "time", StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(explicitGrain)
            || IsTemporalDataType(col.DataType);

        var grain = isTime ? (explicitGrain?.ToLowerInvariant() ?? defaultViewGrain) : null;
        IReadOnlyList<string>? explicitGrains = meta.TryGetValue("allowed_time_granularities", out var ag)
            ? ParseStringListOrCsv(ag)
            : null;
        var granularities = isTime ? ComputeDimensionGranularities(grain, explicitGrains) : null;

        var group = meta.TryGetValue("group", out var rg) && SemanticMetaReader.TryParseGroupString(rg, out var pg) ? pg : null;
        var hierarchy = ReadMetaText(meta, "hierarchy");
        int? level = meta.TryGetValue("level", out var rl) && int.TryParse(rl.Trim(), out var lv) && lv >= 0 ? lv : null;
        var synonyms = meta.TryGetValue("synonyms", out var rs) && SemanticMetaReader.TryParseSynonymsString(rs, out var ps, out _) ? ps : null;

        return new DiscoverySemanticDimension(
            Name: col.ColumnName,
            Type: isTime ? "time" : "categorical",
            Description: col.Description,
            TimeGranularity: grain,
            AllowedTimeGranularities: granularities,
            Label: label,
            Kind: isTime ? "time" : "categorical",
            Group: group,
            Granularity: grain,
            Granularities: granularities,
            Hierarchy: hierarchy,
            Level: level,
            Synonyms: synonyms);
    }

    private static IReadOnlyList<string>? ResolveMetricViewMetricGranularities(
        IReadOnlyDictionary<string, string> meta,
        IReadOnlyList<DiscoverySemanticDimension> timeDims)
    {
        var explicitAllowed = meta.TryGetValue("allowed_time_granularities", out var raw)
            ? ParseStringListOrCsv(raw)
            : null;
        var primaryTime = timeDims.FirstOrDefault();
        if (explicitAllowed is null && primaryTime is null)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var g in OrderedStandardGrains)
        {
            if (explicitAllowed is { Count: > 0 } && !explicitAllowed.Contains(g, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (primaryTime?.Granularities is { Count: > 0 } && !primaryTime.Granularities.Contains(g, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            list.Add(g);
        }

        return list;
    }

    private static IReadOnlyList<DiscoverySemanticEntity>? ParseMetricViewEntities(IReadOnlyDictionary<string, string>? sourceMeta)
    {
        if (sourceMeta is null || !sourceMeta.TryGetValue("entities", out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    var list = new List<DiscoverySemanticEntity>();
                    foreach (var item in doc.RootElement.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
                        {
                            list.Add(new DiscoverySemanticEntity(s.Trim(), s.Trim(), "primary"));
                        }
                        else if (item.ValueKind == JsonValueKind.Object && item.TryGetProperty("name", out var np) && np.GetString() is { } nm && !string.IsNullOrWhiteSpace(nm))
                        {
                            var lbl = item.TryGetProperty("label", out var lp) && lp.ValueKind == JsonValueKind.String ? lp.GetString() : nm;
                            var knd = item.TryGetProperty("kind", out var kp) && kp.ValueKind == JsonValueKind.String ? kp.GetString() :
                                item.TryGetProperty("type", out var tp) && tp.ValueKind == JsonValueKind.String ? tp.GetString() : "primary";
                            list.Add(new DiscoverySemanticEntity(nm.Trim(), lbl, string.IsNullOrWhiteSpace(knd) ? "primary" : knd!.Trim().ToLowerInvariant()));
                        }
                    }

                    return list.Count > 0 ? list : null;
                }
            }
            catch (JsonException)
            {
                return null;
            }
        }

        var names = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return names.Length > 0
            ? names.Select(static n => new DiscoverySemanticEntity(n, n, "primary")).ToList()
            : null;
    }

    private static IReadOnlyList<DiscoverySemanticExample>? ParseMetricViewExamples(IReadOnlyDictionary<string, string>? sourceMeta)
    {
        if (sourceMeta is null)
        {
            return null;
        }

        var raw = sourceMeta.TryGetValue("saved_queries", out var sq) ? sq
            : sourceMeta.TryGetValue("examples", out var ex) ? ex
            : null;
        if (string.IsNullOrWhiteSpace(raw) || !raw.TrimStart().StartsWith("[", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var list = new List<DiscoverySemanticExample>();
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var name = item.TryGetProperty("name", out var np) && np.ValueKind == JsonValueKind.String ? np.GetString() : null;
                if (string.IsNullOrWhiteSpace(name))
                {
                    continue;
                }

                var label = item.TryGetProperty("label", out var lp) && lp.ValueKind == JsonValueKind.String ? lp.GetString() : name;
                var desc = item.TryGetProperty("description", out var dp) && dp.ValueKind == JsonValueKind.String ? dp.GetString() : null;
                var metrics = ReadStringArray(item, "metrics");
                var groupBy = ReadStringArray(item, "groupBy") ?? ReadStringArray(item, "group_by");
                list.Add(new DiscoverySemanticExample(name.Trim(), label, desc, metrics, groupBy));
            }

            return list.Count > 0 ? list : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static IReadOnlyList<string>? ReadStringArray(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
            {
                list.Add(s.Trim());
            }
        }

        return list.Count > 0 ? list : null;
    }

    private static IReadOnlyList<string>? ParseStringListOrCsv(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    var items = new List<string>();
                    foreach (var el in doc.RootElement.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
                        {
                            items.Add(s.Trim().ToLowerInvariant());
                        }
                    }

                    return items.Count > 0 ? items : null;
                }
            }
            catch (JsonException)
            {
                return null;
            }
        }

        var parts = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(static s => s.ToLowerInvariant())
            .ToList();
        return parts.Count > 0 ? parts : null;
    }

    private static bool IsTemporalDataType(string? dataType) =>
        !string.IsNullOrWhiteSpace(dataType) &&
        (dataType.Contains("timestamp", StringComparison.OrdinalIgnoreCase) ||
         dataType.Contains("date", StringComparison.OrdinalIgnoreCase));

    private static string? ReadMetaText(IReadOnlyDictionary<string, string> meta, string key) =>
        meta.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val.Trim() : null;
}
