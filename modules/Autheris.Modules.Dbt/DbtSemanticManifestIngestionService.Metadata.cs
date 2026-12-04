namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class DbtSemanticManifestIngestionService
{
    internal sealed record ParsedModelProductMetadata(
        string ModelName,
        Sid? ProductOwner,
        CatalogVisibilityMode Visibility,
        bool DiscoveryHidden,
        ProtectionClass? DefaultClass,
        IReadOnlyList<SemanticImportDiagnostic> Diagnostics);

    private static DbtSemanticManifest Parse(string manifestJson)
    {
        using var doc = JsonDocument.Parse(manifestJson);
        var root = doc.RootElement;
        var diagnostics = new List<SemanticImportDiagnostic>();

        var semanticModels = new List<DbtSemanticModel>();
        if (root.TryGetProperty("semantic_models", out var modelsElem) && modelsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in modelsElem.EnumerateArray())
            {
                semanticModels.Add(ParseSemanticModel(m, diagnostics));
            }
        }

        string manifestVersion = "1.0";
        if (root.TryGetProperty("version", out var vElem) && vElem.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(vElem.GetString()))
        {
            manifestVersion = vElem.GetString()!;
        }
        else if (root.TryGetProperty("project_configuration", out var pcElem) && pcElem.ValueKind == JsonValueKind.Object &&
                 pcElem.TryGetProperty("version", out var pcvElem) && pcvElem.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(pcvElem.GetString()))
        {
            manifestVersion = pcvElem.GetString()!;
        }

        var metrics = new List<DbtMetric>();
        if (root.TryGetProperty("metrics", out var metricsElem) && metricsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var mt in metricsElem.EnumerateArray())
            {
                metrics.Add(ParseMetric(mt, manifestVersion, diagnostics));
            }
        }

        var timeSpines = ParseTimeSpines(root);
        var savedQueries = ParseSavedQueries(root, diagnostics);
        return new DbtSemanticManifest(
            semanticModels,
            metrics,
            manifestVersion,
            timeSpines,
            SavedQueries: savedQueries,
            ImportDiagnostics: diagnostics.Count > 0 ? diagnostics : null);
    }

    private static DbtSemanticModel ParseSemanticModel(JsonElement m, List<SemanticImportDiagnostic> diagnostics)
    {
        var name = m.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() ?? "" : "";
        var desc = m.TryGetProperty("description", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() ?? "" : "";
        var label = ReadOptionalString(m, "label", diagnostics, name, null);
        var nodeRel = m.TryGetProperty("node_relation", out var nr) && nr.ValueKind == JsonValueKind.Object &&
                      nr.TryGetProperty("relation_name", out var rn) && rn.ValueKind == JsonValueKind.String
            ? rn.GetString() ?? ""
            : "";
        string? defaultAggTimeDim = null;
        if (m.TryGetProperty("defaults", out var defElem) && defElem.ValueKind == JsonValueKind.Object &&
            defElem.TryGetProperty("agg_time_dimension", out var datd) && datd.ValueKind == JsonValueKind.String)
        {
            defaultAggTimeDim = datd.GetString();
        }

        var entities = new List<DbtEntity>();
        if (m.TryGetProperty("entities", out var entitiesElem) && entitiesElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in entitiesElem.EnumerateArray())
            {
                var eName = e.TryGetProperty("name", out var en) && en.ValueKind == JsonValueKind.String ? en.GetString() ?? "" : "";
                var eType = e.TryGetProperty("type", out var et) && et.ValueKind == JsonValueKind.String ? et.GetString() ?? "" : "";
                var eRole = e.TryGetProperty("role", out var er) && er.ValueKind == JsonValueKind.String ? er.GetString() : null;
                var eExpr = e.TryGetProperty("expr", out var ee) && ee.ValueKind == JsonValueKind.String ? ee.GetString() : null;
                var eLabel = ReadOptionalString(e, "label", diagnostics, name, eName);
                entities.Add(new DbtEntity(eName, eType, eRole, eExpr, eLabel));
            }
        }

        var measures = new List<DbtMeasure>();
        if (m.TryGetProperty("measures", out var measuresElem) && measuresElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var ms in measuresElem.EnumerateArray())
            {
                measures.Add(ParseMeasure(ms, name, diagnostics));
            }
        }

        var dimensions = new List<DbtDimension>();
        if (m.TryGetProperty("dimensions", out var dimsElem) && dimsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var dim in dimsElem.EnumerateArray())
            {
                dimensions.Add(ParseDimension(dim, name, diagnostics));
            }
        }

        var modelMeta = ReadNodeMeta(m);
        _ = ExtractProductMetadata(m, name, modelMeta, diagnostics);

        return new DbtSemanticModel(
            name,
            desc,
            nodeRel,
            entities,
            measures,
            dimensions,
            defaultAggTimeDim,
            modelMeta.Count > 0 ? modelMeta : null,
            Label: label);
    }

    private static DbtMeasure ParseMeasure(JsonElement ms, string modelName, List<SemanticImportDiagnostic> diagnostics)
    {
        var msName = ms.TryGetProperty("name", out var msn) && msn.ValueKind == JsonValueKind.String ? msn.GetString() ?? "" : "";
        var agg = ms.TryGetProperty("agg", out var ag) && ag.ValueKind == JsonValueKind.String ? ag.GetString() ?? "sum" : "sum";
        var expr = ms.TryGetProperty("expr", out var ex) && ex.ValueKind == JsonValueKind.String ? ex.GetString() : null;
        var msDesc = ms.TryGetProperty("description", out var msd) && msd.ValueKind == JsonValueKind.String ? msd.GetString() : null;
        var msLabel = ReadOptionalString(ms, "label", diagnostics, modelName, msName);
        int? msMinGroupSize = ms.TryGetProperty("min_group_size", out var msmg) && msmg.TryGetInt32(out var msmgVal) ? msmgVal : null;
        string? msAggTimeDim = ms.TryGetProperty("agg_time_dimension", out var msatd) && msatd.ValueKind == JsonValueKind.String ? msatd.GetString() : null;

        var rawMeta = ReadNodeMetaElements(ms);
        string? msUnit = ReadUnit(ms, rawMeta, modelName, msName, diagnostics);
        var group = ReadGroupMeta(rawMeta, modelName, msName, diagnostics);
        var format = ReadFormatMeta(rawMeta, modelName, msName, diagnostics);

        return new DbtMeasure(msName, agg, expr, msDesc, msUnit, msMinGroupSize, msAggTimeDim, msLabel, group, format);
    }

    private static DbtDimension ParseDimension(JsonElement dim, string modelName, List<SemanticImportDiagnostic> diagnostics)
    {
        var dimName = dim.TryGetProperty("name", out var dn) && dn.ValueKind == JsonValueKind.String ? dn.GetString() ?? "" : "";
        var dimType = dim.TryGetProperty("type", out var dt) && dt.ValueKind == JsonValueKind.String ? dt.GetString() ?? "categorical" : "categorical";
        var dimDesc = dim.TryGetProperty("description", out var dd) && dd.ValueKind == JsonValueKind.String ? dd.GetString() : null;
        var dimLabel = ReadOptionalString(dim, "label", diagnostics, modelName, dimName);
        var isPart = dim.TryGetProperty("is_partition", out var ip) && ip.ValueKind == JsonValueKind.True;
        var dimExpr = dim.TryGetProperty("expr", out var dex) && dex.ValueKind == JsonValueKind.String ? dex.GetString() : null;
        string? dimTimeGranularity = null;
        IReadOnlyList<string>? dimAllowedGranularities = ParseStringListProperty(dim, "allowed_time_granularities");
        if (dim.TryGetProperty("type_params", out var dtp) && dtp.ValueKind == JsonValueKind.Object)
        {
            if (dtp.TryGetProperty("time_granularity", out var dtg) && dtg.ValueKind == JsonValueKind.String)
            {
                dimTimeGranularity = dtg.GetString();
            }

            dimAllowedGranularities ??= ParseStringListProperty(dtp, "defined_time_granularities")
                ?? ParseStringListProperty(dtp, "allowed_time_granularities");
        }

        var rawMeta = ReadNodeMetaElements(dim);
        var group = ReadGroupMeta(rawMeta, modelName, dimName, diagnostics);
        var synonyms = ReadSynonymsMeta(rawMeta, modelName, dimName, diagnostics);

        string? hierarchy = null;
        if (rawMeta.TryGetValue("hierarchy", out var hElem) && hElem.ValueKind != JsonValueKind.Null)
        {
            if (hElem.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(hElem.GetString()) &&
                hElem.GetString()!.Trim().Length <= SemanticMetaReader.MaxMetadataStringLength)
            {
                hierarchy = hElem.GetString()!.Trim();
            }
            else
            {
                diagnostics.Add(new SemanticImportDiagnostic(
                    "META_HIERARCHY_INVALID",
                    $"Dimension '{dimName}' on model '{modelName}' declares an invalid meta.hierarchy value.",
                    modelName,
                    dimName));
            }
        }

        int? level = null;
        if (rawMeta.TryGetValue("level", out var lvlElem) && lvlElem.ValueKind != JsonValueKind.Null)
        {
            if (SemanticMetaReader.TryParseLevel(lvlElem, out var parsedLevel))
            {
                level = parsedLevel;
                if (string.IsNullOrWhiteSpace(hierarchy))
                {
                    diagnostics.Add(new SemanticImportDiagnostic(
                        "META_HIERARCHY_MISSING",
                        $"Dimension '{dimName}' on model '{modelName}' specifies meta.level without meta.hierarchy.",
                        modelName,
                        dimName));
                }
            }
            else
            {
                diagnostics.Add(new SemanticImportDiagnostic(
                    "META_LEVEL_INVALID",
                    $"Dimension '{dimName}' on model '{modelName}' declares an invalid meta.level integer.",
                    modelName,
                    dimName));
            }
        }

        return new DbtDimension(
            dimName,
            dimType,
            dimDesc,
            isPart,
            TimeGranularity: dimTimeGranularity,
            AllowedTimeGranularities: dimAllowedGranularities,
            Expr: dimExpr,
            Label: dimLabel,
            Group: group,
            Hierarchy: hierarchy,
            Level: level,
            Synonyms: synonyms);
    }

    private static DbtMetric ParseMetric(JsonElement mt, string manifestVersion, List<SemanticImportDiagnostic> diagnostics)
    {
        var name = mt.TryGetProperty("name", out var mn) && mn.ValueKind == JsonValueKind.String ? mn.GetString() ?? "" : "";
        var type = mt.TryGetProperty("type", out var ty) && ty.ValueKind == JsonValueKind.String ? ty.GetString() ?? "simple" : "simple";
        var desc = mt.TryGetProperty("description", out var md) && md.ValueKind == JsonValueKind.String ? md.GetString() : null;
        var label = ReadOptionalString(mt, "label", diagnostics, null, name);
        var filter = mt.TryGetProperty("filter", out var mf)
            ? ExtractFilterTemplate(mf)
            : null;

        var dims = new List<string>();
        if (mt.TryGetProperty("dimensions", out var de) && de.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in de.EnumerateArray())
            {
                if (d.ValueKind == JsonValueKind.String && d.GetString() is { } ds) dims.Add(ds);
            }
        }

        string? typeParamsExpr = null;
        var measures = new List<string>();
        DbtMetricAggregationParams? aggregationParams = null;
        DbtMetricInput? numerator = null;
        DbtMetricInput? denominator = null;
        List<DbtMetricInput>? inputMetrics = null;
        string? cumulativeWindow = null;
        string? cumulativeGrainToDate = null;
        IReadOnlyList<string>? typeParamsGranularities = null;

        if (mt.TryGetProperty("type_params", out var tp) && tp.ValueKind == JsonValueKind.Object)
        {
            if (tp.TryGetProperty("expr", out var tpExpr) && tpExpr.ValueKind == JsonValueKind.String)
            {
                typeParamsExpr = tpExpr.GetString();
            }

            if (tp.TryGetProperty("metric_aggregation_params", out var mapElem) && mapElem.ValueKind == JsonValueKind.Object)
            {
                aggregationParams = ParseMetricAggregationParams(mapElem, tp, typeParamsExpr);
                if (string.Equals(type, "simple", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(type, "cumulative", StringComparison.OrdinalIgnoreCase))
                {
                    typeParamsExpr = null;
                }
            }

            if (tp.TryGetProperty("cumulative_type_params", out var ctpElem) && ctpElem.ValueKind == JsonValueKind.Object)
            {
                if (ctpElem.TryGetProperty("window", out var ctpWin) && ctpWin.ValueKind != JsonValueKind.Null)
                {
                    cumulativeWindow = ParseWindowOrOffsetString(ctpWin);
                }

                if (ctpElem.TryGetProperty("grain_to_date", out var ctpGtd) && ctpGtd.ValueKind == JsonValueKind.String)
                {
                    cumulativeGrainToDate = ctpGtd.GetString();
                }
            }

            if (cumulativeWindow is null && tp.TryGetProperty("window", out var tpWin) && tpWin.ValueKind != JsonValueKind.Null)
            {
                cumulativeWindow = ParseWindowOrOffsetString(tpWin);
            }

            if (cumulativeGrainToDate is null && tp.TryGetProperty("grain_to_date", out var tpGtd) && tpGtd.ValueKind == JsonValueKind.String)
            {
                cumulativeGrainToDate = tpGtd.GetString();
            }

            typeParamsGranularities = ParseStringListProperty(tp, "defined_time_granularities")
                ?? ParseStringListProperty(tp, "allowed_time_granularities");

            if (tp.TryGetProperty("measure", out var meas))
            {
                if (meas.ValueKind == JsonValueKind.String && meas.GetString() is { } msStr)
                {
                    measures.Add(msStr);
                }
                else if (meas.ValueKind == JsonValueKind.Object && meas.TryGetProperty("name", out var mnProp) && mnProp.GetString() is { } mnpStr)
                {
                    measures.Add(mnpStr);
                    if (meas.TryGetProperty("filter", out var measFilter))
                    {
                        var extractedMeasFilter = ExtractFilterTemplate(measFilter);
                        filter = CombineRawFilters(filter, extractedMeasFilter);
                    }
                }
            }

            if (tp.TryGetProperty("measures", out var measArr) && measArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var mItem in measArr.EnumerateArray())
                {
                    if (mItem.ValueKind == JsonValueKind.String && mItem.GetString() is { } mStr)
                    {
                        measures.Add(mStr);
                    }
                    else if (mItem.ValueKind == JsonValueKind.Object && mItem.TryGetProperty("name", out var mName) && mName.GetString() is { } mnStr)
                    {
                        measures.Add(mnStr);
                    }
                }
            }

            if (tp.TryGetProperty("numerator", out var numProp) && numProp.ValueKind != JsonValueKind.Null)
            {
                numerator = ParseMetricInput(numProp);
            }

            if (tp.TryGetProperty("denominator", out var denProp) && denProp.ValueKind != JsonValueKind.Null)
            {
                denominator = ParseMetricInput(denProp);
            }

            if (tp.TryGetProperty("metrics", out var metricsArr) && metricsArr.ValueKind == JsonValueKind.Array)
            {
                var parsedInputs = new List<DbtMetricInput>();
                foreach (var item in metricsArr.EnumerateArray())
                {
                    var input = ParseMetricInput(item);
                    if (input is not null)
                    {
                        parsedInputs.Add(input);
                    }
                }

                if (parsedInputs.Count > 0)
                {
                    inputMetrics = parsedInputs;
                }
            }
        }

        var meta = ReadNodeMeta(mt);
        var rawMeta = ReadNodeMetaElements(mt);

        int? metricMinGroupSize = null;
        if (mt.TryGetProperty("min_group_size", out var mgProp) && mgProp.TryGetInt32(out var mgVal))
        {
            metricMinGroupSize = mgVal;
        }
        else if (meta.TryGetValue("min_group_size", out var metaMg) && int.TryParse(metaMg, out var metaMgVal))
        {
            metricMinGroupSize = metaMgVal;
        }

        IReadOnlyList<string>? allowedGranularities = ParseStringListProperty(mt, "allowed_time_granularities")
            ?? typeParamsGranularities;

        string? unit = ReadUnit(mt, rawMeta, null, name, diagnostics);
        var shortLabel = ReadMetaOptionalString(rawMeta, "short_label", diagnostics, null, name, "META_SHORT_LABEL_INVALID");
        var filterText = ReadMetaOptionalString(rawMeta, "filter_text", diagnostics, null, name, "META_FILTER_TEXT_INVALID");
        var group = ReadGroupMeta(rawMeta, null, name, diagnostics);
        var structuredFormat = ReadFormatMeta(rawMeta, null, name, diagnostics);
        var synonyms = ReadSynonymsMeta(rawMeta, null, name, diagnostics);

        return new DbtMetric(
            name,
            type,
            desc,
            label,
            filter,
            typeParamsExpr,
            dims,
            measures,
            meta,
            Unit: unit,
            MinGroupSize: metricMinGroupSize,
            AllowedTimeGranularities: allowedGranularities,
            Version: manifestVersion,
            AggregationParams: aggregationParams,
            Numerator: numerator,
            Denominator: denominator,
            InputMetrics: inputMetrics,
            CumulativeWindow: cumulativeWindow,
            CumulativeGrainToDate: cumulativeGrainToDate,
            ShortLabel: shortLabel,
            Group: group,
            StructuredFormat: structuredFormat,
            Synonyms: synonyms,
            FilterText: filterText);
    }

    private static IReadOnlyList<DbtSavedQuery>? ParseSavedQueries(JsonElement root, List<SemanticImportDiagnostic> diagnostics)
    {
        if (!root.TryGetProperty("saved_queries", out var sqElem))
        {
            return null;
        }

        if (sqElem.ValueKind != JsonValueKind.Array)
        {
            if (sqElem.ValueKind != JsonValueKind.Null)
            {
                diagnostics.Add(new SemanticImportDiagnostic("SAVED_QUERY_INVALID", "saved_queries must be an array."));
            }

            return null;
        }

        var list = new List<DbtSavedQuery>();
        foreach (var item in sqElem.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                diagnostics.Add(new SemanticImportDiagnostic("SAVED_QUERY_INVALID", "Each saved_queries entry must be an object."));
                continue;
            }

            var sqName = item.TryGetProperty("name", out var np) && np.ValueKind == JsonValueKind.String ? np.GetString()?.Trim() : null;
            if (string.IsNullOrWhiteSpace(sqName))
            {
                diagnostics.Add(new SemanticImportDiagnostic("SAVED_QUERY_INVALID", "Saved query entry is missing a valid name."));
                continue;
            }

            var sqLabel = ReadOptionalString(item, "label", diagnostics, null, sqName);
            var sqDesc = ReadOptionalString(item, "description", diagnostics, null, sqName);

            JsonElement queryContainer = item.TryGetProperty("query_params", out var qp) && qp.ValueKind == JsonValueKind.Object
                ? qp
                : item;
            var metrics = ReadNamedReferenceArray(queryContainer, "metrics");
            var groupBy = ReadNamedReferenceArray(queryContainer, "group_by") ?? ReadNamedReferenceArray(queryContainer, "groupBy");

            if (metrics is not { Count: > 0 })
            {
                diagnostics.Add(new SemanticImportDiagnostic(
                    "SAVED_QUERY_INVALID",
                    $"Saved query '{sqName}' declares no valid metrics.",
                    MemberName: sqName));
                continue;
            }

            list.Add(new DbtSavedQuery(sqName, sqLabel, sqDesc, metrics, groupBy));
        }

        return list.Count > 0 ? list : null;
    }

    private static IReadOnlyList<string>? ReadNamedReferenceArray(JsonElement container, string propertyName)
    {
        if (!container.TryGetProperty(propertyName, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var entry in arr.EnumerateArray())
        {
            if (entry.ValueKind == JsonValueKind.String && entry.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
            {
                list.Add(s.Trim());
            }
            else if (entry.ValueKind == JsonValueKind.Object &&
                     entry.TryGetProperty("name", out var np) &&
                     np.ValueKind == JsonValueKind.String &&
                     !string.IsNullOrWhiteSpace(np.GetString()))
            {
                list.Add(np.GetString()!.Trim());
            }
        }

        return list.Count > 0 ? list : null;
    }

    internal static ParsedModelProductMetadata ExtractProductMetadata(
        JsonElement modelNode,
        string modelName,
        IReadOnlyDictionary<string, string>? stringMeta,
        List<SemanticImportDiagnostic>? diagnostics)
    {
        var modelDiags = new List<SemanticImportDiagnostic>();
        var rawMeta = modelNode.ValueKind == JsonValueKind.Object
            ? ReadNodeMetaElements(modelNode)
            : ToJsonElements(stringMeta);

        Sid? ownerSid = null;
        if (!rawMeta.TryGetValue("product_owner", out var ownerElem) || ownerElem.ValueKind == JsonValueKind.Null)
        {
            modelDiags.Add(new SemanticImportDiagnostic(
                "OWNER_MISSING",
                $"Semantic model '{modelName}' does not define config.meta.product_owner; kept hidden fail-closed.",
                ModelName: modelName));
        }
        else if (ownerElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(ownerElem.GetString()))
        {
            modelDiags.Add(new SemanticImportDiagnostic(
                "OWNER_MALFORMED",
                $"Semantic model '{modelName}' defines an empty or non-string config.meta.product_owner; kept hidden fail-closed.",
                ModelName: modelName));
        }
        else
        {
            var trimmed = ownerElem.GetString()!.Trim();
            if (!SidFormat.IsGroupOrRealmGroupIdentifier(trimmed))
            {
                modelDiags.Add(new SemanticImportDiagnostic(
                    "OWNER_MALFORMED",
                    $"Semantic model '{modelName}' defines an invalid product_owner SID format; kept hidden fail-closed.",
                    ModelName: modelName));
            }
            else
            {
                ownerSid = new Sid(trimmed);
            }
        }

        var visibility = CatalogVisibilityMode.OnRequest;
        bool discoveryHidden = ownerSid is null;
        if (rawMeta.TryGetValue("visibility", out var visElem) && visElem.ValueKind != JsonValueKind.Null)
        {
            if (visElem.ValueKind != JsonValueKind.String ||
                !CatalogVisibilityModeExtensions.TryParseProductVisibility(visElem.GetString(), out var parsedVis, out var visHidden))
            {
                modelDiags.Add(new SemanticImportDiagnostic(
                    "VISIBILITY_INVALID",
                    $"Semantic model '{modelName}' defines an unrecognized config.meta.visibility value; kept hidden fail-closed.",
                    ModelName: modelName));
                visibility = CatalogVisibilityMode.OnRequest;
                discoveryHidden = true;
            }
            else if (ownerSid is not null)
            {
                visibility = parsedVis;
                discoveryHidden = visHidden;
            }
        }

        ProtectionClass? defaultClass = null;
        if ((rawMeta.TryGetValue("default_class", out var clsElem) || rawMeta.TryGetValue("protection_class", out clsElem)) &&
            clsElem.ValueKind != JsonValueKind.Null)
        {
            if (clsElem.ValueKind == JsonValueKind.String && ProtectionClassExtensions.TryParse(clsElem.GetString(), out var parsedClass))
            {
                defaultClass = parsedClass;
            }
            else
            {
                modelDiags.Add(new SemanticImportDiagnostic(
                    "PROTECTION_CLASS_INVALID",
                    $"Semantic model '{modelName}' defines an invalid default_class/protection_class value.",
                    ModelName: modelName));
            }
        }

        diagnostics?.AddRange(modelDiags);
        return new ParsedModelProductMetadata(modelName, ownerSid, visibility, discoveryHidden, defaultClass, modelDiags);
    }

    internal static ParsedModelProductMetadata ExtractProductMetadata(DbtSemanticModel model) =>
        ExtractProductMetadata(default, model.Name, model.Meta, null);

    private static Dictionary<string, JsonElement> ToJsonElements(IReadOnlyDictionary<string, string>? meta)
    {
        var dict = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (meta is null)
        {
            return dict;
        }

        foreach (var (key, val) in meta)
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(val));
            dict[key] = doc.RootElement.Clone();
        }

        return dict;
    }

    private static Dictionary<string, JsonElement> ReadNodeMetaElements(JsonElement node)
    {
        var meta = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (node.TryGetProperty("config", out var cfgElem) && cfgElem.ValueKind == JsonValueKind.Object &&
            cfgElem.TryGetProperty("meta", out var cfgMetaElem) && cfgMetaElem.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in cfgMetaElem.EnumerateObject())
            {
                meta[prop.Name] = prop.Value.Clone();
            }
        }

        if (node.TryGetProperty("meta", out var metaElem) && metaElem.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in metaElem.EnumerateObject())
            {
                meta[prop.Name] = prop.Value.Clone();
            }
        }

        return meta;
    }

    private static string? ReadOptionalString(
        JsonElement elem,
        string propName,
        List<SemanticImportDiagnostic> diagnostics,
        string? modelName,
        string? memberName)
    {
        if (!elem.TryGetProperty(propName, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        diagnostics.Add(new SemanticImportDiagnostic(
            "META_TYPE_INVALID",
            $"Property '{propName}' on '{memberName ?? modelName}' must be a string.",
            modelName,
            memberName));
        return null;
    }

    private static string? ReadMetaOptionalString(
        IReadOnlyDictionary<string, JsonElement> rawMeta,
        string key,
        List<SemanticImportDiagnostic> diagnostics,
        string? modelName,
        string? memberName,
        string code)
    {
        if (!rawMeta.TryGetValue(key, out var elem) || elem.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (elem.ValueKind == JsonValueKind.String)
        {
            var val = elem.GetString()?.Trim();
            if (!string.IsNullOrEmpty(val) && val.Length <= SemanticMetaReader.MaxMetadataStringLength)
            {
                return val;
            }
        }

        diagnostics.Add(new SemanticImportDiagnostic(
            code,
            $"Metadata field 'meta.{key}' on '{memberName ?? modelName}' is invalid.",
            modelName,
            memberName));
        return null;
    }

    private static string? ReadUnit(
        JsonElement node,
        IReadOnlyDictionary<string, JsonElement> rawMeta,
        string? modelName,
        string? memberName,
        List<SemanticImportDiagnostic> diagnostics)
    {
        if (node.TryGetProperty("unit", out var uProp) && uProp.ValueKind != JsonValueKind.Null)
        {
            if (uProp.ValueKind == JsonValueKind.String)
            {
                return uProp.GetString()?.Trim();
            }

            diagnostics.Add(new SemanticImportDiagnostic("META_UNIT_INVALID", $"Invalid unit on '{memberName}'.", modelName, memberName));
        }

        if (rawMeta.TryGetValue("unit", out var muElem) && muElem.ValueKind != JsonValueKind.Null)
        {
            if (muElem.ValueKind == JsonValueKind.String)
            {
                return muElem.GetString()?.Trim();
            }

            diagnostics.Add(new SemanticImportDiagnostic("META_UNIT_INVALID", $"Invalid meta.unit on '{memberName}'.", modelName, memberName));
        }

        return null;
    }

    private static IReadOnlyList<string>? ReadGroupMeta(
        IReadOnlyDictionary<string, JsonElement> rawMeta,
        string? modelName,
        string? memberName,
        List<SemanticImportDiagnostic> diagnostics)
    {
        if (!rawMeta.TryGetValue("group", out var gElem) || gElem.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (SemanticMetaReader.TryParseGroup(gElem, out var group))
        {
            return group;
        }

        diagnostics.Add(new SemanticImportDiagnostic(
            "META_GROUP_INVALID",
            $"Metadata field 'meta.group' on '{memberName}' must be a non-empty string path or array of strings.",
            modelName,
            memberName));
        return null;
    }

    private static DbtMetricFormat? ReadFormatMeta(
        IReadOnlyDictionary<string, JsonElement> rawMeta,
        string? modelName,
        string? memberName,
        List<SemanticImportDiagnostic> diagnostics)
    {
        if (!rawMeta.TryGetValue("format", out var fElem) || fElem.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (SemanticMetaReader.TryParseFormat(fElem, out var format))
        {
            return format;
        }

        diagnostics.Add(new SemanticImportDiagnostic(
            "META_FORMAT_INVALID",
            $"Metadata field 'meta.format' on '{memberName}' must specify a valid format object.",
            modelName,
            memberName));
        return null;
    }

    private static IReadOnlyList<string>? ReadSynonymsMeta(
        IReadOnlyDictionary<string, JsonElement> rawMeta,
        string? modelName,
        string? memberName,
        List<SemanticImportDiagnostic> diagnostics)
    {
        if (!rawMeta.TryGetValue("synonyms", out var sElem) || sElem.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (SemanticMetaReader.TryParseSynonyms(sElem, out var synonyms, out var exceededLimit))
        {
            return synonyms;
        }

        diagnostics.Add(new SemanticImportDiagnostic(
            exceededLimit ? "META_SYNONYMS_LIMIT" : "META_SYNONYMS_INVALID",
            exceededLimit
                ? $"Metadata field 'meta.synonyms' on '{memberName}' exceeds {SemanticMetaReader.MaxSynonyms} entries."
                : $"Metadata field 'meta.synonyms' on '{memberName}' must be an array of non-empty strings.",
            modelName,
            memberName));
        return synonyms;
    }
}
