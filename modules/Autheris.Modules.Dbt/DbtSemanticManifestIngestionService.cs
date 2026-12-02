namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Application.Analytics;
using Autheris.Application.Policy.Lint;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>The manifest failed validation; nothing was changed. Carries no manifest content.</summary>
public sealed class SemanticManifestInvalidException : Exception
{
    public SemanticManifestInvalidException(
        IReadOnlyList<string> errorCodes,
        IReadOnlyList<SemanticManifestMetricDiagnostic>? metricDiagnostics = null)
        : base("The semantic manifest is invalid.")
    {
        ErrorCodes = errorCodes;
        MetricDiagnostics = metricDiagnostics ?? [];
    }

    /// <summary>Fixed validation codes (for the log), never names or template text.</summary>
    public IReadOnlyList<string> ErrorCodes { get; }

    /// <summary>Per-metric validation diagnostics (fixed codes per metric index) for operator diagnostics.</summary>
    public IReadOnlyList<SemanticManifestMetricDiagnostic> MetricDiagnostics { get; }
}

/// <summary>The manifest was persisted and swapped in, but a virtual-table upsert failed; a re-import repairs it (M-4).</summary>
public sealed class SemanticManifestPartialException : Exception
{
    public SemanticManifestPartialException(Exception inner)
        : base("The semantic manifest was stored but its catalog tables were not fully updated.", inner)
    {
    }
}

public sealed class DbtSemanticManifestIngestionService : IDbtSemanticManifestIngestionService
{
    private readonly ISemanticMetricImport _metricImport;
    private readonly ILogger<DbtSemanticManifestIngestionService> _logger;
    private readonly ITableMetadataRepository? _tableRepository;
    private readonly Autheris.Application.Governance.Interfaces.IDatasetTagImportService? _tagImport;
    private readonly SemanticManifestValidator _validator;
    private readonly SemanticTenancy _tenancy;
    private readonly IConsentRepository? _consentRepository;
    private readonly IReadOnlyCollection<string> _sharedTables;
    private readonly Autheris.Application.Catalog.ICatalogWriteScopeFactory? _catalogWriteScopes;
    private static readonly string?[] SemanticModelTags = ["dbt", "semantic-model"];

    public DbtSemanticManifestIngestionService(
        ISemanticMetricImport metricImport,
        ILogger<DbtSemanticManifestIngestionService> logger,
        ITableMetadataRepository? tableRepository = null,
        Autheris.Application.Governance.Interfaces.IDatasetTagImportService? tagImport = null,
        SemanticManifestValidator? validator = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IConsentRepository? consentRepository = null,
        Autheris.Application.Catalog.ICatalogWriteScopeFactory? catalogWriteScopeFactory = null)
    {
        _catalogWriteScopes = catalogWriteScopeFactory;
        _tagImport = tagImport;
        _metricImport = metricImport ?? throw new ArgumentNullException(nameof(metricImport));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _tableRepository = tableRepository;
        _validator = validator ?? SemanticManifestValidator.CreateDefault();
        _tenancy = SemanticTenancy.FromOptions(gatewayOptions);
        _consentRepository = consentRepository ?? (tableRepository as IConsentRepository);
        _sharedTables = gatewayOptions?.Value.Catalog.SharedTables ?? [];
    }

    public async Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(manifestJson);
        if (!_tenancy.TryMapKey(tenantId, out _))
        {
            // A tenant without catalog standing is refused before any parsing or side effect.
            throw new GatewayForbiddenException();
        }

        var manifest = Parse(manifestJson);
        var baseTables = await ResolveBaseTablesAsync(manifest, tenantId, cancellationToken).ConfigureAwait(false);
        var validation = _validator.Validate(manifest, baseTables);
        if (!validation.IsValid)
        {
            _logger.LogWarning("Rejected a semantic manifest import of tenant {TenantId} ({ErrorCodes}).", tenantId.Value, string.Join(',', validation.Errors));
            throw new SemanticManifestInvalidException(validation.Errors, validation.MetricDiagnostics);
        }

        // Persist and swap the catalog first (atomic, all or nothing); the idempotent virtual-table upserts follow (M-4).
        await _metricImport.ImportAsync(manifest, tenantId, importedBy, cancellationToken).ConfigureAwait(false);

        try
        {
            await UpsertVirtualTablesAsync(manifest.SemanticModels, tenantId, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "The semantic manifest of tenant {TenantId} was stored but a virtual table upsert failed; a re-import repairs it.", tenantId.Value);
            throw new SemanticManifestPartialException(ex);
        }

        _logger.LogInformation("Successfully ingested dbt semantic manifest with {ModelCount} models and {MetricCount} metrics",
            manifest.SemanticModels.Count, manifest.Metrics.Count);

        return manifest;
    }

    private async Task<IReadOnlyDictionary<string, TableMetadata>> ResolveBaseTablesAsync(DbtSemanticManifest manifest, TenantId tenantId, CancellationToken ct)
    {
        var result = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        if (_tableRepository is null)
        {
            return result;
        }

        bool anyFilter = manifest.Metrics.Any(HasAnyFilter);
        if (!anyFilter)
        {
            return result;
        }

        var isVisible = await BuildVisibilityAsync(tenantId, ct).ConfigureAwait(false);
        var resolver = new SemanticBaseTableResolver(_tableRepository);
        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            if (await resolver.TryResolveAsync(model, isVisible, ct).ConfigureAwait(false) is { } table)
            {
                result[model.Name] = table;
            }
        }

        return result;
    }

    private static bool HasAnyFilter(DbtMetric metric) =>
        !string.IsNullOrWhiteSpace(metric.Filter) ||
        !string.IsNullOrWhiteSpace(metric.Numerator?.Filter) ||
        !string.IsNullOrWhiteSpace(metric.Denominator?.Filter) ||
        (metric.InputMetrics is { Count: > 0 } inputs && inputs.Any(i => !string.IsNullOrWhiteSpace(i.Filter)));

    /// <summary>The importer's own scope. The catalog owner (default tenant) is unrestricted (physical metadata); every other tenant sees only tables it holds consents on or that are shared.</summary>
    private async Task<Func<TableMetadata, bool>?> BuildVisibilityAsync(TenantId tenantId, CancellationToken ct)
    {
        if (_tenancy.IsCatalogOwner(tenantId))
        {
            return null;
        }

        if (_consentRepository is null)
        {
            return static _ => false;
        }

        var consentTables = await _consentRepository.GetTablesWithConsentsForTenantAsync(tenantId, ct).ConfigureAwait(false);
        var allowed = new HashSet<TableIdentifier>(consentTables);
        foreach (var shared in _sharedTables)
        {
            if (TableIdentifier.TryParse(shared, out var id))
            {
                allowed.Add(id);
            }
        }

        return t => allowed.Contains(t.Identifier);
    }

    private static DbtSemanticManifest Parse(string manifestJson)
    {
        using var doc = JsonDocument.Parse(manifestJson);
        var root = doc.RootElement;

        var semanticModels = new List<DbtSemanticModel>();
        if (root.TryGetProperty("semantic_models", out var modelsElem) && modelsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in modelsElem.EnumerateArray())
            {
                var name = m.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                var desc = m.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "";
                var nodeRel = m.TryGetProperty("node_relation", out var nr) && nr.TryGetProperty("relation_name", out var rn)
                    ? rn.GetString() ?? ""
                    : "";

                var entities = new List<DbtEntity>();
                if (m.TryGetProperty("entities", out var entitiesElem) && entitiesElem.ValueKind == JsonValueKind.Array)
                {
                    foreach (var e in entitiesElem.EnumerateArray())
                    {
                        var eName = e.TryGetProperty("name", out var en) ? en.GetString() ?? "" : "";
                        var eType = e.TryGetProperty("type", out var et) ? et.GetString() ?? "" : "";
                        var eRole = e.TryGetProperty("role", out var er) && er.ValueKind == JsonValueKind.String ? er.GetString() : null;
                        var eExpr = e.TryGetProperty("expr", out var ee) && ee.ValueKind == JsonValueKind.String ? ee.GetString() : null;
                        entities.Add(new DbtEntity(eName, eType, eRole, eExpr));
                    }
                }

                var measures = new List<DbtMeasure>();
                if (m.TryGetProperty("measures", out var measuresElem) && measuresElem.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ms in measuresElem.EnumerateArray())
                    {
                        var msName = ms.TryGetProperty("name", out var msn) ? msn.GetString() ?? "" : "";
                        var agg = ms.TryGetProperty("agg", out var ag) ? ag.GetString() ?? "sum" : "sum";
                        var expr = ms.TryGetProperty("expr", out var ex) && ex.ValueKind == JsonValueKind.String ? ex.GetString() : null;
                        var msDesc = ms.TryGetProperty("description", out var msd) && msd.ValueKind == JsonValueKind.String ? msd.GetString() : null;
                        string? msUnit = ms.TryGetProperty("unit", out var msu) && msu.ValueKind == JsonValueKind.String ? msu.GetString() : null;
                        int? msMinGroupSize = ms.TryGetProperty("min_group_size", out var msmg) && msmg.TryGetInt32(out var msmgVal) ? msmgVal : null;
                        measures.Add(new DbtMeasure(msName, agg, expr, msDesc, msUnit, msMinGroupSize));
                    }
                }

                var dimensions = new List<DbtDimension>();
                if (m.TryGetProperty("dimensions", out var dimsElem) && dimsElem.ValueKind == JsonValueKind.Array)
                {
                    foreach (var dim in dimsElem.EnumerateArray())
                    {
                        var dimName = dim.TryGetProperty("name", out var dn) ? dn.GetString() ?? "" : "";
                        var dimType = dim.TryGetProperty("type", out var dt) ? dt.GetString() ?? "categorical" : "categorical";
                        var dimDesc = dim.TryGetProperty("description", out var dd) && dd.ValueKind == JsonValueKind.String ? dd.GetString() : null;
                        var isPart = dim.TryGetProperty("is_partition", out var ip) && ip.ValueKind == JsonValueKind.True;
                        var dimExpr = dim.TryGetProperty("expr", out var dex) && dex.ValueKind == JsonValueKind.String ? dex.GetString() : null;
                        string? dimTimeGranularity = null;
                        if (dim.TryGetProperty("type_params", out var dtp) && dtp.ValueKind == JsonValueKind.Object &&
                            dtp.TryGetProperty("time_granularity", out var dtg) && dtg.ValueKind == JsonValueKind.String)
                        {
                            dimTimeGranularity = dtg.GetString();
                        }
                        dimensions.Add(new DbtDimension(dimName, dimType, dimDesc, isPart, TimeGranularity: dimTimeGranularity, Expr: dimExpr));
                    }
                }

                semanticModels.Add(new DbtSemanticModel(name, desc, nodeRel, entities, measures, dimensions));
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
                var name = mt.TryGetProperty("name", out var mn) ? mn.GetString() ?? "" : "";
                var type = mt.TryGetProperty("type", out var ty) ? ty.GetString() ?? "simple" : "simple";
                var desc = mt.TryGetProperty("description", out var md) && md.ValueKind == JsonValueKind.String ? md.GetString() : null;
                var label = mt.TryGetProperty("label", out var ml) && ml.ValueKind == JsonValueKind.String ? ml.GetString() : null;
                var filter = mt.TryGetProperty("filter", out var mf)
                    ? ExtractFilterTemplate(mf)
                    : null;

                var dims = new List<string>();
                if (mt.TryGetProperty("dimensions", out var de) && de.ValueKind == JsonValueKind.Array)
                {
                    foreach (var d in de.EnumerateArray())
                    {
                        if (d.GetString() is { } ds) dims.Add(ds);
                    }
                }

                string? typeParamsExpr = null;
                var measures = new List<string>();
                DbtMetricAggregationParams? aggregationParams = null;
                DbtMetricInput? numerator = null;
                DbtMetricInput? denominator = null;
                List<DbtMetricInput>? inputMetrics = null;

                if (mt.TryGetProperty("type_params", out var tp) && tp.ValueKind == JsonValueKind.Object)
                {
                    if (tp.TryGetProperty("expr", out var tpExpr) && tpExpr.ValueKind == JsonValueKind.String)
                    {
                        typeParamsExpr = tpExpr.GetString();
                    }

                    if (tp.TryGetProperty("metric_aggregation_params", out var mapElem) && mapElem.ValueKind == JsonValueKind.Object)
                    {
                        aggregationParams = ParseMetricAggregationParams(mapElem, tp, typeParamsExpr);
                        if (string.Equals(type, "simple", StringComparison.OrdinalIgnoreCase))
                        {
                            typeParamsExpr = null;
                        }
                    }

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

                var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (mt.TryGetProperty("meta", out var metaElem) && metaElem.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in metaElem.EnumerateObject())
                    {
                        meta[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
                    }
                }

                int? metricMinGroupSize = null;
                if (mt.TryGetProperty("min_group_size", out var mgProp) && mgProp.TryGetInt32(out var mgVal))
                {
                    metricMinGroupSize = mgVal;
                }
                else if (meta.TryGetValue("min_group_size", out var metaMg) && int.TryParse(metaMg, out var metaMgVal))
                {
                    metricMinGroupSize = metaMgVal;
                }

                IReadOnlyList<string>? allowedGranularities = null;
                if (mt.TryGetProperty("allowed_time_granularities", out var atgProp) && atgProp.ValueKind == JsonValueKind.Array)
                {
                    var list = new List<string>();
                    foreach (var g in atgProp.EnumerateArray())
                    {
                        if (g.ValueKind == JsonValueKind.String && g.GetString() is { } gs)
                        {
                            list.Add(gs);
                        }
                    }
                    allowedGranularities = list;
                }

                var unit = mt.TryGetProperty("unit", out var uProp) && uProp.ValueKind == JsonValueKind.String
                    ? uProp.GetString()
                    : meta.TryGetValue("unit", out var metaUnit) ? metaUnit : null;

                metrics.Add(new DbtMetric(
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
                    InputMetrics: inputMetrics));
            }
        }

        return new DbtSemanticManifest(semanticModels, metrics, manifestVersion);
    }

    internal static string? ExtractFilterTemplate(JsonElement element)
    {
        if (element.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        if (element.ValueKind == JsonValueKind.String)
        {
            var str = element.GetString();
            return string.IsNullOrWhiteSpace(str) ? null : str;
        }

        if (element.ValueKind == JsonValueKind.Object &&
            element.TryGetProperty("where_filters", out var whereFilters) &&
            whereFilters.ValueKind == JsonValueKind.Array)
        {
            var clauses = new List<string>();
            foreach (var item in whereFilters.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object ||
                    !item.TryGetProperty("where_sql_template", out var tmpl) ||
                    tmpl.ValueKind != JsonValueKind.String)
                {
                    // Preserve invalid filter object so the validator fails closed with TEMPLATE_INVALID.
                    return element.ToString();
                }

                var sql = tmpl.GetString();
                if (!string.IsNullOrWhiteSpace(sql))
                {
                    clauses.Add(sql.Trim());
                }
            }

            if (clauses.Count == 0)
            {
                return null;
            }

            return clauses.Count == 1
                ? clauses[0]
                : string.Join(" AND ", clauses.Select(c => $"({c})"));
        }

        return element.ToString();
    }

    private static string? CombineRawFilters(string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a)) return b;
        if (string.IsNullOrWhiteSpace(b)) return a;
        return $"({a.Trim()}) AND ({b.Trim()})";
    }

    private static DbtMetricAggregationParams ParseMetricAggregationParams(
        JsonElement mapElem,
        JsonElement typeParamsElem,
        string? typeParamsExpr)
    {
        var semModel = mapElem.TryGetProperty("semantic_model", out var sm) && sm.ValueKind == JsonValueKind.String
            ? sm.GetString() ?? ""
            : "";
        var agg = mapElem.TryGetProperty("agg", out var ag) && ag.ValueKind == JsonValueKind.String
            ? ag.GetString() ?? "sum"
            : "sum";
        var expr = mapElem.TryGetProperty("expr", out var ex) && ex.ValueKind == JsonValueKind.String
            ? ex.GetString()
            : typeParamsExpr;
        var aggTimeDim = mapElem.TryGetProperty("agg_time_dimension", out var atd) && atd.ValueKind == JsonValueKind.String
            ? atd.GetString()
            : null;

        bool joinToTimespine =
            (mapElem.TryGetProperty("join_to_timespine", out var jts1) && jts1.ValueKind == JsonValueKind.True) ||
            (typeParamsElem.TryGetProperty("join_to_timespine", out var jts2) && jts2.ValueKind == JsonValueKind.True);

        string? nonAdditiveDim = null;
        if (mapElem.TryGetProperty("non_additive_dimension", out var nad1) && nad1.ValueKind != JsonValueKind.Null)
        {
            nonAdditiveDim = nad1.ValueKind == JsonValueKind.String ? nad1.GetString() : nad1.ToString();
        }
        else if (typeParamsElem.TryGetProperty("non_additive_dimension", out var nad2) && nad2.ValueKind != JsonValueKind.Null)
        {
            nonAdditiveDim = nad2.ValueKind == JsonValueKind.String ? nad2.GetString() : nad2.ToString();
        }

        Dictionary<string, string>? aggParams = null;
        if (mapElem.TryGetProperty("agg_params", out var apElem) && apElem.ValueKind == JsonValueKind.Object)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in apElem.EnumerateObject())
            {
                if (p.Value.ValueKind != JsonValueKind.Null)
                {
                    dict[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.ToString();
                }
            }

            if (dict.Count > 0)
            {
                aggParams = dict;
            }
        }

        return new DbtMetricAggregationParams(semModel, agg, expr, aggTimeDim, joinToTimespine, nonAdditiveDim, aggParams);
    }

    private static DbtMetricInput? ParseMetricInput(JsonElement elem)
    {
        if (elem.ValueKind == JsonValueKind.String)
        {
            var s = elem.GetString();
            return string.IsNullOrWhiteSpace(s) ? null : new DbtMetricInput(s.Trim());
        }

        if (elem.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var name = elem.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var alias = elem.TryGetProperty("alias", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
        var filter = elem.TryGetProperty("filter", out var f) ? ExtractFilterTemplate(f) : null;
        string? offsetWindow = null;
        if (elem.TryGetProperty("offset_window", out var ow) && ow.ValueKind != JsonValueKind.Null)
        {
            if (ow.ValueKind == JsonValueKind.String)
            {
                offsetWindow = ow.GetString();
            }
            else if (ow.ValueKind == JsonValueKind.Object &&
                     ow.TryGetProperty("count", out var cnt) &&
                     ow.TryGetProperty("granularity", out var gran) &&
                     gran.ValueKind == JsonValueKind.String)
            {
                offsetWindow = $"{cnt} {gran.GetString()}";
            }
            else
            {
                offsetWindow = ow.ToString();
            }
        }

        var offsetToGrain = elem.TryGetProperty("offset_to_grain", out var otg) && otg.ValueKind == JsonValueKind.String
            ? otg.GetString()
            : null;

        return new DbtMetricInput(name.Trim(), string.IsNullOrWhiteSpace(alias) ? null : alias.Trim(), filter, offsetWindow, offsetToGrain);
    }

    private async Task UpsertVirtualTablesAsync(IReadOnlyList<DbtSemanticModel> semanticModels, TenantId tenantId, CancellationToken cancellationToken)
    {
        if (_tableRepository != null)
        {
            await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "dbt-semantic-manifest");
            var pendingTables = new List<TableMetadata>();
            foreach (var model in semanticModels)
            {
                if (string.IsNullOrWhiteSpace(model.Name))
                {
                    continue;
                }

                var columns = new List<TableColumn>();
                var primaryKeys = new List<string>();
                var seenCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var entity in model.Entities)
                {
                    if (string.IsNullOrWhiteSpace(entity.Name) || !seenCols.Add(entity.Name))
                    {
                        continue;
                    }

                    columns.Add(new TableColumn
                    {
                        ColumnName = entity.Name,
                        DataType = "varchar",
                        Description = entity.Role ?? $"Entity ({entity.Type})",
                        DocumentationSource = "dbt"
                    });

                    if (string.Equals(entity.Type, "primary", StringComparison.OrdinalIgnoreCase))
                    {
                        primaryKeys.Add(entity.Name);
                    }
                }

                foreach (var dim in model.Dimensions)
                {
                    if (string.IsNullOrWhiteSpace(dim.Name) || !seenCols.Add(dim.Name))
                    {
                        continue;
                    }

                    columns.Add(new TableColumn
                    {
                        ColumnName = dim.Name,
                        DataType = string.Equals(dim.Type, "time", StringComparison.OrdinalIgnoreCase) ? "timestamp" : "varchar",
                        Description = dim.Description,
                        DocumentationSource = "dbt"
                    });
                }

                foreach (var measure in model.Measures)
                {
                    if (string.IsNullOrWhiteSpace(measure.Name) || !seenCols.Add(measure.Name))
                    {
                        continue;
                    }

                    columns.Add(new TableColumn
                    {
                        ColumnName = measure.Name,
                        DataType = measure.Aggregation.Contains("count", StringComparison.OrdinalIgnoreCase) ? "bigint" : "decimal",
                        Description = measure.Description,
                        DocumentationSource = "dbt"
                    });
                }

                if (primaryKeys.Count == 0 && columns.Count > 0)
                {
                    primaryKeys.Add(columns[0].ColumnName);
                }

                var tableMeta = new TableMetadata
                {
                    Identifier = SemanticVirtualTables.IdentifierFor(tenantId, model.Name),
                    Table = new Table
                    {
                        SchemaName = SemanticVirtualTables.SchemaFor(tenantId),
                        TableName = model.Name,
                        DisplayName = model.Name,
                        Description = model.Description,
                        DocumentationSource = SemanticVirtualTables.SourceMarker,
                        IsActive = true,
                        ObjectKind = Autheris.Domain.Model.DiscoveryObjectKind.View
                    },
                    Columns = columns,
                    PrimaryKeyColumns = primaryKeys
                };

                // A re-import never loosens stored governance: merge with the persisted entry (new tables are unchanged).
                var existingMeta = await _tableRepository.GetTableMetadataAsync(tableMeta.Identifier, cancellationToken).ConfigureAwait(false);
                pendingTables.Add(Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(tableMeta, existingMeta));
            }

            if (pendingTables.Count > 0)
            {
                await _tableRepository.UpsertBatchWithFallbackAsync(pendingTables, cancellationToken).ConfigureAwait(false);
                if (_tagImport is not null)
                {
                    foreach (var tableMeta in pendingTables)
                    {
                        await _tagImport.ImportDbtTagsAsync(tableMeta.Identifier, SemanticModelTags, cancellationToken).ConfigureAwait(false);
                    }
                }
            }
        }
    }
}
