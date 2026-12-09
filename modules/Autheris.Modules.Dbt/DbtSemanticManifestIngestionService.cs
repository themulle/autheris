namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Common;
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

    public SemanticManifestInvalidException(SemanticManifestValidationResult validation)
        : this(validation.Errors, validation.MetricDiagnostics)
    {
        ModelDiagnostics = validation.ModelDiagnostics ?? [];
        ManifestErrorCodes = validation.ManifestErrors ?? [];
    }

    /// <summary>Fixed validation codes (for the log), never names or template text.</summary>
    public IReadOnlyList<string> ErrorCodes { get; }

    /// <summary>Per-metric validation diagnostics (fixed codes per metric index) for operator diagnostics.</summary>
    public IReadOnlyList<SemanticManifestMetricDiagnostic> MetricDiagnostics { get; }

    /// <summary>Per-model validation diagnostics (fixed codes per model index).</summary>
    public IReadOnlyList<SemanticManifestModelDiagnostic> ModelDiagnostics { get; } = [];

    /// <summary>Codes of the manifest as a whole (counts, size, version, time spines).</summary>
    public IReadOnlyList<string> ManifestErrorCodes { get; } = [];
}

/// <summary>The manifest was persisted and swapped in, but a virtual-table upsert failed; a re-import repairs it (M-4).</summary>
public sealed class SemanticManifestPartialException : Exception
{
    public SemanticManifestPartialException(Exception inner)
        : base("The semantic manifest was stored but its catalog tables were not fully updated.", inner)
    {
    }
}

public sealed partial class DbtSemanticManifestIngestionService : IDbtSemanticManifestIngestionService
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
    private readonly IDataProductRepository? _productRepository;
    private readonly OwnerGrantSynchronizer? _ownerGrantSynchronizer;
    private readonly IContainerOwnership? _ownershipRepository;
    private readonly IConsentEventOutbox? _outbox;
    private readonly IGovernanceWriteInvalidator? _writeInvalidator;
    private readonly TimeProvider _timeProvider;
    private readonly ProductAuthorityService? _productAuthority;
    private readonly IGovernanceCapabilities? _capabilities;
    private readonly IGovernanceDomainRepository? _domainRepository;
    private readonly IReadOnlyDictionary<string, string>? _databaseMappings;
    private const int MaxMetricViewConsistencyDiagnostics = 200;
    private static readonly string?[] SemanticModelTags = ["dbt", "semantic-model"];

    public DbtSemanticManifestIngestionService(
        ISemanticMetricImport metricImport,
        ILogger<DbtSemanticManifestIngestionService> logger,
        ITableMetadataRepository? tableRepository = null,
        Autheris.Application.Governance.Interfaces.IDatasetTagImportService? tagImport = null,
        SemanticManifestValidator? validator = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IConsentRepository? consentRepository = null,
        Autheris.Application.Catalog.ICatalogWriteScopeFactory? catalogWriteScopeFactory = null,
        IDataProductRepository? productRepository = null,
        OwnerGrantSynchronizer? ownerGrantSynchronizer = null,
        IContainerOwnership? ownershipRepository = null,
        IConsentEventOutbox? outbox = null,
        IGovernanceWriteInvalidator? writeInvalidator = null,
        TimeProvider? timeProvider = null,
        ProductAuthorityService? productAuthority = null,
        IGovernanceCapabilities? capabilities = null,
        IGovernanceDomainRepository? domainRepository = null)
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
        _productRepository = productRepository;
        _ownerGrantSynchronizer = ownerGrantSynchronizer;
        _ownershipRepository = ownershipRepository;
        _outbox = outbox;
        _writeInvalidator = writeInvalidator;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _productAuthority = productAuthority;
        _capabilities = capabilities;
        _domainRepository = domainRepository;
        _databaseMappings = gatewayOptions?.Value.Dbt?.DatabaseMappings;
    }

    /// <summary>Parses, validates and persists the manifest of <paramref name="tenantId"/>.</summary>
    /// <remarks>
    /// Runs as a non-admin, non-sync caller: creating or re-owning a semantic model product requires ownership of its base
    /// tables (fail-closed). Callers with governance authority must use the overload taking a <see cref="ProductCaller"/>.
    /// </remarks>
    public Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default)
    {
        var actorSid = new Sid(string.IsNullOrWhiteSpace(importedBy) ? "dbt-semantic-manifest" : importedBy.Trim());
        var caller = new ProductCaller(actorSid, tenantId, IsDataProductAdmin: false, ViaSyncPath: false);
        return ParseAndIngestCoreAsync(manifestJson, tenantId, importedBy, caller, cancellationToken);
    }

    public Task<DbtSemanticManifest> ParseAndIngestAsync(
        string manifestJson,
        TenantId tenantId,
        ProductCaller caller,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.Tenant != tenantId)
        {
            throw new GatewayForbiddenException();
        }

        return ParseAndIngestCoreAsync(manifestJson, tenantId, caller.Sid.Value, caller, cancellationToken);
    }

    public Task<SemanticManifestImportOutcome> ImportAsync(
        string manifestJson,
        TenantId tenantId,
        ProductCaller caller,
        bool dryRun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.Tenant != tenantId)
        {
            throw new GatewayForbiddenException();
        }

        return ImportCoreAsync(manifestJson, tenantId, caller.Sid.Value, caller, dryRun, cancellationToken);
    }

    private async Task<DbtSemanticManifest> ParseAndIngestCoreAsync(
        string manifestJson,
        TenantId tenantId,
        string? importedBy,
        ProductCaller caller,
        CancellationToken cancellationToken) =>
        (await ImportCoreAsync(manifestJson, tenantId, importedBy, caller, dryRun: false, cancellationToken).ConfigureAwait(false)).Manifest;

    private async Task<SemanticManifestImportOutcome> ImportCoreAsync(
        string manifestJson,
        TenantId tenantId,
        string? importedBy,
        ProductCaller caller,
        bool dryRun,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(manifestJson);
        if (!_tenancy.TryMapKey(tenantId, out _))
        {
            // A tenant without catalog standing is refused before any parsing or side effect.
            throw new GatewayForbiddenException();
        }

        var manifest = Parse(manifestJson);
        var resolvedBaseTables = await ResolveModelBaseTablesAsync(manifest, tenantId, cancellationToken).ConfigureAwait(false);
        manifest = PinMappedRelations(manifest, resolvedBaseTables);
        var baseTables = await ResolveBaseTablesAsync(manifest, tenantId, cancellationToken).ConfigureAwait(false);
        var validation = _validator.Validate(manifest, baseTables);
        if (!validation.IsValid)
        {
            _logger.LogWarning("Rejected a semantic manifest import of tenant {TenantId} ({ErrorCodes}).", tenantId.Value, string.Join(',', validation.Errors));
            throw new SemanticManifestInvalidException(validation);
        }

        var metricViewDiagnostics = await CheckMetricViewConsistencyAsync(manifest, tenantId, cancellationToken).ConfigureAwait(false);
        if (metricViewDiagnostics.Count > 0)
        {
            manifest = manifest with { MetricViewDiagnostics = metricViewDiagnostics };
        }

        var unresolvedModels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var productDiagnostics = new List<SemanticImportDiagnostic>();
        if (resolvedBaseTables is not null)
        {
            foreach (var model in manifest.SemanticModels)
            {
                if (!string.IsNullOrWhiteSpace(model.Name) && !resolvedBaseTables.ContainsKey(model.Name) && unresolvedModels.Add(model.Name))
                {
                    productDiagnostics.Add(new SemanticImportDiagnostic(
                        "BASE_TABLE_UNRESOLVED",
                        $"Semantic model '{model.Name}': no visible catalog table matches its relation_name; the model stays hidden.",
                        ModelName: model.Name));
                }
            }
        }

        var modelBaseObjects = ResolveAllModelBaseObjects(resolvedBaseTables);
        var (productPlans, modelProductState, planDiagnostics) = await PlanSemanticModelProductsAsync(
            manifest, tenantId, caller, modelBaseObjects, unresolvedModels, cancellationToken).ConfigureAwait(false);
        productDiagnostics.AddRange(planDiagnostics);

        if (productDiagnostics.Count > 0)
        {
            var mergedDiagnostics = new List<SemanticImportDiagnostic>((manifest.ImportDiagnostics?.Count ?? 0) + productDiagnostics.Count);
            if (manifest.ImportDiagnostics is { Count: > 0 } existingDiagnostics)
            {
                mergedDiagnostics.AddRange(existingDiagnostics);
            }

            mergedDiagnostics.AddRange(productDiagnostics);
            manifest = manifest with { ImportDiagnostics = mergedDiagnostics };
        }

        if (manifest.ImportDiagnostics is { Count: > 0 } importDiagnostics)
        {
            foreach (var diag in importDiagnostics)
            {
                _logger.LogWarning(
                    "Semantic manifest import recorded diagnostic {Code} for model {Model} member {Member}.",
                    diag.Code,
                    diag.ModelName ?? "-",
                    diag.MemberName ?? "-");
            }
        }

        var removedModels = await FindRemovedModelsAsync(manifest, tenantId, cancellationToken).ConfigureAwait(false);
        var outcome = new SemanticManifestImportOutcome(
            manifest,
            dryRun,
            BuildBaseTableReport(manifest, resolvedBaseTables),
            [.. removedModels.Take(MaxReportedRemovedModels).Select(static t => t.Identifier.TableName)],
            removedModels.Count);
        if (dryRun)
        {
            // Everything above is read only; a dry run ends before the first write.
            return outcome;
        }

        // Persist and swap the catalog first (atomic, all or nothing); the product & virtual-table upserts follow (M-4).
        await _metricImport.ImportAsync(manifest, tenantId, importedBy, cancellationToken).ConfigureAwait(false);

        try
        {
            await SyncProductsAndUpsertVirtualTablesAsync(manifest, tenantId, productPlans, modelProductState, cancellationToken).ConfigureAwait(false);
            await DeactivateRemovedModelsAsync(removedModels, tenantId, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "The semantic manifest of tenant {TenantId} was stored but a virtual table upsert failed; a re-import repairs it.", tenantId.Value);
            throw new SemanticManifestPartialException(ex);
        }

        _logger.LogInformation("Successfully ingested dbt semantic manifest with {ModelCount} models and {MetricCount} metrics",
            manifest.SemanticModels.Count, manifest.Metrics.Count);

        return outcome;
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
        var resolver = new SemanticBaseTableResolver(_tableRepository, _databaseMappings);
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

    private async Task<IReadOnlyList<MetricViewConsistencyDiagnostic>> CheckMetricViewConsistencyAsync(
        DbtSemanticManifest manifest,
        TenantId tenantId,
        CancellationToken ct)
    {
        if (_tableRepository is null)
        {
            return [];
        }

        var diagnostics = new List<MetricViewConsistencyDiagnostic>();
        var suppressedDiagnostics = 0;
        var isVisible = await BuildVisibilityAsync(tenantId, ct).ConfigureAwait(false);

        // Page through the full catalog to index visible MetricView tables and declared targets beyond page 1.
        var visibleCatalogById = new Dictionary<TableIdentifier, TableMetadata>();
        var reverseByModel = new Dictionary<string, List<TableMetadata>>(StringComparer.OrdinalIgnoreCase);
        string? after = null;
        while (true)
        {
            var catalogPage = await _tableRepository.QueryTablesAsync(
                new CatalogTableQuery(After: after, Limit: CatalogTableQuery.MaxLimit),
                ct).ConfigureAwait(false);
            if (catalogPage?.Items is { Count: > 0 } pageItems)
            {
                foreach (var tbl in pageItems)
                {
                    if (isVisible is not null && !isVisible(tbl))
                    {
                        continue;
                    }

                    visibleCatalogById.TryAdd(tbl.Identifier, tbl);
                    if (tbl.Table.ObjectKind != DiscoveryObjectKind.MetricView)
                    {
                        continue;
                    }

                    foreach (var targetModel in MetricViewConsistencyChecker.ReadViewTargetSemanticModels(tbl))
                    {
                        if (!reverseByModel.TryGetValue(targetModel, out var list))
                        {
                            list = [];
                            reverseByModel[targetModel] = list;
                        }

                        list.Add(tbl);
                    }
                }
            }

            if (catalogPage is null ||
                !catalogPage.HasMore ||
                string.IsNullOrEmpty(catalogPage.NextAfter) ||
                string.Equals(after, catalogPage.NextAfter, StringComparison.Ordinal))
            {
                break;
            }

            after = catalogPage.NextAfter;
        }

        foreach (var model in manifest.SemanticModels)
        {
            var modelMetrics = manifest.Metrics
                .Where(m =>
                    string.Equals(m.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) ||
                    m.Measures.Any(ms => model.Measures.Any(mm => string.Equals(mm.Name, ms, StringComparison.OrdinalIgnoreCase))) ||
                    (m.Meta.TryGetValue("model", out var mm1) && string.Equals(mm1, model.Name, StringComparison.OrdinalIgnoreCase)) ||
                    (m.Meta.TryGetValue("semantic_model", out var sm1) && string.Equals(sm1, model.Name, StringComparison.OrdinalIgnoreCase)))
                .ToList();

            var candidateViews = new List<TableMetadata>();
            var seenViewIds = new HashSet<TableIdentifier>();
            var declaredTargets = MetricViewConsistencyChecker.ExtractDeclaredMetricViewNames(model, modelMetrics);

            foreach (var rawTarget in declaredTargets)
            {
                TableMetadata? found = null;
                foreach (var candidateId in MetricViewConsistencyChecker.CandidateIdentifiers(rawTarget))
                {
                    if (visibleCatalogById.TryGetValue(candidateId, out var pagedMatch))
                    {
                        found = pagedMatch;
                        break;
                    }

                    var probe = await _tableRepository.GetTableMetadataAsync(candidateId, ct).ConfigureAwait(false);
                    if (probe is not null && (isVisible is null || isVisible(probe)))
                    {
                        found = probe;
                        break;
                    }
                }

                found ??= visibleCatalogById.Values.FirstOrDefault(t =>
                    MetricViewConsistencyChecker.MatchesTableTarget(t.Identifier, rawTarget));

                if (found is null)
                {
                    var diag = new MetricViewConsistencyDiagnostic(
                        rawTarget,
                        "METRIC_VIEW_NOT_FOUND",
                        $"Declared metric view '{rawTarget}' for semantic model '{model.Name}' was not found in the catalog.",
                        model.Name);
                    if (diagnostics.Count < MaxMetricViewConsistencyDiagnostics)
                    {
                        diagnostics.Add(diag);
                        _logger.LogWarning(
                            "Semantic manifest import detected missing metric view {MetricView} for model {Model} ({Code}); pushdown disabled.",
                            rawTarget,
                            model.Name,
                            diag.Code);
                    }
                    else
                    {
                        suppressedDiagnostics++;
                    }
                    continue;
                }

                if (seenViewIds.Add(found.Identifier))
                {
                    candidateViews.Add(found);
                }
            }

            if (reverseByModel.TryGetValue(model.Name, out var reverseList))
            {
                foreach (var rev in reverseList)
                {
                    if (seenViewIds.Add(rev.Identifier))
                    {
                        candidateViews.Add(rev);
                    }
                }
            }

            foreach (var mvTable in candidateViews)
            {
                if (!MetricViewConsistencyChecker.ValidateConsistency(
                        model,
                        manifest.SemanticModels,
                        modelMetrics,
                        mvTable,
                        out var mvDiagnostics))
                {
                    foreach (var d in mvDiagnostics)
                    {
                        if (diagnostics.Count < MaxMetricViewConsistencyDiagnostics)
                        {
                            diagnostics.Add(d);
                            _logger.LogWarning(
                                "Semantic manifest import detected divergence on metric view {MetricView} for model {Model} ({Code}); pushdown disabled.",
                                d.TableIdentifier,
                                model.Name,
                                d.Code);
                        }
                        else
                        {
                            suppressedDiagnostics++;
                        }
                    }
                }
            }
        }

        if (suppressedDiagnostics > 0)
        {
            diagnostics.Add(new MetricViewConsistencyDiagnostic(
                "*",
                "METRIC_VIEW_DIAGNOSTICS_TRUNCATED",
                $"Metric view consistency diagnostics were capped at {MaxMetricViewConsistencyDiagnostics} entries; {suppressedDiagnostics} additional diagnostic(s) were omitted."));
            _logger.LogWarning(
                "Semantic manifest import capped metric view consistency diagnostics at {MaxDiagnostics} entries ({SuppressedCount} omitted).",
                MaxMetricViewConsistencyDiagnostics,
                suppressedDiagnostics);
        }

        return diagnostics;
    }

    private static Dictionary<string, string> ReadNodeMeta(JsonElement node)
    {
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (node.TryGetProperty("config", out var cfgElem) && cfgElem.ValueKind == JsonValueKind.Object &&
            cfgElem.TryGetProperty("meta", out var cfgMetaElem) && cfgMetaElem.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in cfgMetaElem.EnumerateObject())
            {
                meta[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
            }
        }

        if (node.TryGetProperty("meta", out var metaElem) && metaElem.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in metaElem.EnumerateObject())
            {
                meta[prop.Name] = prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.ToString();
            }
        }

        return meta;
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
            offsetWindow = ParseWindowOrOffsetString(ow);
        }

        var offsetToGrain = elem.TryGetProperty("offset_to_grain", out var otg) && otg.ValueKind == JsonValueKind.String
            ? otg.GetString()
            : null;

        return new DbtMetricInput(name.Trim(), string.IsNullOrWhiteSpace(alias) ? null : alias.Trim(), filter, offsetWindow, offsetToGrain);
    }

    private static string? ParseWindowOrOffsetString(JsonElement elem)
    {
        if (elem.ValueKind == JsonValueKind.String)
        {
            return elem.GetString();
        }

        if (elem.ValueKind == JsonValueKind.Object &&
            elem.TryGetProperty("count", out var cnt) &&
            elem.TryGetProperty("granularity", out var gran) &&
            gran.ValueKind == JsonValueKind.String)
        {
            return $"{cnt} {gran.GetString()}";
        }

        return elem.ToString();
    }

    private static IReadOnlyList<string>? ParseStringListProperty(JsonElement elem, string propertyName)
    {
        if (!elem.TryGetProperty(propertyName, out var prop) || prop.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var item in prop.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
            {
                list.Add(s);
            }
        }

        return list;
    }

    private static IReadOnlyList<DbtTimeSpine>? ParseTimeSpines(JsonElement root)
    {
        var list = new List<DbtTimeSpine>();
        if (root.TryGetProperty("project_configuration", out var pc) && pc.ValueKind == JsonValueKind.Object &&
            pc.TryGetProperty("time_spines", out var pcSpines) && pcSpines.ValueKind == JsonValueKind.Array)
        {
            CollectTimeSpines(pcSpines, list);
        }

        if (root.TryGetProperty("time_spines", out var rootSpines) && rootSpines.ValueKind == JsonValueKind.Array)
        {
            CollectTimeSpines(rootSpines, list);
        }

        if (root.TryGetProperty("time_spine_table_configurations", out var legacySpines) && legacySpines.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in legacySpines.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var loc = item.TryGetProperty("location", out var l) && l.ValueKind == JsonValueKind.String ? l.GetString() ?? "" : "";
                var col = item.TryGetProperty("column_name", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() ?? "" : "";
                var grain = item.TryGetProperty("grain", out var g) && g.ValueKind == JsonValueKind.String ? g.GetString() ?? "day" : "day";
                if (!string.IsNullOrWhiteSpace(loc) && !string.IsNullOrWhiteSpace(col))
                {
                    list.Add(new DbtTimeSpine(loc, col, grain));
                }
            }
        }

        return list.Count > 0 ? list : null;
    }

    private static void CollectTimeSpines(JsonElement array, List<DbtTimeSpine> target)
    {
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var rel = item.TryGetProperty("node_relation", out var nr) && nr.ValueKind == JsonValueKind.Object &&
                      nr.TryGetProperty("relation_name", out var rn) && rn.ValueKind == JsonValueKind.String
                ? rn.GetString() ?? ""
                : "";
            string col = "";
            string grain = "day";
            if (item.TryGetProperty("primary_column", out var pc) && pc.ValueKind == JsonValueKind.Object)
            {
                col = pc.TryGetProperty("name", out var pn) && pn.ValueKind == JsonValueKind.String ? pn.GetString() ?? "" : "";
                grain = pc.TryGetProperty("time_granularity", out var pg) && pg.ValueKind == JsonValueKind.String ? pg.GetString() ?? "day" : "day";
            }

            if (!string.IsNullOrWhiteSpace(rel) && !string.IsNullOrWhiteSpace(col))
            {
                target.Add(new DbtTimeSpine(rel, col, grain));
            }
        }
    }
}
