namespace Autheris.Modules.Dbt;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Policy;
using Autheris.Application.Tenancy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class DbtMetadataIngestionService : IDbtMetadataIngestionService
{
    private readonly IDbtProposalRepository _proposalRepository;
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly ILineageGraphStore _lineageGraphStore;
    private readonly IPolicyEpochRepository? _epochRepository;
    private readonly Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? _gatewayOptions;
    private readonly Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? _sqlEndpointLoader;
    private readonly ITableRelationRepository? _relationRepository;
    private readonly VirtualFilterAdministrationService? _virtualFilterAdmin;
    private readonly Autheris.Application.Governance.Interfaces.IDatasetTagImportService? _tagImport;
    private readonly Autheris.Application.Catalog.Discovery.IDiscoveryArtifactStore? _artifactStore;
    private readonly Microsoft.Extensions.Options.IOptions<Autheris.Application.Catalog.Services.CatalogDiscoveryOptions>? _discoveryOptions;
    private readonly TimeProvider _timeProvider = TimeProvider.System;
    private readonly IDbtTestTargetMap? _testTargetMap;
    private readonly IAuditLogRepository? _auditLog;
    private readonly Autheris.Application.Audit.IAuditWriter? _auditWriter;
    private readonly Autheris.Application.Governance.Notifications.IGovernanceNotificationDispatcher? _notifications;
    private readonly IContainerOwnership? _ownershipRepo;
    private readonly ILogger<DbtMetadataIngestionService> _logger;
    private readonly Autheris.Application.Catalog.ICatalogWriteScopeFactory? _catalogWriteScopes;

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        ILogger<DbtMetadataIngestionService> logger,
        IDbtTestTargetMap? testTargetMap = null)
        : this(proposalRepository, metadataRepository, lineageGraphStore, null, null, null, null, null, null, null, testTargetMap, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IAuditWriter? auditWriter,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, null, null, null, null, null, null, null, null, auditWriter, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, null, null, null, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        ITableRelationRepository? relationRepository,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, null, null, null, relationRepository, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        ITableRelationRepository? relationRepository,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, null, null, relationRepository, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, null, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ITableRelationRepository? relationRepository,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, relationRepository, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ITableRelationRepository? relationRepository,
        VirtualFilterAdministrationService? virtualFilterAdmin,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, relationRepository, virtualFilterAdmin, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ITableRelationRepository? relationRepository,
        VirtualFilterAdministrationService? virtualFilterAdmin,
        Autheris.Application.Governance.Interfaces.IDatasetTagImportService? tagImport,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, relationRepository, virtualFilterAdmin, tagImport, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ITableRelationRepository? relationRepository,
        VirtualFilterAdministrationService? virtualFilterAdmin,
        Autheris.Application.Governance.Interfaces.IDatasetTagImportService? tagImport,
        Autheris.Application.Catalog.Discovery.IDiscoveryArtifactStore? artifactStore,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, relationRepository, virtualFilterAdmin, tagImport, artifactStore, null, logger)
    {
    }

    public DbtMetadataIngestionService(
        IDbtProposalRepository proposalRepository,
        ITableMetadataRepository metadataRepository,
        ILineageGraphStore lineageGraphStore,
        IPolicyEpochRepository? epochRepository,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? sqlEndpointLoader,
        ITableRelationRepository? relationRepository,
        VirtualFilterAdministrationService? virtualFilterAdmin,
        Autheris.Application.Governance.Interfaces.IDatasetTagImportService? tagImport,
        Autheris.Application.Catalog.Discovery.IDiscoveryArtifactStore? artifactStore,
        IDbtTestTargetMap? testTargetMap,
        ILogger<DbtMetadataIngestionService> logger)
        : this(proposalRepository, metadataRepository, lineageGraphStore, epochRepository, gatewayOptions, sqlEndpointLoader, relationRepository, virtualFilterAdmin, tagImport, artifactStore, testTargetMap, null, logger)
    {
    }

    /// <summary>
    /// Issue #111 (A-2): the model-level tags (never the column tags) become dbt-source dataset tags after the upsert; the upsert itself neither reads
    /// nor writes tags. A failing import never fails the ingestion; counts (no values) are reported as warnings.
    /// </summary>
    private async Task ImportModelTagsAsync(TableIdentifier table, IReadOnlyList<string> tags, List<string> warnings, CancellationToken ct)
    {
        if (_tagImport is null)
        {
            return;
        }

        var outcome = await _tagImport.ImportDbtTagsAsync(table, tags, ct).ConfigureAwait(false);
        if (outcome.Failed)
        {
            warnings.Add($"Table '{table}': the dbt tags were not imported (the tag store is unavailable).");
        }
        else if (outcome.InvalidDropped > 0 || outcome.OverflowDropped > 0)
        {
            warnings.Add($"Table '{table}': dbt tags were reduced ({outcome.InvalidDropped} invalid, {outcome.OverflowDropped} over the cap dropped).");
        }
    }

    private static bool IsTenantAllowed(TableIdentifier id, DbtGovernanceImportCaller caller)
    {
        if (caller.IsClusterAdmin)
        {
            return true;
        }

        return string.Equals(id.Domain, caller.Tenant.Value, StringComparison.OrdinalIgnoreCase);
    }

    public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, bool dryRun = false, TenantId? tenant = null, CancellationToken ct = default) =>
        IngestManifestStreamAsync(manifestStream, dryRun, tenant, allowLegacyProtectionPrefixes: false, ct);

    public Task<DbtSyncResult> IngestManifestStreamAsync(
        Stream manifestStream,
        bool dryRun,
        TenantId? tenant,
        bool allowLegacyProtectionPrefixes,
        CancellationToken ct = default)
    {
        // DT-A-9: a tenant-less sync runs for the configured default tenant; without one it is refused (no legacy fallback).
        var resolved = tenant ?? Autheris.Application.Tenancy.TenantResolver.EffectiveDefaultOf(_gatewayOptions?.Value.Tenancy)
            ?? throw new InvalidOperationException("The dbt sync has no tenant: pass one or configure Gateway:Tenancy:DefaultTenantId.");
        return IngestManifestStreamAsync(
            manifestStream,
            new DbtGovernanceImportCaller(
                new VirtualFilterActor(new Sid("system:dbt-sync"), IsSync: true, null),
                resolved,
                IsClusterAdmin: tenant == null,
                AllowLegacyProtectionPrefixes: allowLegacyProtectionPrefixes),
            dryRun,
            ct);
    }

    public Task<DbtSyncResult> IngestManifestStreamAsync(
        Stream manifestStream,
        DbtGovernanceImportCaller caller,
        bool dryRun,
        bool allowLegacyProtectionPrefixes,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return IngestManifestStreamAsync(
            manifestStream,
            caller with { AllowLegacyProtectionPrefixes = caller.AllowLegacyProtectionPrefixes || allowLegacyProtectionPrefixes },
            dryRun,
            ct);
    }

    public async Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(manifestStream);
        ArgumentNullException.ThrowIfNull(caller);

        if (caller.RebindOrphaned && !caller.IsClusterAdmin)
        {
            throw new GatewayForbiddenException("Orphaned dbt_unique_id rebinding requires canonical ClusterAdmin privileges.");
        }

        var allowLegacyProtectionPrefixes = caller.AllowLegacyProtectionPrefixes;

        // One catalog version bump and one catalog:changed event per sync chunk instead of one per table (and per relation).
        await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "dbt-manifest-sync");

        var warnings = new List<string>();
        var deprecationCollector = new LegacyProtectionDeprecationCollector();
        var rejectedModels = new List<string>();
        var suppressedRelaxations = new List<DbtSuppressedRelaxation>();
        var removedColumnMetaKeys = new List<DbtRemovedColumnMetaKey>();
        var removedColumnClassifications = new List<DbtRemovedColumnClassification>();
        IReadOnlyList<DbtModelDefinition> allModels;
        IReadOnlyList<DbtRelationshipDefinition> relationships;
        IReadOnlyDictionary<string, IReadOnlyList<string>> testToModels = ImmutableDictionary<string, IReadOnlyList<string>>.Empty;
        DbtManifestParseResult parsed;

        try
        {
            parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(
                manifestStream,
                _maxRelationsPerManifest,
                _maxPendingDependsOn,
                ct).ConfigureAwait(false);
            allModels = parsed.Models;
            relationships = parsed.Relationships;
            testToModels = parsed.TestToModels;
            warnings.AddRange(parsed.Warnings);
            if (parsed.SkippedRelationsTotal > 0)
            {
                _logger.LogWarning(
                    "dbt manifest relation import dropped {SkippedRelationsTotal} relation(s) (limit={MaxRelationsPerManifest}, pendingDependsOnLimit={MaxPendingDependsOn}).",
                    parsed.SkippedRelationsTotal,
                    _maxRelationsPerManifest,
                    _maxPendingDependsOn);
            }
        }
        catch (OutOfMemoryException ex)
        {
            _logger.LogError(ex, "Insufficient memory while parsing dbt manifest stream.");
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Microsoft.AspNetCore.Http.BadHttpRequestException)
        {
            throw;
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (EndOfStreamException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to parse dbt manifest stream.");
            return new DbtSyncResult(false, 0, 0, 0, [], "Manifest parse failure.");
        }

        // EXT-07: Filter models by caller tenant
        var models = new List<DbtModelDefinition>();
        var rejectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var activeManifestUniqueIds = new HashSet<string>(StringComparer.Ordinal);
        var previousIdClaimCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var m in allModels)
        {
            if (!string.IsNullOrWhiteSpace(m.UniqueId))
            {
                activeManifestUniqueIds.Add(m.UniqueId);
            }

            foreach (var prevId in m.PreviousUniqueIds)
            {
                previousIdClaimCounts[prevId] = previousIdClaimCounts.TryGetValue(prevId, out var c) ? c + 1 : 1;
            }
        }

        var creation = new CatalogCreationRun();

        foreach (var m in allModels)
        {
            TableIdentifier tid;
            try
            {
                tid = m.ToTableIdentifier();
                // the unique id is stored on the catalog entry (bounded column); an unusable one skips the node like an invalid name.
                if (!DbtIdentifierSanitizer.IsValidIdentifier(m.UniqueId))
                {
                    throw new ArgumentException("Unusable dbt unique id.");
                }
            }
            catch (ArgumentException)
            {
                // a name the identifier type refuses (dot, control character) skips this item, never the whole sync.
                var badName = DbtIdentifierSanitizer.ForLog($"{m.Database}.{m.Schema}.{m.Name}");
                var badKind = string.Equals(m.Materialization, "source", StringComparison.OrdinalIgnoreCase) ? "source" : "model";
                creation.SkippedTotal++;
                if (creation.Skipped.Count < MaxSkippedItemsReported)
                {
                    creation.Skipped.Add(new DbtSyncSkippedItem(badName, badKind, DbtSyncSkipReasons.InvalidIdentifier));
                }

                _logger.LogWarning("dbt sync skipped {Kind} '{Name}': {Reason}", badKind, badName, DbtSyncSkipReasons.InvalidIdentifier);
                continue;
            }

            if (IsTenantAllowed(tid, caller))
            {
                models.Add(m);
            }
            else
            {
                var idStr = tid.ToString();
                rejectedModels.Add(idStr);
                rejectedSet.Add(m.Name);
                rejectedSet.Add(m.UniqueId);
                rejectedSet.Add(idStr);
                warnings.Add($"Table '{idStr}': tenant '{tid.Domain}' is not the caller's tenant; only a ClusterAdmin may import into another tenant.");
            }
        }

        // Release full unfiltered list once tenant filtering is complete.
        var totalParsedCount = allModels.Count;
        allModels = Array.Empty<DbtModelDefinition>();

        // Issue #666: nodes of one artifact that map to the same catalog identity (case-insensitive) are all rejected, whatever their order.
        foreach (var group in models.GroupBy(m => m.ToTableIdentifier()).Where(g => g.Skip(1).Any()).ToList())
        {
            foreach (var colliding in group)
            {
                RejectCollision(creation, colliding, warnings);
                models.Remove(colliding);
            }
        }

        var physicalTableCounts = new Dictionary<TableIdentifier, int>();
        foreach (var m in models)
        {
            var tid = m.ToTableIdentifier();
            physicalTableCounts[tid] = physicalTableCounts.TryGetValue(tid, out var c) ? c + 1 : 1;
        }

        var rebindContext = new RebindContext(
            caller,
            activeManifestUniqueIds,
            previousIdClaimCounts,
            physicalTableCounts,
            _gatewayOptions?.Value);

        if (!dryRun && caller.RebindOrphaned)
        {
            await RecordRebindOrphanedRequestedAuditAsync(caller, ct).ConfigureAwait(false);
        }

        // Feed IDbtTestTargetMap with parsed test-to-models mappings (live runs only; dry runs must not mutate or retain singleton state).
        if (!dryRun && _testTargetMap != null)
        {
            var modelToTable = new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);
            foreach (var m in models)
            {
                var tid = m.ToTableIdentifier();
                modelToTable[m.UniqueId] = tid;
                modelToTable[m.Name] = tid;
            }
            _testTargetMap.Replace(caller.Tenant, modelToTable, testToModels);
        }
        testToModels = ImmutableDictionary<string, IReadOnlyList<string>>.Empty;

        _logger.LogInformation("Parsed {Count} dbt models ({Allowed} allowed, {Rejected} rejected) and {RelCount} relationships from manifest.",
            totalParsedCount, models.Count, rejectedModels.Count, relationships.Count);

        var generatedProposals = 0;
        var lineageNodesToUpdate = new List<LineageNode>();

        // Build a mapping from unique_id to TableIdentifier string
        var uniqueIdToTableId = models.ToDictionary(m => m.UniqueId, m => m.ToTableIdentifier().ToString(), StringComparer.OrdinalIgnoreCase);

        // Build child map (downstream nodes)
        var childMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in models)
        {
            var myTableId = m.ToTableIdentifier().ToString();
            foreach (var depUniqueId in m.DependsOnNodes)
            {
                if (uniqueIdToTableId.TryGetValue(depUniqueId, out var parentTableId))
                {
                    if (!childMap.TryGetValue(parentTableId, out var children))
                    {
                        children = [];
                        childMap[parentTableId] = children;
                    }
                    if (!children.Contains(myTableId))
                    {
                        children.Add(myTableId);
                    }
                }
            }
        }

        // Issue #680: auto-sync follows SqlEndpoints.Enabled (fail-closed: missing options = off); the directory is prepared once per run.
        var autoSyncOptions = _gatewayOptions?.Value?.SqlEndpoints;
        var autoSyncActive = !dryRun && _sqlEndpointLoader != null && autoSyncOptions is not null && autoSyncOptions.Enabled && autoSyncOptions.AutoSyncFromDbt;
        var autoSyncDir = autoSyncOptions?.Directory ?? string.Empty;
        var autoSyncFailed = false;
        var autoSyncSkipped = 0;
        var autoSyncRejected = 0;
        if (autoSyncActive)
        {
            try
            {
                Directory.CreateDirectory(Path.GetFullPath(autoSyncDir));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                autoSyncActive = false;
                autoSyncFailed = true;
                _logger.LogWarning("SQL_ENDPOINT_AUTOSYNC_FAILED: dbt SQL endpoint auto-sync failed ({Error}); skipping auto-sync for this run.", ex.GetType().Name);
            }
        }

        var codeRanks = _classificationRepository is not null
            ? await Autheris.Application.Policy.Classification.IngestionClassificationMapper.LoadActiveCodeRanksAsync(_classificationRepository, ct).ConfigureAwait(false)
            : Autheris.Application.Policy.Classification.IngestionClassificationMapper.BuiltInCodeRanks;
        var activeCodes = new HashSet<string>(codeRanks.Keys, StringComparer.OrdinalIgnoreCase);

        var pendingModelUpdates = new List<PendingModelUpdate>();
        var pendingGoldenQueries = new List<(TableMetadata Metadata, DbtGoldenQueryMeta Meta)>();
        var dryRunClassificationBatch = new List<TableMetadata>();
        var dryRunProtectionBatch = new List<(TableMetadata Metadata, DbtModelDefinition Model)>();
        foreach (var rawModel in models)
        {
            ct.ThrowIfCancellationRequested();

            var model = DbtSourceMetaMerger.ApplySourceGovernanceDefaults(rawModel, warnings);
            var tableId = model.ToTableIdentifier();
            var ownerTeam = model.Meta.GetValueOrDefault("owner");

            // Issue #282: the read also runs in dry run (read only) so that a missing entry can be reported as "would create".
            // Issue #666: it runs before any write so that a node never touches an entry of another origin.
            TableMetadata? existingMeta;
            var metadataUnavailable = false;
            try
            {
                existingMeta = await _metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
            }
            catch (TableMetadataUnavailableException)
            {
                // no documentation sync (and never an upsert as a new table) for a table whose metadata is unavailable.
                if (!dryRun)
                {
                    warnings.Add($"Table '{tableId}': skipped documentation sync, its stored metadata is unavailable (invalid key or index definition).");
                }

                existingMeta = null;
                metadataUnavailable = true;
            }

            if (existingMeta != null)
            {
                if (!TryMatchOrRebindEntryOwnership(existingMeta, model, tableId, rebindContext, out var rebindMode))
                {
                    RejectCollision(creation, model, warnings);
                    continue;
                }

                if (rebindMode is not null)
                {
                    RecordRebound(creation, existingMeta, tableId, model, rebindMode, caller);
                }
            }

            var createdInThisRun = false;
            if (existingMeta == null && !metadataUnavailable && _gatewayOptions?.Value is { } gatewayValue)
            {
                var createdCountBefore = creation.Created.Count;
                existingMeta = await TryRegisterMissingTableAsync(model, tableId, gatewayValue, dryRun, creation, warnings, caller.IsClusterAdmin, rebindContext, ct).ConfigureAwait(false);
                createdInThisRun = creation.Created.Count > createdCountBefore;
            }

            if (existingMeta != null)
            {
                await WarnIfPhysicalNameChangedAsync(model, warnings, ct).ConfigureAwait(false);
            }

            // Deduplication: get existing pending proposals for this table
            var existingPending = dryRun
                ? []
                : await _proposalRepository.GetPendingProposalsAsync(tableId, ct).ConfigureAwait(false);

            // 1. Zero-Trust Proposal Evaluation
            foreach (var (colName, colDef) in model.Columns)
            {
                var isPii = false;
                var suggestedRule = "REDACT";

                if (colDef.Meta.TryGetValue("pii", out var piiVal) &&
                    (string.Equals(piiVal, "true", StringComparison.OrdinalIgnoreCase) || string.Equals(piiVal, "1", StringComparison.OrdinalIgnoreCase)))
                {
                    isPii = true;
                }

                if (colDef.Tags.Any(t => t.Contains("email", StringComparison.OrdinalIgnoreCase)) ||
                    colName.Contains("email", StringComparison.OrdinalIgnoreCase))
                {
                    isPii = true;
                    suggestedRule = "MASK_EMAIL";
                }
                else if (colDef.Tags.Any(t => t.Contains("ssn", StringComparison.OrdinalIgnoreCase)) ||
                         colName.Contains("ssn", StringComparison.OrdinalIgnoreCase))
                {
                    isPii = true;
                    suggestedRule = "REDACT";
                }
                else if (colDef.Tags.Any(t => t.Contains("pseudonym", StringComparison.OrdinalIgnoreCase)))
                {
                    isPii = true;
                    suggestedRule = "HMAC_SHA256";
                }

                if (isPii)
                {
                    // Check if already pending review to avoid duplicate proposals
                    if (existingPending.Any(p => string.Equals(p.ColumnName, colName, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    var sourceTag = colDef.Tags.FirstOrDefault() ??
                        (colDef.Meta.ContainsKey("pii") ? "meta.pii=true" : $"column:{colName}");

                    var proposal = new DbtMetadataProposal(
                        Id: Guid.NewGuid(),
                        Table: tableId,
                        ColumnName: colName,
                        SuggestedRuleType: suggestedRule,
                        SuggestedSensitivity: "HIGH",
                        SuggestedOwnerTeam: ownerTeam,
                        SourceDbtTag: sourceTag,
                        Status: DbtProposalStatus.PendingReview,
                        CreatedAt: DateTimeOffset.UtcNow
                    );

                    if (!dryRun)
                    {
                        await _proposalRepository.AddProposalAsync(proposal, ct).ConfigureAwait(false);
                    }

                    generatedProposals++;
                }

                // Column-level RLS filter auto-sync (F-DBT-6)
                if (colDef.Meta.TryGetValue("rls_filter", out var colRls) && !string.IsNullOrWhiteSpace(colRls))
                {
                    if (!existingPending.Any(p => string.Equals(p.ColumnName, colName, StringComparison.OrdinalIgnoreCase) && p.SuggestedRuleType.StartsWith("RLS_FILTER:", StringComparison.Ordinal)))
                    {
                        var proposal = new DbtMetadataProposal(
                            Id: Guid.NewGuid(),
                            Table: tableId,
                            ColumnName: colName,
                            SuggestedRuleType: $"RLS_FILTER:{colRls}",
                            SuggestedSensitivity: "HIGH",
                            SuggestedOwnerTeam: ownerTeam,
                            SourceDbtTag: "meta.rls_filter",
                            Status: DbtProposalStatus.PendingReview,
                            CreatedAt: DateTimeOffset.UtcNow
                        );

                        if (!dryRun)
                        {
                            await _proposalRepository.AddProposalAsync(proposal, ct).ConfigureAwait(false);
                        }

                        generatedProposals++;
                    }
                }
            }

            // Model-level Policy & RLS auto-sync (F-DBT-6)
            if (model.Meta.TryGetValue("rls_filter", out var modelRls) && !string.IsNullOrWhiteSpace(modelRls))
            {
                if (!existingPending.Any(p => string.Equals(p.ColumnName, "*", StringComparison.OrdinalIgnoreCase) && p.SuggestedRuleType.StartsWith("RLS_FILTER:", StringComparison.Ordinal)))
                {
                    var proposal = new DbtMetadataProposal(
                        Id: Guid.NewGuid(),
                        Table: tableId,
                        ColumnName: "*",
                        SuggestedRuleType: $"RLS_FILTER:{modelRls}",
                        SuggestedSensitivity: "HIGH",
                        SuggestedOwnerTeam: ownerTeam,
                        SourceDbtTag: "meta.rls_filter",
                        Status: DbtProposalStatus.PendingReview,
                        CreatedAt: DateTimeOffset.UtcNow
                    );

                    if (!dryRun)
                    {
                        await _proposalRepository.AddProposalAsync(proposal, ct).ConfigureAwait(false);
                    }

                    generatedProposals++;
                }
            }

            // 2. Lineage Node Construction
            var myTableIdStr = tableId.ToString();
            var downstream = childMap.TryGetValue(myTableIdStr, out var cList) ? cList : (IReadOnlyCollection<string>)[];

            lineageNodesToUpdate.Add(new LineageNode(
                Id: myTableIdStr,
                Name: model.Name,
                Type: LineageNodeType.Table,
                DownstreamNodeIds: downstream,
                OwnerTeam: ownerTeam,
                OwnerEmail: model.Meta.GetValueOrDefault("owner_email"),
                TenantId: caller.Tenant.Value
            ));

            // 3. Omnichannel Documentation Sync (F-DOC-01): Synchronize dbt model and column descriptions
            // (existing entry read above)
            {
                if (existingMeta != null)
                {
                    if (!DbtObjectKindResolver.TryResolveForIngestion(model, warnings, out var resolvedKind, out var resolvedCountMeasure) ||
                        !DbtObjectKindResolver.TryResolveColumnRoles(model, resolvedKind, warnings, out var resolvedRoles))
                    {
                        rejectedModels.Add(model.Name);
                        creation.RejectedIds.Add(model.UniqueId);
                        continue;
                    }

                    // EXT-05: Ratchet governance properties rather than overwrite
                    var parsedReqCols = ParseMetaRequiredFilterColumns(model.Meta);
                    var reqCols = DbtManifestRatchet.MergeRequiredFilterColumns(
                        existingMeta.Identifier, existingMeta.Table.RequiredFilterColumns, parsedReqCols,
                        parsedReqCols.HasValue, suppressedRelaxations, _logger);
                    var parsedReqGroups = ParseMetaRequiredFilterColumnGroups(model.Meta);
                    var reqGroups = DbtManifestRatchet.MergeRequiredFilterColumnGroups(
                        existingMeta.Identifier, existingMeta.Table.RequiredFilterColumnGroups, parsedReqGroups,
                        parsedReqGroups.HasValue, suppressedRelaxations, _logger);

                    var tenant = existingMeta.OwnerTenantId is { } owner
                        ? new TenantId(owner)
                        : TenantResolver.EffectiveDefaultOf(_gatewayOptions?.Value?.Tenancy) ?? TenantId.Platform;

                    bool isTableApprover = caller.Actor?.Sid is { } actorSid && !string.IsNullOrWhiteSpace(actorSid.Value) &&
                        _ownershipRepo != null && await _ownershipRepo.IsAuthorizedApproverForTableAsync(existingMeta.Identifier, actorSid, ct).ConfigureAwait(false);
                    bool hasStanding = caller.IsClusterAdmin || caller.IsGovernanceAdmin || isTableApprover;

                    var (newMinGroupSize, newNonPersonal) = await DbtCatalogPrivacyMeta.ApplyAsync(
                        model,
                        existingMeta,
                        existingMeta.Identifier,
                        existingMeta.Table.MinGroupSize,
                        existingMeta.Table.NonPersonal,
                        _auditWriter,
                        tenant,
                        hasStanding,
                        warnings,
                        _logger,
                        ct,
                        dryRun: dryRun,
                        callerSid: caller.Actor?.Sid,
                        activeCodes: activeCodes,
                        allowLegacyProtectionPrefixes: allowLegacyProtectionPrefixes,
                        allowClassificationRelaxation: caller.IsClusterAdmin).ConfigureAwait(false);

                    var resolvedSourceType = existingMeta.Table.SourceType;
                    if (existingMeta.Table.DataSourceType == DataSourceType.Sql &&
                        !DatabaseDialectExtensions.TryParseDialect(existingMeta.Table.SourceType, out _) &&
                        _gatewayOptions?.Value is { } gatewayOpts &&
                        DbtCatalogTableFactory.TryResolveConnection(model.Database, gatewayOpts, out _, out var resolvedProvider))
                    {
                        var healedSourceType = DatabaseDialectExtensions.ResolveCatalogSourceType(resolvedProvider, existingMeta.Table.SourceType, out var supported);
                        if (supported && DatabaseDialectExtensions.TryParseDialect(healedSourceType, out var resolvedDialect))
                        {
                            resolvedSourceType = resolvedDialect.ToString();
                        }
                    }

                    var targetKind = caller.IsClusterAdmin ? resolvedKind : existingMeta.Table.ObjectKind;
                    var isSourceNode = string.Equals(model.Materialization, "source", StringComparison.OrdinalIgnoreCase);
                    var updatedTableObj = existingMeta.Table with
                    {
                        SourceType = resolvedSourceType,
                        DisplayName = string.IsNullOrWhiteSpace(existingMeta.Table.DisplayName) && IsAliased(model) ? model.Name : existingMeta.Table.DisplayName,
                        DbtUniqueId = model.UniqueId,
                        Description = model.Description ?? existingMeta.Table.Description,
                        LongDescription = model.Meta.GetValueOrDefault("long_description") ?? existingMeta.Table.LongDescription,
                        SourceDescription = isSourceNode ? DbtSourceMetaMerger.SanitizeSourceDescription(model.SourceDescription) : existingMeta.Table.SourceDescription,
                        SourceMeta = DbtObjectKindResolver.MergeMetricViewSemanticSourceMeta(
                            targetKind,
                            model.Meta,
                            isSourceNode ? DbtSourceMetaMerger.BuildDisplaySourceMeta(model.SourceMeta) : existingMeta.Table.SourceMeta),
                        MinGroupSize = newMinGroupSize,
                        NonPersonal = newNonPersonal,
                        RequiredFilterColumns = reqCols,
                        RequiredFilterColumnGroups = reqGroups,
                        ObjectKind = targetKind,
                        MetricViewCountMeasure = targetKind == DiscoveryObjectKind.MetricView
                            ? (caller.IsClusterAdmin ? resolvedCountMeasure ?? existingMeta.Table.MetricViewCountMeasure : existingMeta.Table.MetricViewCountMeasure)
                            : null
                    };

                    var updatedColumns = new List<TableColumn>(existingMeta.Columns.Count);
                    var removedColMeta = new List<string>();
                    foreach (var c in existingMeta.Columns)
                    {
                        removedColMeta.Clear();
                        var matchingCol = model.Columns.TryGetValue(c.ColumnName, out var dCol) ? dCol : null;
                        var colMeta = DbtManifestRatchet.MergeColumnMeta(
                            existingMeta.Identifier,
                            c.ColumnName,
                            c.Meta,
                            matchingCol?.Meta,
                            suppressedRelaxations,
                            _logger,
                            removedColMeta,
                            allowClassificationRelaxation: caller.IsClusterAdmin,
                            classificationRanks: codeRanks,
                            allowLegacyProtectionPrefixes: allowLegacyProtectionPrefixes);
                        foreach (var removedKey in removedColMeta)
                        {
                            removedColumnMetaKeys.Add(new DbtRemovedColumnMetaKey(existingMeta.Identifier, c.ColumnName, removedKey));
                        }

                        var nextRole = c.Role;
                        var nextHidden = c.DiscoveryHidden;
                        if (matchingCol is not null && resolvedRoles.TryGetValue(matchingCol.Name, out var incomingRole))
                        {
                            if (targetKind == DiscoveryObjectKind.MetricView)
                            {
                                nextRole = incomingRole ?? (DbtObjectKindResolver.HasExplicitColumnRole(matchingCol) ? null : c.Role);
                                nextHidden = c.DiscoveryHidden || nextRole is null;
                            }
                            else
                            {
                                nextRole = null;
                            }
                        }

                        updatedColumns.Add(CloneUpdatedColumn(
                            c,
                            matchingCol?.Description ?? c.Description,
                            matchingCol?.Meta.GetValueOrDefault("long_description") ?? c.LongDescription,
                            colMeta,
                            nextRole,
                            nextHidden));
                    }

                    // A copy of a loaded table keeps every persisted governance field (classifications, mask overrides, keys, ...).
                    var updatedMetadata = existingMeta with
                    {
                        Table = updatedTableObj,
                        Columns = updatedColumns
                    };

                    // Issue #94 (D-8): primary_key / unique constraints, unique tests, and meta.indexes replace the stored definition.
                    if (model.DeclaredKeys is { } declared)
                    {
                        updatedMetadata = DbtDeclaredKeysImport.Apply(updatedMetadata, declared, _logger);
                    }

                    if (targetKind == DiscoveryObjectKind.MetricView && _semanticCatalog is not null)
                    {
                        await CheckMetricViewSyncConsistencyAsync(updatedMetadata, tenant, warnings, ct).ConfigureAwait(false);
                    }

                    var upsertMetadata = !IsTableMetadataUnchanged(existingMeta, updatedMetadata);
                    var syncClassifications = createdInThisRun || upsertMetadata || (_classificationRepository is not null && existingMeta.Columns.Count > 0);
                    var syncProtection = _governanceDomainRepository is not null || allowLegacyProtectionPrefixes;
                    if (!dryRun)
                    {
                        var importTags = createdInThisRun || model.Tags.Count > 0 || existingMeta.CatalogTags.Count > 0;
                        var hasSyntheticSamples = model.SyntheticSamples is { Count: > 0 } || model.SyntheticSamplesSizeExceeded;
                        if (upsertMetadata || syncClassifications || syncProtection || importTags || hasSyntheticSamples)
                        {
                            pendingModelUpdates.Add(new PendingModelUpdate(
                                updatedMetadata,
                                model.Tags,
                                model.SyntheticSamples,
                                upsertMetadata,
                                syncClassifications,
                                importTags,
                                model.SyntheticSamplesSizeExceeded,
                                model,
                                syncProtection));
                        }
                        pendingGoldenQueries.Add((updatedMetadata, model.GoldenQueries ?? DbtGoldenQueryMeta.None));
                    }
                    else
                    {
                        if (syncClassifications)
                        {
                            dryRunClassificationBatch.Add(updatedMetadata);
                        }
                        if (syncProtection)
                        {
                            dryRunProtectionBatch.Add((updatedMetadata, model));
                        }
                    }
                }
            }

            // 4. SQL-to-API Sync (Option B): Automatically generate .sql query file in queries directory for declarative API exposure
            if (autoSyncActive)
            {
                try
                {
                    // SEC H-20: identifiers are validated and quoted, header values sanitized, paths contained and
                    // non-dbt endpoint files are never overwritten (enforced in SqlEndpointLoader).
                    _sqlEndpointLoader!.SyncDbtModelDefinitionToFile(
                        directoryPath: autoSyncDir,
                        name: model.Name,
                        schema: model.Schema,
                        columns: model.Columns.Keys,
                        summary: model.Description ?? $"dbt model {model.Name}",
                        dataSource: model.Database,
                        table: model.PhysicalName);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Issue #680: stop for the rest of the run; one warning and one log entry (no per-model stack trace).
                    autoSyncActive = false;
                    autoSyncFailed = true;
                    autoSyncSkipped++;
                    _logger.LogWarning("SQL_ENDPOINT_AUTOSYNC_FAILED: dbt SQL endpoint auto-sync failed ({Error}); skipping auto-sync for the rest of this run.", ex.GetType().Name);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    autoSyncRejected++;
                    _logger.LogDebug(ex, "dbt model '{ModelName}' rejected by SQL endpoint auto-sync.", model.Name);
                }
            }
            else if (autoSyncFailed)
            {
                autoSyncSkipped++;
            }
        }

        await FlushPendingModelUpdatesAsync(
            pendingModelUpdates,
            caller.Tenant,
            warnings,
            removedColumnClassifications,
            suppressedRelaxations,
            caller.IsClusterAdmin,
            codeRanks,
            allowLegacyProtectionPrefixes,
            deprecationCollector,
            ct).ConfigureAwait(false);
        pendingModelUpdates.Clear();
        if (!dryRun && creation.ReboundForAudit.Count > 0)
        {
            await RecordReboundAuditEventsAsync(creation.ReboundForAudit, caller, ct).ConfigureAwait(false);
        }
        if (dryRun && dryRunClassificationBatch.Count > 0)
        {
            await SyncColumnClassificationsAsync(
                dryRunClassificationBatch,
                warnings,
                removedColumnClassifications,
                suppressedRelaxations,
                caller.IsClusterAdmin,
                codeRanks,
                dryRun: true,
                allowLegacyProtectionPrefixes,
                ct).ConfigureAwait(false);
            dryRunClassificationBatch.Clear();
        }
        if (dryRun && dryRunProtectionBatch.Count > 0)
        {
            await SyncProtectionClassesAsync(
                dryRunProtectionBatch,
                caller.Tenant,
                warnings,
                dryRun: true,
                allowLegacyProtectionPrefixes,
                deprecationCollector,
                ct).ConfigureAwait(false);
            dryRunProtectionBatch.Clear();
        }
        deprecationCollector.FlushLogsAndWarnings(_logger, warnings);
        await SyncGoldenQueriesAsync(pendingGoldenQueries, warnings, ct).ConfigureAwait(false);
        pendingGoldenQueries.Clear();

        if (autoSyncFailed)
        {
            warnings.Add($"SQL_ENDPOINT_AUTOSYNC_FAILED: SQL endpoint directory is not writable; {autoSyncSkipped} dbt model(s) were not auto-synced.");
        }

        if (autoSyncRejected > 0)
        {
            _logger.LogWarning("SQL endpoint auto-sync rejected {Count} dbt model(s) (identifier or path validation).", autoSyncRejected);
            warnings.Add($"SQL endpoint auto-sync rejected for {autoSyncRejected} dbt model(s).");
        }

        // R-31 / issue #151: persist relationships (all ordered key pairs, reason-coded warnings, dry-run parity)
        // EXT-07: Filter out relationships involving rejected models
        var allowedRelationships = new List<DbtRelationshipDefinition>();
        foreach (var rel in relationships)
        {
            if (rejectedSet.Contains(rel.ParentModelOrTable) || rejectedSet.Contains(rel.ChildModelOrTable) ||
                (rel.ParentUniqueId is not null && rejectedSet.Contains(rel.ParentUniqueId)) ||
                (rel.ChildUniqueId is not null && rejectedSet.Contains(rel.ChildUniqueId)))
            {
                // I392-SC-07: the reason never names a node of another tenant.
                warnings.Add("A relationship was dropped because it targets a model outside the caller's tenant.");
                continue;
            }
            allowedRelationships.Add(rel);
        }

        var importedRelations = 0;
        if (_relationRepository != null && allowedRelationships.Count > 0)
        {
            importedRelations = await ImportRelationsAsync(models.Where(m => !creation.RejectedIds.Contains(m.UniqueId)).ToList(), allowedRelationships, dryRun, warnings, ct).ConfigureAwait(false);
        }

        // Apply lineage updates
        if (!dryRun && lineageNodesToUpdate.Count > 0)
        {
            _lineageGraphStore.UpdateGraph(lineageNodesToUpdate);
        }

        _logger.LogInformation("Completed dbt ingestion: {Models} models, {Proposals} proposals, {Lineage} lineage nodes, {Relations} relations, {Rejected} rejected.",
            models.Count, generatedProposals, lineageNodesToUpdate.Count, importedRelations, rejectedModels.Count);

        return new DbtSyncResult(
            Success: true,
            ParsedModelsCount: models.Count,
            GeneratedProposalsCount: generatedProposals,
            UpdatedLineageNodesCount: lineageNodesToUpdate.Count,
            Warnings: warnings,
            ErrorMessage: null,
            ImportedRelationsCount: importedRelations,
            RejectedModels: rejectedModels,
            SuppressedRelaxations: suppressedRelaxations
        )
        {
            CreatedTables = creation.Created,
            SkippedItems = creation.Skipped,
            SkippedItemsTruncated = creation.SkippedTotal > creation.Skipped.Count,
            SkippedRelationsTotal = parsed.SkippedRelationsTotal,
            SkippedRelations = parsed.SkippedRelations,
            SkippedRelationsTruncated = parsed.SkippedRelationsTruncated,
            MaxRelationsPerManifest = dryRun ? _maxRelationsPerManifest : null,
            MaxPendingDependsOn = dryRun ? _maxPendingDependsOn : null,
            RemovedColumnMetaKeys = removedColumnMetaKeys,
            RemovedColumnClassifications = removedColumnClassifications,
            ReboundCount = creation.ReboundTotal,
            Rebound = creation.Rebound,
            ReboundTruncated = creation.ReboundTotal > creation.Rebound.Count,
            DeprecationWarnings = deprecationCollector.Warnings,
            DeprecationWarningsCount = deprecationCollector.TotalCount,
            DeprecationWarningsTruncated = deprecationCollector.IsTruncated
        };
    }

    /// <summary>bounds per run so that a hostile manifest cannot flood the governance database or the response.</summary>
    private const int MaxCreatedTablesPerRun = 5000;
    private const int MaxSkippedItemsReported = 500;

    private sealed class CatalogCreationRun
    {
        public List<string> Created { get; } = [];
        public List<DbtSyncSkippedItem> Skipped { get; } = [];
        public List<DbtSyncReboundItem> Rebound { get; } = [];
        public List<(DbtSyncReboundItem Item, TenantId AuditTenant)> ReboundForAudit { get; } = [];
        public HashSet<string> Seen { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> RejectedIds { get; } = new(StringComparer.Ordinal);
        public int SkippedTotal { get; set; }
        public int ReboundTotal { get; set; }
    }

    /// <summary>
    /// Issue #282: registers a manifest model or source that has no catalog entry. Returns the new entry (live) so that the update step
    /// applies descriptions, keys and tags in the same run; null when nothing was created (skip, dry run, failure).
    /// An entry that appears between the read and the write is returned as is and never overwritten.
    /// </summary>
    private async Task<TableMetadata?> TryRegisterMissingTableAsync(
        DbtModelDefinition model,
        TableIdentifier tableId,
        Autheris.Domain.Options.GatewayOptions options,
        bool dryRun,
        CatalogCreationRun run,
        List<string> warnings,
        bool applyObjectKind,
        RebindContext rebindContext,
        CancellationToken ct)
    {
        var kind = string.Equals(model.Materialization, "source", StringComparison.OrdinalIgnoreCase) ? "source" : "model";
        var displayName = DbtIdentifierSanitizer.ForLog(tableId.ToString());

        void Skip(string reason)
        {
            run.SkippedTotal++;
            if (run.Skipped.Count < MaxSkippedItemsReported)
            {
                run.Skipped.Add(new DbtSyncSkippedItem(displayName, kind, reason));
            }

            _logger.LogWarning("dbt sync did not register {Kind} '{Name}': {Reason}", kind, displayName, reason);
        }

        if (!options.Dbt.CreateMissingTables)
        {
            Skip(DbtSyncSkipReasons.CreationDisabled);
            return null;
        }

        if (!run.Seen.Add(tableId.ToString()))
        {
            Skip(DbtSyncSkipReasons.Duplicate);
            return null;
        }

        if (run.Created.Count >= MaxCreatedTablesPerRun)
        {
            Skip(DbtSyncSkipReasons.Ineligible);
            return null;
        }

        if (!DbtCatalogTableFactory.TryBuild(model, options, out var built, out var reason, applyObjectKind, warnings) || built is null)
        {
            Skip(reason ?? DbtSyncSkipReasons.Ineligible);
            return null;
        }

        if (dryRun)
        {
            run.Created.Add(displayName);
            return null;
        }

        try
        {
            var upsertResult = await _metadataRepository.InsertTableMetadataIfAbsentWithFallbackAsync(built, ct).ConfigureAwait(false);
            if (upsertResult.Kind != CatalogUpsertKind.Created)
            {
                if (TryMatchOrRebindEntryOwnership(upsertResult.Metadata, model, tableId, rebindContext, out var rebindMode))
                {
                    if (rebindMode is not null)
                    {
                        RecordRebound(run, upsertResult.Metadata, tableId, model, rebindMode, rebindContext.Caller);
                    }

                    return upsertResult.Metadata;
                }

                RejectCollision(run, model, warnings);
                return null;
            }

            run.Created.Add(displayName);
            if (options.Dbt.ActivateNewTables)
            {
                warnings.Add($"Table '{displayName}': registered active without masks or consents (Dbt:ActivateNewTables is enabled).");
            }

            return upsertResult.Metadata ?? built;
        }
        catch (TableMetadataUnavailableException)
        {
            _logger.LogWarning("dbt sync could not register {Kind} '{Name}': stored metadata is unavailable.", kind, displayName);
            Skip(DbtSyncSkipReasons.CreateFailed);
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "dbt sync failed to register {Kind} '{Name}'.", kind, displayName);
            Skip(DbtSyncSkipReasons.CreateFailed);
            return null;
        }
    }

    private sealed record ResolvedRelation(
        DbtRelationshipDefinition Definition,
        DbtModelDefinition Parent,
        DbtModelDefinition Child,
        TableIdentifier ParentId,
        TableIdentifier ChildId);

    private async Task<int> ImportRelationsAsync(
        IReadOnlyList<DbtModelDefinition> models,
        IReadOnlyList<DbtRelationshipDefinition> relationships,
        bool dryRun,
        List<string> warnings,
        CancellationToken ct)
    {
        var lookup = new DbtRelationModelLookup(models);

        // 1. Resolve models (UNKNOWN_MODEL, AMBIGUOUS_MODEL); never a first-wins or last-wins pick (issue #392).
        var resolved = new List<ResolvedRelation>(relationships.Count);
        foreach (var rel in relationships)
        {
            var failure = lookup.TryResolve(rel, out var parent, out var child);
            if (failure is null && parent is not null && child is not null)
            {
                resolved.Add(new ResolvedRelation(rel, parent, child, parent.ToTableIdentifier(), child.ToTableIdentifier()));
            }
            else
            {
                warnings.Add(SkipWarning(rel, failure ?? "UNKNOWN_MODEL"));
            }
        }

        // 2. Natural-key grouping: a group whose key sets differ is skipped as a whole, never last-wins and
        // independent of manifest order. Entries with identical ordered pairs are the same relation and collapse to one.
        var groups = resolved
            .GroupBy(r => $"{r.ParentId}\u0001{r.ChildId}\u0001{r.Definition.Name}", StringComparer.OrdinalIgnoreCase)
            .ToList();

        var metaCache = new Dictionary<TableIdentifier, TableMetadata?>();
        var imported = 0;
        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            var entries = group.ToList();
            var distinctKeySets = entries
                .Select(e => string.Join('\u0002', e.Definition.ParentColumns.Zip(e.Definition.ChildColumns, (p, c) => $"{p.ToUpperInvariant()}\u0003{c.ToUpperInvariant()}")))
                .Distinct(StringComparer.Ordinal)
                .Count();
            if (distinctKeySets > 1)
            {
                warnings.Add(SkipWarning(entries[0].Definition, "DUPLICATE_RELATION"));
                continue;
            }

            var entry = entries[0];
            var rel = entry.Definition;

            var parentMeta = await GetStoredAsync(metaCache, entry.ParentId, ct).ConfigureAwait(false);
            var childMeta = await GetStoredAsync(metaCache, entry.ChildId, ct).ConfigureAwait(false);
            var parentColumns = ResolveCanonicalColumns(rel.ParentColumns, parentMeta, entry.Parent);
            var childColumns = ResolveCanonicalColumns(rel.ChildColumns, childMeta, entry.Child);
            if (parentColumns is null || childColumns is null)
            {
                warnings.Add(SkipWarning(rel, "UNKNOWN_COLUMN"));
                continue;
            }

            var notUnique = !IsDeclaredUnique(parentColumns, parentMeta, entry.Parent);

            var tableRel = new TableRelation
            {
                Id = Guid.NewGuid(),
                ParentTableIdentifier = entry.ParentId,
                ChildTableIdentifier = entry.ChildId,
                RelationName = rel.Name,
                JoinKeysParent = parentColumns,
                JoinKeysChild = childColumns,
                Cardinality = RelationCardinality.OneToMany
                // AllowCrossDataSource is never set by the importer.
            };

            if (!dryRun)
            {
                try
                {
                    await _relationRepository!.CreateRelationAsync(tableRel, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to import table relation '{Relation}' between {Parent} and {Child}.",
                        DbtIdentifierSanitizer.ForLog(rel.Name), entry.ParentId, entry.ChildId);
                    warnings.Add(SkipWarning(rel, "PERSIST_FAILED"));
                    continue;
                }
            }

            imported++;
            if (notUnique)
            {
                warnings.Add($"Relation '{DbtIdentifierSanitizer.ForLog(rel.Name)}' ({DbtIdentifierSanitizer.ForLog(rel.ChildModelOrTable)} -> {DbtIdentifierSanitizer.ForLog(rel.ParentModelOrTable)}) imported with warning: PARENT_KEY_NOT_UNIQUE");
            }
        }

        return imported;
    }

    private static string SkipWarning(DbtRelationshipDefinition rel, string code) =>
        $"Relation '{DbtIdentifierSanitizer.ForLog(rel.Name)}' ({DbtIdentifierSanitizer.ForLog(rel.ChildModelOrTable)} -> {DbtIdentifierSanitizer.ForLog(rel.ParentModelOrTable)}) skipped: {code}";

    private async Task<TableMetadata?> GetStoredAsync(Dictionary<TableIdentifier, TableMetadata?> cache, TableIdentifier id, CancellationToken ct)
    {
        if (!cache.TryGetValue(id, out var meta))
        {
            meta = await _metadataRepository.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
            cache[id] = meta;
        }

        return meta;
    }

    /// <summary>Canonical catalog names of the key columns: stored metadata when the table is stored, the manifest columns otherwise (dry run). Null when any column is unknown.</summary>
    private static List<string>? ResolveCanonicalColumns(IReadOnlyList<string> requested, TableMetadata? stored, DbtModelDefinition model)
    {
        var result = new List<string>(requested.Count);
        foreach (var name in requested)
        {
            string? canonical;
            if (stored is not null)
            {
                canonical = stored.GetColumn(name)?.ColumnName;
            }
            else
            {
                canonical = model.Columns.TryGetValue(name, out var def) ? def.Name : null;
            }

            if (string.IsNullOrEmpty(canonical))
            {
                return null;
            }

            result.Add(canonical);
        }

        return result;
    }

    /// <summary>True when the parent key columns equal (as a set) the primary key or a unique index, stored or declared in the manifest.</summary>
    private static bool IsDeclaredUnique(IReadOnlyList<string> parentColumns, TableMetadata? stored, DbtModelDefinition model)
    {
        if (stored is not null)
        {
            if (SameSet(parentColumns, stored.PrimaryKeyColumns) || stored.Indexes.Any(i => i.IsUnique && SameSet(parentColumns, i.Columns)))
            {
                return true;
            }
        }

        var declared = model.DeclaredKeys;
        return declared is { Invalid: false } &&
            ((declared.PrimaryKey is not null && SameSet(parentColumns, declared.PrimaryKey)) ||
             declared.UniqueConstraints.Any(u => SameSet(parentColumns, u)));
    }

    private static bool SameSet(IReadOnlyList<string> left, IReadOnlyList<string> right) =>
        left.Count > 0 && left.Count == right.Count &&
        new HashSet<string>(left, StringComparer.OrdinalIgnoreCase).SetEquals(right);

    private static readonly HashSet<string> ValidMaskingRuleTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "REDACT", "NULLIFY", "HMAC", "HMAC_SHA256", "HASH", "MASK_EMAIL", "MASK_IBAN", "MASK_PHONE", "REGEX",
        "GEO_JITTER", "PARTIAL_MASK", "TOKENIZE", "TOKENIZATION"
    };

    private static string NormalizeMaskingRuleType(string raw) => DbtMaskingRuleAliases.Normalize(raw);

    /// <summary>
    /// Direct governance import (R-24). Fail closed: the import may only tighten. Removing or weakening a stored masking rule
    /// (ratchet as in <see cref="ApproveProposalAsync"/>) or lowering a table / column sensitivity rejects the whole import before
    /// anything is written; such changes go through the dbt proposal workflow. Virtual filters and access profiles are saved as the
    /// calling user in the caller's tenant (see <see cref="DbtGovernanceImportCaller"/>).
    /// </summary>
    public async Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(governanceStream);
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(caller.Actor);
        if (caller.Actor.IsSync)
        {
            // The sync actor skips the approval workflow and the managed-resource lock; a direct import never runs as the sync.
            throw new ArgumentException("The dbt governance import must run as the calling user, not as the sync actor.", nameof(caller));
        }

        await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "dbt-governance-import");

        var warnings = new List<string>();
        var rejections = new List<string>();
        var pendingUpserts = new List<TableMetadata>();
        int updatedTables = 0;
        int updatedColumns = 0;
        int maskingRulesCount = 0;
        int removedMaskingRulesCount = 0;
        int relaxedMaskingRulesCount = 0;
        int virtualFiltersCount = 0;
        int accessProfilesCount = 0;

        using var doc = await JsonDocument.ParseAsync(
            governanceStream,
            new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 64 },
            ct).ConfigureAwait(false);
        var root = doc.RootElement;

        var effectiveReplace = replace || (root.ValueKind == JsonValueKind.Object &&
            ((root.TryGetProperty("mode", out var modeProp) && string.Equals(modeProp.GetString(), "replace", StringComparison.OrdinalIgnoreCase)) ||
             (root.TryGetProperty("replace", out var rProp) && rProp.ValueKind == JsonValueKind.True)));

        // Removing a stored masking rule is a relaxation: it is not applied but rejects the import.
        void RejectRuleRemoval(Dictionary<string, MaskingRule> rules, TableIdentifier table, string column)
        {
            if (rules.TryGetValue(column, out var stored))
            {
                removedMaskingRulesCount++;
                rejections.Add($"Column '{table}.{column}': removing masking rule '{stored.RuleType}' requires the dbt proposal workflow.");
            }
        }

        // EXT-1 ratchet (same semantics as ApproveProposalAsync): a rule weaker than the stored one is not applied but rejects the import.
        void ApplyMaskingRule(Dictionary<string, MaskingRule> rules, TableIdentifier table, string column, MaskingRule newRule)
        {
            if (rules.TryGetValue(column, out var stored) &&
                CatalogGovernanceRatchet.IsMaskingRelaxation(stored, newRule))
            {
                relaxedMaskingRulesCount++;
                rejections.Add($"Column '{table}.{column}': masking rule '{newRule.RuleType}' would weaken the stored rule '{stored.RuleType}'; use the dbt proposal workflow.");
                return;
            }

            maskingRulesCount++;
            rules[column] = newRule;
        }

        // R-50: virtual filters and access profiles are parsed (and their tenant checked) before anything is written. A missing
        // tenant is the caller's request tenant; another tenant is accepted only for a canonical ClusterAdmin.
        var filters = new List<VirtualFilter>();
        if (root.ValueKind == JsonValueKind.Object &&
            (root.TryGetProperty("virtual_filters", out var filtersProp) ||
             root.TryGetProperty("virtualFilters", out filtersProp) ||
             root.TryGetProperty("filters", out filtersProp)))
        {
            filters = ParseVirtualFilters(filtersProp, caller.Tenant);
        }

        var profiles = new List<VirtualFilterAccessProfile>();
        if (root.ValueKind == JsonValueKind.Object &&
            (root.TryGetProperty("access_profiles", out var profilesProp) ||
             root.TryGetProperty("accessProfiles", out profilesProp) ||
             root.TryGetProperty("profiles", out profilesProp)))
        {
            profiles = ParseAccessProfiles(profilesProp, caller.Tenant, warnings);
        }

        if (!caller.IsClusterAdmin)
        {
            foreach (var filter in filters.Where(f => f.TenantId != caller.Tenant))
            {
                rejections.Add($"Virtual filter '{filter.Name}': tenant '{filter.TenantId.Value}' is not the caller's tenant; only a ClusterAdmin may import into another tenant.");
            }

            foreach (var profile in profiles.Where(p => p.TenantId != caller.Tenant))
            {
                rejections.Add($"Access profile '{profile.Name}': tenant '{profile.TenantId.Value}' is not the caller's tenant; only a ClusterAdmin may import into another tenant.");
            }
        }

        // Process classifications / models
        JsonElement modelsArray = default;
        if (root.ValueKind == JsonValueKind.Array)
        {
            modelsArray = root;
        }
        else if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("classifications", out var cProp) && cProp.ValueKind == JsonValueKind.Array)
            {
                modelsArray = cProp;
            }
            else if (root.TryGetProperty("models", out var mProp) && mProp.ValueKind == JsonValueKind.Array)
            {
                modelsArray = mProp;
            }
        }

        // #1009 (D13): per-table owners no longer exist; Data Governance assigns owner groups to containers. An owner payload rejects
        // the whole import before anything is read or written.
        if (AnyOwnerKeys(modelsArray))
        {
            _logger.LogWarning("Dbt governance import rejected: the owner payload is not supported ({Code}).", OwnerImportRetiredCode);
            return OwnerFailure(OwnerImportRetiredCode, warnings);
        }

        if (modelsArray.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in modelsArray.EnumerateArray())
            {
                ct.ThrowIfCancellationRequested();
                var tableNameStr = item.TryGetProperty("table", out var tProp) ? tProp.GetString() ?? "" :
                                  (item.TryGetProperty("name", out var nProp) ? nProp.GetString() ?? "" : "");
                if (string.IsNullOrWhiteSpace(tableNameStr)) continue;

                var itemSchema = item.TryGetProperty("schema", out var sProp2) ? sProp2.GetString() : null;
                var itemDatabase = item.TryGetProperty("database", out var dbProp2) ? dbProp2.GetString() : null;

                var tableId = ParseTableIdentifier(tableNameStr, itemSchema, itemDatabase);
                if (!IsTenantAllowed(tableId, caller))
                {
                    rejections.Add($"Table '{tableId}': tenant '{tableId.Domain}' is not the caller's tenant; only a ClusterAdmin may import into another tenant.");
                    continue;
                }

                TableMetadata? existingMeta;
                try
                {
                    existingMeta = await _metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
                }
                catch (TableMetadataUnavailableException)
                {
                    // governance import never touches (or recreates) a table whose metadata is unavailable.
                    warnings.Add($"Table '{tableId}': skipped governance update, its stored metadata is unavailable (invalid key or index definition).");
                    continue;
                }

                if (existingMeta == null)
                {
                    var candidates = (await Autheris.Application.Catalog.CatalogTablePageReader.ReadAllAsync(
                        _metadataRepository,
                        new Autheris.Application.Catalog.CatalogTableQuery(
                            Schema: tableId.Schema,
                            NamePrefix: tableId.TableName,
                            IncludeInactive: false,
                            Limit: Autheris.Application.Catalog.CatalogTableQuery.MaxLimit),
                        m => IsTenantAllowed(m.Identifier, caller) &&
                             string.Equals(m.Identifier.Schema, tableId.Schema, StringComparison.OrdinalIgnoreCase) &&
                             string.Equals(m.Identifier.TableName, tableId.TableName, StringComparison.OrdinalIgnoreCase),
                        ct: ct).ConfigureAwait(false)).ToList();

                    if (candidates.Count > 1)
                    {
                        rejections.Add($"Table '{tableId}': ambiguous table reference matches multiple tenants; use fully qualified identifier.");
                        continue;
                    }
                    if (candidates.Count == 1)
                    {
                        existingMeta = candidates[0];
                        tableId = existingMeta.Identifier;
                    }
                }
                if (existingMeta == null)
                {
                    // R-51: Distinguish routine / procedure from missing catalog tables
                    if (IsRoutine(tableId.TableName, item))
                    {
                        warnings.Add($"Routine '{tableId}' is not applicable (routine); skipped governance update.");
                    }
                    else
                    {
                        warnings.Add($"Table '{tableId}' not found in catalog; skipped governance update.");
                    }
                    continue;
                }

                var origin = item.TryGetProperty("origin", out var oProp) ? oProp.GetString() : "dbt_sample";
                var description = item.TryGetProperty("description", out var dProp) ? dProp.GetString() : existingMeta.Table.Description;
                var historyJson = item.TryGetProperty("history", out var hProp) ? hProp.GetRawText() : null;
                var reviewJson = item.TryGetProperty("classification_review", out var crProp) ? crProp.GetRawText() : null;

                // Fail closed: required filter columns / groups may only be tightened. An omitted property keeps the stored
                // requirement, except in replace mode where it means "none" (and is rejected like any removal).
                var storedReqCols = existingMeta.RequiredFilterColumns;
                var storedReqGroups = existingMeta.RequiredFilterColumnGroups;
                var reqCols = ParseJsonRequiredFilterColumns(item) ?? (effectiveReplace ? ImmutableArray<string>.Empty : storedReqCols);
                var reqGroups = ParseJsonRequiredFilterColumnGroups(item) ?? (effectiveReplace ? ImmutableArray<ImmutableArray<string>>.Empty : storedReqGroups);
                foreach (var removedCol in RemovedRequiredFilterColumns(storedReqCols, reqCols))
                {
                    rejections.Add($"Table '{tableId}': removing required filter column '{removedCol}' requires the dbt proposal workflow.");
                }

                foreach (var relaxedGroup in RelaxedRequiredFilterColumnGroups(storedReqGroups, reqGroups))
                {
                    rejections.Add($"Table '{tableId}': {relaxedGroup} requires the dbt proposal workflow.");
                }

                if (item.TryGetProperty("sensitivity", out var sProp) && sProp.GetString() is string incomingSensitivity &&
                    !string.IsNullOrWhiteSpace(incomingSensitivity) &&
                    DbtManifestRatchet.ClassifySensitivityRank(incomingSensitivity) < 2)
                {
                    rejections.Add($"Table '{tableId}': sensitivity '{incomingSensitivity}' would lower the baseline sensitivity 'NORMAL'; use the dbt proposal workflow.");
                }

                var updatedTable = existingMeta.Table with
                {
                    Description = description,
                    LongDescription = reviewJson ?? existingMeta.Table.LongDescription,
                    DocumentationSource = origin ?? existingMeta.Table.DocumentationSource,
                    RequiredFilterColumns = reqCols,
                    RequiredFilterColumnGroups = reqGroups
                };

                var updatedCols = new List<TableColumn>();
                var flaggedColumns = new List<TableColumn>();
                var updatedMaskingRules = new Dictionary<string, MaskingRule>(existingMeta.ColumnMaskingRules, StringComparer.OrdinalIgnoreCase);

                JsonElement colsElement = default;
                if (item.TryGetProperty("columns", out var ce)) colsElement = ce;

                foreach (var col in existingMeta.Columns)
                {
                    var wasSensitive = ClassificationMetadata.IsColumnSensitive(existingMeta, col);
                    var newlyFlagged = false;
                    var colDesc = col.Description;
                    var colMeta = new Dictionary<string, string>(col.Meta ?? new Dictionary<string, string>(), StringComparer.OrdinalIgnoreCase);

                    if (colsElement.ValueKind == JsonValueKind.Object && colsElement.TryGetProperty(col.ColumnName, out var colObj))
                    {
                        if (colObj.TryGetProperty("sensitivity", out var csProp))
                        {
                            var cs = csProp.GetString();
                            var incomingRank = DbtManifestRatchet.ClassifySensitivityRank(cs);
                            var incomingHigh = incomingRank >= 3;
                            var storedLabel = colMeta.TryGetValue("sensitivity", out var sl) ? sl : null;
                            if ((wasSensitive && !incomingHigh) ||
                                (!string.IsNullOrWhiteSpace(storedLabel) && incomingRank < DbtManifestRatchet.ClassifySensitivityRank(storedLabel)))
                            {
                                // Fail closed: a lower column sensitivity is not applied but rejects the import (proposal workflow).
                                rejections.Add($"Column '{tableId}.{col.ColumnName}': sensitivity '{cs}' would lower the stored sensitivity; use the dbt proposal workflow.");
                            }
                            else
                            {
                                newlyFlagged = incomingHigh;
                                if (!string.IsNullOrWhiteSpace(cs)) colMeta["sensitivity"] = cs;
                            }
                        }
                        if (colObj.TryGetProperty("description", out var cdProp) && cdProp.GetString() is string cd && !string.IsNullOrWhiteSpace(cd))
                        {
                            colDesc = cd;
                        }
                        if (colObj.TryGetProperty("origin", out var coProp) && coProp.GetString() is string co)
                        {
                            colMeta["origin"] = co;
                        }
                        if (colObj.TryGetProperty("history", out var chProp))
                        {
                            colMeta["history"] = chProp.GetRawText();
                        }
                        if (colObj.TryGetProperty("classification_review", out var ccrProp))
                        {
                            colMeta["classification_review"] = ccrProp.GetRawText();
                        }

                        // B-01 / B-02: Handling masking_rule (none, null, false, replace mode, validation)
                        if (colObj.TryGetProperty("masking_rule", out var mrProp))
                        {
                            if (mrProp.ValueKind is JsonValueKind.Null or JsonValueKind.False)
                            {
                                // Explicit removal: a relaxation, rejected (proposal workflow)
                                RejectRuleRemoval(updatedMaskingRules, tableId, col.ColumnName);
                            }
                            else if (mrProp.ValueKind == JsonValueKind.String)
                            {
                                var rawRule = mrProp.GetString()?.Trim() ?? string.Empty;
                                if (string.Equals(rawRule, "none", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(rawRule, "null", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(rawRule, "false", StringComparison.OrdinalIgnoreCase) ||
                                    string.IsNullOrWhiteSpace(rawRule))
                                {
                                    // B-01: "none", "null", "false", or empty treated as no rule / remove (a relaxation, rejected)
                                    RejectRuleRemoval(updatedMaskingRules, tableId, col.ColumnName);
                                }
                                else
                                {
                                    var upperRule = NormalizeMaskingRuleType(rawRule);
                                    if (!ValidMaskingRuleTypes.Contains(upperRule))
                                    {
                                        // B-01: reject unknown rule type
                                        throw new ArgumentException($"Unknown masking rule '{rawRule}' on column '{col.ColumnName}'.");
                                    }

                                    var newRule = new MaskingRule
                                    {
                                        RuleType = upperRule,
                                        Replacement = upperRule == "REDACT" ? "[REDACTED]" : null
                                    };

                                    ApplyMaskingRule(updatedMaskingRules, tableId, col.ColumnName, newRule);
                                }
                            }
                            else if (mrProp.ValueKind == JsonValueKind.Object)
                            {
                                string? rawRule = null;
                                if (mrProp.TryGetProperty("rule_type", out var rtProp) ||
                                    mrProp.TryGetProperty("type", out rtProp) ||
                                    mrProp.TryGetProperty("RuleType", out rtProp))
                                {
                                    rawRule = rtProp.GetString();
                                }

                                if (string.IsNullOrWhiteSpace(rawRule))
                                {
                                    throw new ArgumentException($"Masking rule object on column '{col.ColumnName}' missing rule_type.");
                                }

                                var upperRule = NormalizeMaskingRuleType(rawRule);
                                if (!ValidMaskingRuleTypes.Contains(upperRule))
                                {
                                    throw new ArgumentException($"Unknown masking rule '{rawRule}' on column '{col.ColumnName}'.");
                                }

                                var newRule = new MaskingRule
                                {
                                    RuleType = upperRule,
                                    Replacement = upperRule == "REDACT" ? "[REDACTED]" : null
                                };

                                if (mrProp.TryGetProperty("replacement", out var repProp) || mrProp.TryGetProperty("Replacement", out repProp))
                                {
                                    newRule = newRule with { Replacement = repProp.GetString() };
                                }
                                if (mrProp.TryGetProperty("mode", out var ruleModeProp) || mrProp.TryGetProperty("Mode", out ruleModeProp))
                                {
                                    newRule = newRule with { Mode = ruleModeProp.GetString() };
                                }
                                if (mrProp.TryGetProperty("decimals", out var decProp) || mrProp.TryGetProperty("Decimals", out decProp))
                                {
                                    if (decProp.TryGetInt32(out var decVal)) newRule = newRule with { Decimals = decVal };
                                }
                                if (mrProp.TryGetProperty("radius_meters", out var radProp) || mrProp.TryGetProperty("radiusMeters", out radProp) || mrProp.TryGetProperty("RadiusMeters", out radProp))
                                {
                                    if (radProp.TryGetDouble(out var radVal)) newRule = newRule with { RadiusMeters = radVal };
                                }
                                if (mrProp.TryGetProperty("keep_prefix", out var kpProp) || mrProp.TryGetProperty("keepPrefix", out kpProp) || mrProp.TryGetProperty("KeepPrefix", out kpProp))
                                {
                                    if (kpProp.TryGetInt32(out var kpVal)) newRule = newRule with { KeepPrefix = kpVal };
                                }
                                if (mrProp.TryGetProperty("keep_suffix", out var ksProp) || mrProp.TryGetProperty("keepSuffix", out ksProp) || mrProp.TryGetProperty("KeepSuffix", out ksProp))
                                {
                                    if (ksProp.TryGetInt32(out var ksVal)) newRule = newRule with { KeepSuffix = ksVal };
                                }
                                if (mrProp.TryGetProperty("mask_char", out var mcProp) || mrProp.TryGetProperty("maskChar", out mcProp) || mrProp.TryGetProperty("MaskChar", out mcProp))
                                {
                                    var mcStr = mcProp.GetString();
                                    if (!string.IsNullOrEmpty(mcStr)) newRule = newRule with { MaskChar = mcStr[0] };
                                }
                                if (mrProp.TryGetProperty("fixed_length", out var flProp) || mrProp.TryGetProperty("fixedLength", out flProp) || mrProp.TryGetProperty("FixedLength", out flProp))
                                {
                                    if (flProp.ValueKind == JsonValueKind.True || flProp.ValueKind == JsonValueKind.False)
                                    {
                                        newRule = newRule with { FixedLength = flProp.GetBoolean() };
                                    }
                                }
                                if (mrProp.TryGetProperty("token_domain", out var tdProp) || mrProp.TryGetProperty("tokenDomain", out tdProp) || mrProp.TryGetProperty("TokenDomain", out tdProp))
                                {
                                    newRule = newRule with { TokenDomain = tdProp.GetString() };
                                }

                                if (newRule.KeepPrefix < 0 || newRule.KeepSuffix < 0 || (newRule.KeepPrefix + newRule.KeepSuffix > MaskingRule.MaxRevealedChars))
                                {
                                    throw new ArgumentException($"Masking rule on column '{col.ColumnName}' specifies invalid revealed characters ({newRule.KeepPrefix}+{newRule.KeepSuffix} > {MaskingRule.MaxRevealedChars}).");
                                }

                                ApplyMaskingRule(updatedMaskingRules, tableId, col.ColumnName, newRule);
                            }
                        }
                        else if (effectiveReplace)
                        {
                            // B-02: replace mode - column without masking_rule would lose its rule (a relaxation, rejected)
                            RejectRuleRemoval(updatedMaskingRules, tableId, col.ColumnName);
                        }

                        updatedColumns++;
                    }
                    else if (effectiveReplace)
                    {
                        // B-02: replace mode - omitted column would lose its rule (a relaxation, rejected)
                        RejectRuleRemoval(updatedMaskingRules, tableId, col.ColumnName);
                    }

                    var updatedCol = CloneUpdatedColumn(col, colDesc, col.LongDescription, colMeta, col.Role, col.DiscoveryHidden);
                    updatedCols.Add(updatedCol);
                    if (newlyFlagged)
                    {
                        flaggedColumns.Add(updatedCol);
                    }
                }

                var updatedMetadata = existingMeta with
                {
                    Table = updatedTable,
                    Columns = updatedCols,
                    ColumnMaskingRules = updatedMaskingRules,
                    ColumnClassifications = ClassificationMetadata.Merge(existingMeta.ColumnClassifications, ClassificationMetadata.AssignPii(flaggedColumns, "DBT"))
                };

                pendingUpserts.Add(updatedMetadata);
                updatedTables++;
            }
        }

        virtualFiltersCount = filters.Count;
        accessProfilesCount = profiles.Count;

        // Fail closed: any relaxation, sensitivity downgrade or foreign tenant rejects the whole import before anything is written.
        if (rejections.Count > 0)
        {
            _logger.LogWarning(
                "Dbt governance import rejected: {Count} change(s) would relax governance or target another tenant.",
                rejections.Count);
            const int listed = 20;
            var summary = string.Join("; ", rejections.Take(listed)) +
                          (rejections.Count > listed ? $"; ... and {rejections.Count - listed} more" : string.Empty);
            warnings.AddRange(rejections);
            return new DbtGovernanceSyncResult(
                Success: false,
                UpdatedTablesCount: 0,
                UpdatedColumnsCount: 0,
                MaskingRulesCount: 0,
                VirtualFiltersCount: 0,
                AccessProfilesCount: 0,
                Warnings: warnings,
                ErrorMessage: $"Governance import rejected: {rejections.Count} change(s) would remove or weaken masking rules, lower a sensitivity " +
                              $"or target another tenant. Nothing was applied; relaxations require the dbt proposal workflow. {summary}",
                RemovedMaskingRulesCount: removedMaskingRulesCount,
                RelaxedMaskingRulesCount: relaxedMaskingRulesCount);
        }

        if (!dryRun && pendingUpserts.Count > 0)
        {
            await _metadataRepository.UpsertBatchWithFallbackAsync(pendingUpserts, ct).ConfigureAwait(false);
        }

        // R-50: virtual filters and access profiles are saved as the calling user (never as the sync), so the approval
        // workflow and the managed-resource lock of VirtualFilterAdministrationService apply.
        if (!dryRun && _virtualFilterAdmin != null)
        {
            foreach (var filter in filters)
            {
                try
                {
                    await _virtualFilterAdmin.SaveFilterAsync(filter, caller.Actor, ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to import virtual filter '{FilterName}'", filter.Name);
                    warnings.Add($"Failed to import virtual filter '{filter.Name}'.");
                }
            }

            foreach (var profile in profiles)
            {
                try
                {
                    await _virtualFilterAdmin.SaveProfileAsync(profile, caller.Actor, ct: ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to import access profile '{ProfileName}'", profile.Name);
                    warnings.Add($"Failed to import access profile '{profile.Name}'.");
                }
            }
        }

        return new DbtGovernanceSyncResult(
            Success: true,
            UpdatedTablesCount: updatedTables,
            UpdatedColumnsCount: updatedColumns,
            MaskingRulesCount: maskingRulesCount,
            VirtualFiltersCount: virtualFiltersCount,
            AccessProfilesCount: accessProfilesCount,
            Warnings: warnings,
            RemovedMaskingRulesCount: removedMaskingRulesCount,
            RelaxedMaskingRulesCount: relaxedMaskingRulesCount
        );
    }

    public async Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reviewedBy);

        var proposal = await _proposalRepository.GetProposalByIdAsync(proposalId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Dbt metadata proposal '{proposalId}' not found.");

        // SEC EX-18: enforce proposal status check – only PendingReview proposals can be approved.
        if (proposal.Status != DbtProposalStatus.PendingReview)
        {
            throw new InvalidOperationException(
                $"Dbt proposal '{proposalId}' cannot be approved because its status is '{proposal.Status}' (expected '{DbtProposalStatus.PendingReview}').");
        }

        // R-EXT-1: every check runs before the status changes, so "Approved" always means "applied".
        // Structured proposals ("KIND:payload", e.g. RLS filters) have no column masking equivalent; they must be implemented
        // as consent row filters or virtual filters and are rejected here instead of being marked Approved.
        if (proposal.SuggestedRuleType.Contains(':', StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"Dbt proposal '{proposalId}' ({proposal.SuggestedRuleType.Split(':')[0]}) cannot be applied automatically. " +
                "Implement it as a consent row filter or a virtual filter and reject the proposal.");
        }

        var tableMeta = await _metadataRepository.GetTableMetadataAsync(proposal.Table, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Dbt proposal '{proposalId}' targets table '{proposal.Table}', which is not in the catalog.");

        var newRule = new MaskingRule
        {
            RuleType = proposal.SuggestedRuleType,
            Replacement = proposal.SuggestedRuleType == "REDACT" ? "[REDACTED]" : null
        };

        // EXT-1: Ratchet enforcement – approve must never weaken existing stronger masking rules
        if (tableMeta.ColumnMaskingRules.TryGetValue(proposal.ColumnName, out var existingRule) &&
            CatalogGovernanceRatchet.IsMaskingRelaxation(existingRule, newRule))
        {
            _logger.LogWarning(
                "Dbt proposal {Id} suggests rule {SuggestedRule} for {Table}.{Column}, but existing masking rule {ExistingRule} is stronger.",
                proposalId, proposal.SuggestedRuleType, proposal.Table, proposal.ColumnName, existingRule.RuleType);
            throw new InvalidOperationException(
                $"Dbt proposal '{proposalId}' would weaken the existing masking rule '{existingRule.RuleType}' of column '{proposal.ColumnName}'; reject the proposal.");
        }

        var updatedRules = new Dictionary<string, MaskingRule>(tableMeta.ColumnMaskingRules, StringComparer.OrdinalIgnoreCase)
        {
            [proposal.ColumnName] = newRule
        };

        await _metadataRepository.UpsertTableMetadataAsync(tableMeta with { ColumnMaskingRules = updatedRules }, ct).ConfigureAwait(false);

        if (_epochRepository != null)
        {
            await _epochRepository.IncrementTableEpochAsync(proposal.Table, ct).ConfigureAwait(false);
        }

        _logger.LogInformation("Applied approved dbt proposal {Id} to table {Table} column {Column} with rule {Rule}.",
            proposalId, proposal.Table, proposal.ColumnName, proposal.SuggestedRuleType);

        return await _proposalRepository.UpdateProposalStatusAsync(proposalId, DbtProposalStatus.Approved, reviewedBy, ct).ConfigureAwait(false);
    }

    public async Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reviewedBy);

        var proposal = await _proposalRepository.GetProposalByIdAsync(proposalId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Dbt metadata proposal '{proposalId}' not found.");

        if (proposal.Status != DbtProposalStatus.PendingReview)
        {
            throw new InvalidOperationException(
                $"Dbt proposal '{proposalId}' cannot be rejected because its status is '{proposal.Status}' (expected '{DbtProposalStatus.PendingReview}').");
        }

        return await _proposalRepository.UpdateProposalStatusAsync(proposalId, DbtProposalStatus.Rejected, reviewedBy, ct).ConfigureAwait(false);
    }

    public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default)
    {
        return _proposalRepository.GetPendingProposalsAsync(table, ct);
    }

    private static TableColumn CloneUpdatedColumn(
        TableColumn source,
        string? description,
        string? longDescription,
        IReadOnlyDictionary<string, string> meta,
        MetricViewColumnRole? role,
        bool discoveryHidden) =>
        new()
        {
            Id = source.Id,
            TableId = source.TableId,
            ColumnName = source.ColumnName,
            DisplayName = source.DisplayName,
            DataType = source.DataType,
            Collation = source.Collation,
            LengthSemantics = source.LengthSemantics,
            WriteProtected = source.WriteProtected,
            DiscoveryHidden = discoveryHidden,
            Role = role,
            Description = description,
            LongDescription = longDescription,
            Texts = source.Texts,
            DocumentationSource = source.DocumentationSource,
            Meta = meta
        };
}
