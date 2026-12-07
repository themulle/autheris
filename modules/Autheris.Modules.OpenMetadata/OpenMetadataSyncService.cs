using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Catalog.OpenMetadata;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Autheris.Application.State;

namespace Autheris.Modules.OpenMetadata;

public sealed partial class OpenMetadataSyncService : IOpenMetadataSyncService, IOpenMetadataWebhookHandler
{
    private readonly IOpenMetadataClient _client;
    private readonly ITableMetadataRepository _metadataRepo;
    private readonly IConsentRepository _consentRepo;
    private readonly IPolicyEpochRepository _epochRepo;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<OpenMetadataSyncService> _logger;
    private readonly IDistributedClusterStateProvider? _clusterState;
    private readonly Autheris.Application.Catalog.ICatalogWriteScopeFactory? _catalogWriteScopes;
    private readonly IClassificationRepository? _classificationRepo;
    private readonly Autheris.Application.Governance.Classification.IColumnClassificationService? _columnClassification;
    private readonly TimeProvider _timeProvider;
    private readonly IMemoryCache? _memoryCache;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// SEC H-19: Marker stored in <see cref="Consent.ConsentRequestId"/> for consents created by this sync (used for reconcile).
    /// </summary>
    internal static readonly Guid OpenMetadataSyncConsentMarker = new("0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19");
    private static readonly Sid SyncActorSid = new("system:openmetadata-sync");
    private static readonly HashSet<string> AllowDataOperations = new(StringComparer.OrdinalIgnoreCase) { "ViewAll", "ViewSampleData" };
    private static readonly HashSet<string> DenyDataOperations = new(StringComparer.OrdinalIgnoreCase) { "All", "ViewAll", "ViewSampleData" };

    private static readonly SemaphoreSlim SyncLock = new(1, 1);
    private static readonly TimeSpan SiblingIndexCacheTtl = TimeSpan.FromSeconds(60);

    private readonly SiblingIndexState _instanceSiblingIndexState = new();

    private sealed class SiblingIndexState
    {
        public object Gate { get; } = new();
        public SiblingDatabaseIndexCache? Cache { get; set; }
        public Task<ConcurrentDictionary<TableIdentifier, HashSet<string>>>? InFlightRefresh { get; set; }
    }

    private sealed record SiblingDatabaseIndexCache(
        string ServiceFilter,
        string DefaultTenantKey,
        string OmDefaultTenantId,
        int TenantMapCount,
        DateTimeOffset ExpiresAtUtc,
        ConcurrentDictionary<TableIdentifier, HashSet<string>> DatabasesByTable);

    public OpenMetadataSyncService(
        IOpenMetadataClient client, ITableMetadataRepository metadataRepo,
        IConsentRepository consentRepo, IPolicyEpochRepository epochRepo,
        IOptions<GatewayOptions> options, ILogger<OpenMetadataSyncService> logger,
        IDistributedClusterStateProvider? clusterState = null,
        Autheris.Application.Catalog.ICatalogWriteScopeFactory? catalogWriteScopeFactory = null,
        IClassificationRepository? classificationRepo = null,
        TimeProvider? timeProvider = null,
        IMemoryCache? memoryCache = null,
        Autheris.Application.Governance.Classification.IColumnClassificationService? columnClassification = null)
    {
        _columnClassification = columnClassification;
        _catalogWriteScopes = catalogWriteScopeFactory;
        _client = client;
        _metadataRepo = metadataRepo;
        _consentRepo = consentRepo;
        _epochRepo = epochRepo;
        _options = options;
        _logger = logger;
        _clusterState = clusterState;
        _classificationRepo = classificationRepo;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _memoryCache = memoryCache;
    }

    private TenantId? DefaultTenant => Autheris.Application.Tenancy.TenantResolver.EffectiveDefaultOf(_options.Value.Tenancy);

    public async Task<OpenMetadataSyncResult> SyncPermissionsAsync(bool dryRun = false, TenantId? restrictToTenant = null, CancellationToken ct = default)
    {
        if (!await SyncLock.WaitAsync(TimeSpan.FromSeconds(5), ct))
        {
            _logger.LogWarning("OpenMetadata sync is already in progress. Skipping concurrent request.");
            return new OpenMetadataSyncResult(0, 0, 0, Array.Empty<TableIdentifier>(), ["Sync already in progress."], false);
        }

        try
        {
            await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "openmetadata-sync");
            var omOptions = _options.Value.OpenMetadata;
            var warnings = new List<string>();
            var affectedTables = new HashSet<TableIdentifier>();

            int syncedTablesCount = 0, syncedMaskingRulesCount = 0;

            _logger.LogInformation("Starting OpenMetadata synchronization. DryRun: {DryRun}", dryRun);

            // 1. Fetch tables
            IReadOnlyList<OpenMetadataTable> omTables;
            try
            {
                var serviceFilter = string.IsNullOrWhiteSpace(omOptions.ServiceFilter) ? null : omOptions.ServiceFilter;
                omTables = await _client.GetTablesAsync(serviceFilter, ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to fetch tables from OpenMetadata.");
                return new OpenMetadataSyncResult(0, 0, 0, Array.Empty<TableIdentifier>(), ["Failed to fetch tables from OpenMetadata."], false);
            }

            // SEC E-09 / EX-06: ServiceFilter per table, database-aware identity (explicit map) and collision rejection.
            var candidates = new List<(OpenMetadataTable Item, OpenMetadataTableIdentity.ResolvedTable Resolved)>();
            foreach (var omTable in omTables)
            {
                if (OpenMetadataTableIdentity.TryResolve(omTable, omOptions, out var resolved, out var reason, DefaultTenant))
                {
                    // SR-L-23: a tenant-restricted sync only touches tables mapped to the caller's tenant (silently, no foreign names reported).
                    if (restrictToTenant.HasValue && resolved.TenantId != restrictToTenant.Value)
                    {
                        continue;
                    }

                    candidates.Add((omTable, resolved));
                }
                else
                {
                    var warning = $"Skipped OpenMetadata table {omTable.FullyQualifiedName}: {reason}.";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }
            }

            if (omOptions.ServiceDatabaseToDomainMap.Count == 0)
            {
                if (!restrictToTenant.HasValue)
                {
                    var serviceFilter = string.IsNullOrWhiteSpace(omOptions.ServiceFilter) ? null : omOptions.ServiceFilter;
                    var now = _timeProvider.GetUtcNow();
                    var state = GetSiblingIndexState(omOptions);
                    var warmed = new SiblingDatabaseIndexCache(
                        serviceFilter ?? string.Empty,
                        DefaultTenant?.Value ?? string.Empty,
                        omOptions.DefaultTenantId ?? string.Empty,
                        omOptions.ServiceDatabaseToTenantMap.Count,
                        now + SiblingIndexCacheTtl,
                        BuildSiblingDatabaseIndex(candidates.Select(c => c.Resolved)));
                    lock (state.Gate)
                    {
                        state.Cache = warmed;
                    }
                }

                candidates = OpenMetadataTableIdentity.RejectDatabaseCollisions(candidates, id =>
                {
                    var warning = $"Rejected OpenMetadata tables mapping to {id}: same service.schema.table in different databases (configure OpenMetadata.ServiceDatabaseToDomainMap).";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                });
            }

            var tableMetadataMap = new Dictionary<TableIdentifier, TableMetadata>();
            var tableTenantMap = new Dictionary<TableIdentifier, TenantId>();
            var pendingUpserts = new List<(string FullyQualifiedName, TableMetadata Metadata)>();
            var classificationTargets = new List<(OpenMetadataTable Source, TableMetadata Target)>();

            foreach (var (omTable, resolved) in candidates)
            {
                try
                {
                    var tableId = resolved.Identifier;
                    var existing = dryRun ? null : await _metadataRepo.GetTableMetadataAsync(tableId, ct);
                    if (IsCrossTenantOverwrite(existing, omTable, resolved, warnings))
                    {
                        continue;
                    }

                    tableTenantMap[tableId] = resolved.TenantId;
                    var (tableMeta, maskingCount) = MapToTableMetadata(omTable, tableId, omOptions, isNewTable: existing == null, existingSourceType: existing?.Table.SourceType, existingSourceName: existing?.Table.SourceName);

                    tableMetadataMap[tableId] = tableMeta;
                    syncedTablesCount++;
                    syncedMaskingRulesCount += maskingCount;
                    affectedTables.Add(tableId);

                    if (!dryRun)
                    {
                        var merged = Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(tableMeta, existing, out var suppressedRelaxations);
                        if (suppressedRelaxations.Count > 0)
                        {
                            var warning = $"Table '{tableId}': suppressed {suppressedRelaxations.Count} required filter column group relaxation(s).";
                            _logger.LogWarning("{Warning}", warning);
                            warnings.Add(warning);
                        }
                        tableMetadataMap[tableId] = merged;
                        pendingUpserts.Add((omTable.FullyQualifiedName, merged));
                        classificationTargets.Add((omTable, merged));
                    }
                }
                catch (Autheris.Domain.Exceptions.TableMetadataUnavailableException)
                {
                    // never upserted as a new table; its stored masking rules stay untouched.
                    var warning = $"Skipped OpenMetadata table {omTable.FullyQualifiedName}: its stored metadata is unavailable (invalid key or index definition).";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }
                catch (Exception ex)
                {
                    var warning = $"Failed to map or upsert table {omTable.FullyQualifiedName}: {ex.Message}";
                    _logger.LogWarning(ex, "{Warning}", warning);
                    warnings.Add(warning);
                }
            }

            await FlushBatchUpsertsAsync(pendingUpserts, warnings, ct).ConfigureAwait(false);
            var skippedByPrecedence = await SyncColumnClassificationsForTablesAsync(classificationTargets, warnings, ct).ConfigureAwait(false);
            // 2. Consents (SEC E-05 / EX-02: fail-safe – a failure while reading OM principals or the persisted sync
            // consents neither creates nor revokes anything in this run and is reported as Success=false).
            bool success = true;
            int syncedConsentsCount = 0;
            try
            {
                var outcome = await ReconcileConsentsAsync(omOptions, tableMetadataMap, tableTenantMap, affectedTables, warnings, dryRun, restrictToTenant, ct);
                syncedConsentsCount = outcome.SyncedConsents;
                success = outcome.Success;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                success = false;
                var warn = $"Failed during policy/role/team synchronization: {ex.Message}";
                _logger.LogError(ex, "OpenMetadata consent synchronization failed; no consent was created or revoked in this run.");
                warnings.Add(warn);
            }

            // 3. Increment policy epochs for affected tables
            if (!dryRun)
            {
                foreach (var table in affectedTables)
                {
                    try
                    {
                        await _epochRepo.IncrementTableEpochAsync(table, ct);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Failed to increment epoch for table {Table}", table);
                    }
                }
            }

            _logger.LogInformation(
                "OpenMetadata synchronization completed. Tables: {Tables}, Consents: {Consents}, MaskingRules: {Masks}, DryRun: {DryRun}, Success: {Success}",
                syncedTablesCount, syncedConsentsCount, syncedMaskingRulesCount, dryRun, success);

            return new OpenMetadataSyncResult(
                syncedTablesCount,
                syncedConsentsCount,
                syncedMaskingRulesCount,
                affectedTables.ToList(),
                warnings,
                success)
            {
                SkippedByPrecedence = skippedByPrecedence
            };
        }
        finally
        {
            SyncLock.Release();
        }
    }

    private readonly record struct ReconcileOutcome(int SyncedConsents, bool Success);

    /// <summary>
    /// SEC E-05 / EX-02 / H-19: Computes the consents the sync would actually hold (after AutoCreateConsents,
    /// RoleToGatewayRoleMap, explicit SID maps and the four-eyes / Art. 9 / sensitivity exclusion), then reconciles them
    /// against ALL active consents carrying <see cref="OpenMetadataSyncConsentMarker"/> (no subject or table filter):
    /// matching consents are refreshed to the short validity window, everything else with the marker is revoked
    /// (deleted roles/users, filtered tables, former auto-grants after AutoCreateConsents was switched off), and missing
    /// ones are created. All reads happen before the first write; an exception in that phase aborts without changes.
    /// </summary>
    private async Task<ReconcileOutcome> ReconcileConsentsAsync(
        OpenMetadataOptions omOptions,
        IReadOnlyDictionary<TableIdentifier, TableMetadata> tableMetadataMap,
        IReadOnlyDictionary<TableIdentifier, TenantId> tableTenantMap,
        HashSet<TableIdentifier> affectedTables,
        List<string> warnings,
        bool dryRun,
        TenantId? restrictToTenant,
        CancellationToken ct)
    {
        // ---- Phase 1: read everything (no writes) ----
        var policies = await _client.GetPoliciesAsync(ct);
        var roles = await _client.GetRolesAsync(ct);
        var teams = await _client.GetTeamsAsync(ct);
        var users = await _client.GetUsersAsync(ct);

        var policyById = new Dictionary<Guid, OpenMetadataPolicy>();
        var policyByName = new Dictionary<string, OpenMetadataPolicy>(StringComparer.OrdinalIgnoreCase);
        var ambiguousPolicyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var policy in policies)
        {
            policyById.TryAdd(policy.Id, policy);
            if (string.IsNullOrEmpty(policy.Name) || ambiguousPolicyNames.Contains(policy.Name))
            {
                continue;
            }

            if (!policyByName.TryAdd(policy.Name, policy))
            {
                // Names differing only in case are ambiguous – resolve such references by id only.
                policyByName.Remove(policy.Name);
                ambiguousPolicyNames.Add(policy.Name);
            }
        }

        var teamIndex = TeamSidIndex.Build(omOptions.TeamToGroupSidMap, _logger);
        var userIndex = UserSidIndex.Build(omOptions.UserToUserSidMap, users, _logger);

        // SEC H-19: consents are only derived from unconditional rules with explicit data-read operations,
        // rules on resource "all" no longer apply to every table.
        var desired = new Dictionary<SyncConsentKey, Consent>();
        var validFrom = DateTimeOffset.UtcNow.AddMinutes(-5);
        // Allow: short validity (fail-closed when the sync stops). Deny only tightens access, so it keeps a long validity
        // (a failing sync must not let a deny expire); it is removed by the reconcile once OM no longer defines it.
        var validTo = DateTimeOffset.UtcNow.Add(SyncConsentValidity(omOptions));
        var denyValidTo = DateTimeOffset.UtcNow.Add(DenyConsentValidity);

        void AddForPolicies(IEnumerable<OpenMetadataPolicy> sourcePolicies, Func<TableMetadata, TenantId, ConsentEffect, Consent?> factory)
        {
            foreach (var policy in sourcePolicies.Where(p => p.Enabled).DistinctBy(p => p.Id))
            {
                foreach (var rule in policy.Rules)
                {
                    if (!TryGetDataAccessEffect(rule, policy.Name, out var effect))
                    {
                        continue;
                    }

                    foreach (var (tableIdent, tableMeta) in tableMetadataMap)
                    {
                        if (IsRuleApplicableToTable(rule, tableIdent))
                        {
                            if (!tableTenantMap.TryGetValue(tableIdent, out var tenantId))
                            {
                                continue; // DT-A-9: no tenant without a mapping or a default tenant; the table was skipped at resolution
                            }

                            var consent = factory(tableMeta, tenantId, effect);
                            if (consent is not null) desired.TryAdd(SyncConsentKey.From(consent), consent);
                        }
                    }
                }
            }
        }

        // 2a. Role policies: a role is not a grantee. Such an entry is skipped and counted in the run summary; it is never mapped
        // to a group or user and never written (a user reaches the policies of its roles only through the explicit user mapping in 2c).
        var skippedRolePolicies = roles.Count(role =>
            omOptions.RoleToGatewayRoleMap.TryGetValue(role.Name, out var mapped) && !string.IsNullOrWhiteSpace(mapped) &&
            ResolvePolicies(role.Policies, policyById, policyByName).Count > 0);
        if (skippedRolePolicies > 0)
        {
            var warning = $"Skipped {skippedRolePolicies} OpenMetadata role policy entries: role grantees are not supported; map the access to a team or a user.";
            _logger.LogWarning("{Warning}", warning);
            warnings.Add(warning);
        }

        // 2b. Team policies (SEC E-07: grantee taken directly from the resolved explicit mapping)
        foreach (var team in teams)
        {
            if (!teamIndex.TryResolve(team, out var teamSid))
            {
                continue;
            }

            AddForPolicies(ResolvePolicies(team.Policies, policyById, policyByName),
                (meta, tenantId, effect) => CreateConsentForSid(GranteeType.Group, teamSid, meta, tenantId, effect, validFrom, effect == ConsentEffect.Deny ? denyValidTo : validTo));
        }

        // 2c. User policies (EX-01 / E-07: resolved only via stable id or normalized, unambiguous email, never by name)
        foreach (var user in users)
        {
            if (!userIndex.TryResolve(user, out var userSid))
            {
                continue;
            }

            var userPolicies = new List<OpenMetadataPolicy>();
            foreach (var roleRef in user.Roles)
            {
                var matchedRole = roles.FirstOrDefault(r =>
                    (roleRef.Id.HasValue && r.Id == roleRef.Id.Value) ||
                    string.Equals(r.Name, roleRef.Name, StringComparison.OrdinalIgnoreCase));
                if (matchedRole != null)
                {
                    if (!omOptions.RoleToGatewayRoleMap.TryGetValue(matchedRole.Name, out var gatewayRole) ||
                        string.IsNullOrWhiteSpace(gatewayRole))
                    {
                        _logger.LogDebug("OpenMetadata role '{Role}' for user '{User}' is not mapped in RoleToGatewayRoleMap allowlist. Skipping user consent generation.", matchedRole.Name, user.Name);
                        continue;
                    }

                    userPolicies.AddRange(ResolvePolicies(matchedRole.Policies, policyById, policyByName));
                }
            }

            AddForPolicies(userPolicies,
                (meta, tenantId, effect) => CreateConsentForSid(GranteeType.User, userSid, meta, tenantId, effect, validFrom, effect == ConsentEffect.Deny ? denyValidTo : validTo));
        }

        // Filter: what would actually be held by the sync.
        int syncedConsentsCount = 0;
        var effective = new Dictionary<SyncConsentKey, Consent>();
        foreach (var (key, consent) in desired)
        {
            try
            {
                consent.Validate();
            }
            catch (InvalidOperationException ex)
            {
                var warn = $"Invalid OpenMetadata-derived consent for {consent.TableIdentifier}: {ex.Message}";
                _logger.LogWarning("{Warning}", warn);
                warnings.Add(warn);
                continue;
            }

            syncedConsentsCount++;

            if (consent.Effect == ConsentEffect.Allow && !omOptions.AutoCreateConsents)
            {
                // SEC H-19: no automatic data grants from metadata policies – proposal only (requires four-eyes approval in the gateway).
                _logger.LogInformation(
                    "OpenMetadata consent proposal (not created, AutoCreateConsents=false): {Effect} {GranteeType} '{Grantee}' on {Table}.",
                    consent.Effect, consent.GranteeType, key.Grantee, consent.TableIdentifier);
                continue;
            }

            // EX-01 / E-06 / SG-12: four-eyes, Art. 9, HIGH/RESTRICTED, inactive tables or tables with sensitive columns are never auto-granted.
            if (consent.Effect == ConsentEffect.Allow &&
                (!tableMetadataMap.TryGetValue(consent.TableIdentifier, out var targetTableMeta) || !targetTableMeta.Table.IsActive || IsExcludedFromAutoGrant(targetTableMeta)))
            {
                _logger.LogWarning(
                    "OpenMetadata sync skipped automatic allow consent for sensitive or inactive table '{Table}' ({GranteeType} '{Grantee}'): table is inactive or requires four-eyes approval (Article 9 / HIGH / RESTRICTED / sensitive columns).",
                    consent.TableIdentifier, consent.GranteeType, key.Grantee);
                continue;
            }

            effective[key] = consent;
        }

        if (dryRun)
        {
            return new ReconcileOutcome(syncedConsentsCount, true);
        }

        var existingSyncConsents = await _consentRepo.GetActiveConsentsByConsentRequestIdAsync(OpenMetadataSyncConsentMarker, DateTimeOffset.UtcNow, ct)
                                   ?? Array.Empty<Consent>();

        var managedTenants = new HashSet<TenantId>();
        foreach (var tid in tableTenantMap.Values)
        {
            managedTenants.Add(tid);
        }
        if (!string.IsNullOrWhiteSpace(omOptions.DefaultTenantId))
        {
            managedTenants.Add(new TenantId(omOptions.DefaultTenantId.Trim()));
        }
        if (DefaultTenant is { } configuredDefault)
        {
            managedTenants.Add(configuredDefault);
        }
        foreach (var (_, tStr) in omOptions.ServiceDatabaseToTenantMap)
        {
            if (!string.IsNullOrWhiteSpace(tStr))
            {
                managedTenants.Add(new TenantId(tStr.Trim()));
            }
        }

        if (restrictToTenant.HasValue)
        {
            // SR-L-23: a tenant-restricted run reconciles only that tenant's sync consents.
            managedTenants.Clear();
            managedTenants.Add(restrictToTenant.Value);
        }

        // ---- Phase 2: apply ----
        bool success = true;
        var kept = new HashSet<SyncConsentKey>();

        foreach (var existing in existingSyncConsents)
        {
            if (existing.ConsentRequestId != OpenMetadataSyncConsentMarker)
            {
                continue;
            }

            // EX-03: Scope reconcile to managed tenants. Consents belonging to other tenants are untouched.
            if (!managedTenants.Contains(existing.TenantId))
            {
                continue;
            }

            var key = SyncConsentKey.From(existing);
            if (effective.ContainsKey(key) && kept.Add(key))
            {
                try
                {
                    if (existing.Effect == ConsentEffect.Allow)
                    {
                        // Short validity, refreshed on every successful run (a failing sync closes access instead of keeping it open).
                        await RefreshSyncConsentAsync(existing, validTo, effective[key], affectedTables, ct);
                    }
                    else if (existing.ValidTo < DateTimeOffset.UtcNow.Add(DenyRefreshThreshold))
                    {
                        await RefreshSyncConsentAsync(existing, denyValidTo, effective[key], affectedTables, ct);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    success = false;
                    var warn = $"Failed to refresh OpenMetadata-synced consent {existing.Id}: {ex.Message}";
                    _logger.LogWarning(ex, "{Warning}", warn);
                    warnings.Add(warn);
                }

                continue;
            }

            try
            {
                // SEC E-05: system revocation bound to the sync marker (the sync actor is no data owner of the table).
                var revoked = await _consentRepo.RevokeSystemConsentAsync(
                    existing.Id,
                    OpenMetadataSyncConsentMarker,
                    SyncActorSid,
                    "OpenMetadata sync no longer grants this access (source rule removed, grantee/table unmapped, auto-grant disabled or excluded).",
                    ct);
                if (revoked)
                {
                    affectedTables.Add(existing.TableIdentifier);
                    _logger.LogInformation("Revoked stale OpenMetadata-synced consent {ConsentId} on {Table}.", existing.Id, existing.TableIdentifier);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                success = false;
                var warn = $"Failed to revoke stale consent {existing.Id}: {ex.Message}";
                _logger.LogWarning(ex, "{Warning}", warn);
                warnings.Add(warn);
            }
        }

        foreach (var (key, consent) in effective)
        {
            if (kept.Contains(key))
            {
                continue;
            }

            try
            {
                await _consentRepo.CreateConsentAsync(consent, ct);
                affectedTables.Add(consent.TableIdentifier);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                success = false;
                var warn = $"Failed to create consent for {consent.TableIdentifier}: {ex.Message}";
                _logger.LogWarning(ex, "{Warning}", warn);
                warnings.Add(warn);
            }
        }

        return new ReconcileOutcome(syncedConsentsCount, success);
    }

    /// <summary>
    /// Refreshes an OpenMetadata-synced consent via an audited fail-closed revoke followed by a new consent (same marker,
    /// principal and tenant). A failing create leaves the old consent revoked (fail closed); the next run recreates it.
    /// </summary>
    private async Task RefreshSyncConsentAsync(
        Consent existing, DateTimeOffset newValidTo, Consent replacement, HashSet<TableIdentifier> affectedTables, CancellationToken ct)
    {
        var revoked = await _consentRepo.RevokeSystemConsentAsync(
            existing.Id,
            OpenMetadataSyncConsentMarker,
            SyncActorSid,
            newValidTo > existing.ValidTo
                ? "OpenMetadata sync refreshes this consent to the extended window (revoked and recreated)."
                : "OpenMetadata sync shortens this consent to the refresh window (revoked and recreated).",
            ct);
        if (!revoked)
        {
            // already revoked (concurrently); do not resurrect the consent.
            _logger.LogWarning("OpenMetadata-synced consent {ConsentId} was already revoked; not recreating it.", existing.Id);
            return;
        }

        affectedTables.Add(existing.TableIdentifier);
        await _consentRepo.CreateConsentAsync(replacement, ct);
        affectedTables.Add(replacement.TableIdentifier);
    }

    /// <summary>SEC E-05 / EX-02: sync consents are valid for two sync intervals and refreshed on every successful run.</summary>
    internal static TimeSpan SyncConsentValidity(OpenMetadataOptions omOptions) =>
        TimeSpan.FromMinutes(2 * Math.Max(1, omOptions.SyncIntervalMinutes));

    private static readonly TimeSpan DenyConsentValidity = TimeSpan.FromDays(365);
    private static readonly TimeSpan DenyRefreshThreshold = TimeSpan.FromDays(30);

    /// <summary>
    /// SEC E-06: Allow consents are never created automatically for tables that contain sensitive / masked columns.
    /// </summary>
    internal static bool IsExcludedFromAutoGrant(TableMetadata metadata)
    {
        return ClassificationMetadata.IsTableSensitive(metadata);
    }

    public async Task<OpenMetadataWebhookOutcome> HandleVerifiedAsync(string payload, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(payload) || payload.Length > 2 * 1024 * 1024 || Encoding.UTF8.GetByteCount(payload) > 2 * 1024 * 1024)
        {
            _logger.LogWarning("Rejecting OpenMetadata webhook: empty payload or payload exceeds maximum allowed size (2 MB).");
            return OpenMetadataWebhookOutcome.Rejected;
        }

        var omOptions = _options.Value.OpenMetadata;

        OpenMetadataWebhookEvent? webhookEvent;
        try
        {
            webhookEvent = JsonSerializer.Deserialize<OpenMetadataWebhookEvent>(payload, JsonOptions);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to deserialize OpenMetadata webhook payload.");
            return OpenMetadataWebhookOutcome.Rejected;
        }

        if (webhookEvent == null)
        {
            _logger.LogWarning("OpenMetadata webhook event payload is null.");
            return OpenMetadataWebhookOutcome.Rejected;
        }

        bool ignoreTimestampTolerance = _options.Value.IsWebhookTimestampToleranceIgnored;
        if (!ignoreTimestampTolerance)
        {
            // Enforce mandatory Id and Timestamp to prevent replay attacks (fail-closed)
            if (!webhookEvent.Id.HasValue || !webhookEvent.Timestamp.HasValue)
            {
                _logger.LogWarning("Rejecting OpenMetadata webhook: mandatory event 'Id' or 'Timestamp' is missing (fail-closed replay defense).");
                return OpenMetadataWebhookOutcome.Rejected;
            }

            // Validate timestamp to prevent replay attacks (tolerance: 5 minutes)
            var eventTime = webhookEvent.Timestamp.Value > 10_000_000_000L
                ? DateTimeOffset.FromUnixTimeMilliseconds(webhookEvent.Timestamp.Value)
                : DateTimeOffset.FromUnixTimeSeconds(webhookEvent.Timestamp.Value);

            var skew = Math.Abs((_timeProvider.GetUtcNow() - eventTime).TotalMinutes);
            if (skew > 5)
            {
                _logger.LogWarning("Rejecting OpenMetadata webhook: event timestamp is skewed or outside acceptable replay window ({Skew:F1} minutes).", skew);
                return OpenMetadataWebhookOutcome.Rejected;
            }
        }

        // Event ID deduplication and replay prevention via the shared cluster store only (fail-closed when unavailable).
        if (webhookEvent.Id.HasValue)
        {
            if (_clusterState is null)
            {
                _logger.LogWarning("OpenMetadata webhook replay store is not configured; rejecting webhook as unavailable.");
                return OpenMetadataWebhookOutcome.Unavailable;
            }

            long? count;
            try
            {
                count = await _clusterState.IncrementAsync($"om:dedup:{webhookEvent.Id.Value}", 1, TimeSpan.FromMinutes(15), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "OpenMetadata webhook replay store is unavailable.");
                return OpenMetadataWebhookOutcome.Unavailable;
            }

            if (count is null)
            {
                _logger.LogWarning("OpenMetadata webhook replay store returned null; rejecting webhook as unavailable.");
                return OpenMetadataWebhookOutcome.Unavailable;
            }

            if (count > 1)
            {
                _logger.LogWarning("Rejecting cluster OpenMetadata webhook: event {EventId} has already been processed (replay detected).", webhookEvent.Id.Value);
                return OpenMetadataWebhookOutcome.Rejected;
            }
        }

        // EXT-12: the registration is released when processing fails, so the provider's retry is not dropped as a duplicate.
        try
        {
            var processed = await ProcessWebhookEventCoreAsync(webhookEvent, omOptions, ct).ConfigureAwait(false);
            if (!processed)
            {
                await ReleaseWebhookEventAsync(webhookEvent.Id).ConfigureAwait(false);
                return OpenMetadataWebhookOutcome.Rejected;
            }

            return OpenMetadataWebhookOutcome.Processed;
        }
        catch
        {
            await ReleaseWebhookEventAsync(webhookEvent.Id).ConfigureAwait(false);
            throw;
        }
    }

    private async Task ReleaseWebhookEventAsync(Guid? eventId)
    {
        if (!eventId.HasValue || _clusterState is null)
        {
            return;
        }

        try
        {
            await _clusterState.RemoveAsync($"om:dedup:{eventId.Value}", CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "OpenMetadata webhook deduplication: failed to release the event registration in the cluster state.");
        }
    }

    private async Task<bool> IsAmbiguousAcrossDatabasesAsync(
        OpenMetadataTable eventTable,
        OpenMetadataTableIdentity.ResolvedTable resolved,
        OpenMetadataOptions omOptions,
        CancellationToken ct)
    {
        var index = await GetOrBuildSiblingIndexAsync(omOptions, ct).ConfigureAwait(false);
        var eventDb = resolved.Database ?? string.Empty;
        var databases = index.GetOrAdd(resolved.Identifier, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        lock (databases)
        {
            if (databases.Count > 1)
            {
                return true;
            }

            if (databases.Count == 1 && !databases.Contains(eventDb))
            {
                databases.Add(eventDb);
                return true;
            }

            databases.Add(eventDb);
            return false;
        }
    }

    private SiblingIndexState GetSiblingIndexState(OpenMetadataOptions omOptions)
    {
        if (_memoryCache is null)
        {
            return _instanceSiblingIndexState;
        }

        var key = ("om:sibling-index", omOptions.ServerUrl ?? string.Empty, omOptions.ServiceFilter ?? string.Empty);
        return _memoryCache.GetOrCreate(key, static entry =>
        {
            entry.SlidingExpiration = TimeSpan.FromMinutes(10);
            entry.Size = 1;
            return new SiblingIndexState();
        })!;
    }

    private async Task<ConcurrentDictionary<TableIdentifier, HashSet<string>>> GetOrBuildSiblingIndexAsync(
        OpenMetadataOptions omOptions,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var serviceFilter = string.IsNullOrWhiteSpace(omOptions.ServiceFilter) ? null : omOptions.ServiceFilter;
        var filterKey = serviceFilter ?? string.Empty;
        var defaultTenantKey = DefaultTenant?.Value ?? string.Empty;
        var state = GetSiblingIndexState(omOptions);

        Task<ConcurrentDictionary<TableIdentifier, HashSet<string>>> refreshTask;
        lock (state.Gate)
        {
            var now = _timeProvider.GetUtcNow();
            if (IsSiblingCacheValid(state.Cache, filterKey, defaultTenantKey, omOptions, now))
            {
                return state.Cache!.DatabasesByTable;
            }

            if (state.InFlightRefresh is { IsCompleted: false } existing)
            {
                refreshTask = existing;
            }
            else
            {
                refreshTask = RefreshSiblingIndexAsync(state, serviceFilter, filterKey, defaultTenantKey, omOptions, ct);
                state.InFlightRefresh = refreshTask;
            }
        }

        return await refreshTask.WaitAsync(ct).ConfigureAwait(false);
    }

    private async Task<ConcurrentDictionary<TableIdentifier, HashSet<string>>> RefreshSiblingIndexAsync(
        SiblingIndexState state,
        string? serviceFilter,
        string filterKey,
        string defaultTenantKey,
        OpenMetadataOptions omOptions,
        CancellationToken ct)
    {
        try
        {
            var siblings = await _client.GetTablesAsync(serviceFilter, ct).ConfigureAwait(false);
            var resolved = new List<OpenMetadataTableIdentity.ResolvedTable>();
            foreach (var sibling in siblings)
            {
                if (OpenMetadataTableIdentity.TryResolve(sibling, omOptions, out var siblingResolved, out _, DefaultTenant))
                {
                    resolved.Add(siblingResolved);
                }
            }

            var index = BuildSiblingDatabaseIndex(resolved);
            var now = _timeProvider.GetUtcNow();
            var entry = new SiblingDatabaseIndexCache(
                filterKey,
                defaultTenantKey,
                omOptions.DefaultTenantId ?? string.Empty,
                omOptions.ServiceDatabaseToTenantMap.Count,
                now + SiblingIndexCacheTtl,
                index);

            lock (state.Gate)
            {
                state.Cache = entry;
            }

            return index;
        }
        finally
        {
            lock (state.Gate)
            {
                state.InFlightRefresh = null;
            }
        }
    }

    private static bool IsSiblingCacheValid(
        SiblingDatabaseIndexCache? cached,
        string filterKey,
        string defaultTenantKey,
        OpenMetadataOptions omOptions,
        DateTimeOffset now) =>
        cached is not null
        && now < cached.ExpiresAtUtc
        && cached.TenantMapCount == omOptions.ServiceDatabaseToTenantMap.Count
        && string.Equals(cached.ServiceFilter, filterKey, StringComparison.Ordinal)
        && string.Equals(cached.DefaultTenantKey, defaultTenantKey, StringComparison.Ordinal)
        && string.Equals(cached.OmDefaultTenantId, omOptions.DefaultTenantId ?? string.Empty, StringComparison.Ordinal);

    private static ConcurrentDictionary<TableIdentifier, HashSet<string>> BuildSiblingDatabaseIndex(
        IEnumerable<OpenMetadataTableIdentity.ResolvedTable> tables)
    {
        var index = new ConcurrentDictionary<TableIdentifier, HashSet<string>>();
        foreach (var resolved in tables)
        {
            var set = index.GetOrAdd(resolved.Identifier, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            set.Add(resolved.Database ?? string.Empty);
        }

        return index;
    }

    private async Task<bool> ProcessWebhookEventCoreAsync(OpenMetadataWebhookEvent webhookEvent, OpenMetadataOptions omOptions, CancellationToken ct)
    {
        _logger.LogInformation(
            "Processing OpenMetadata webhook event: Type={Type}, EntityType={Entity}, FQN={Fqn}",
            webhookEvent.EventType, webhookEvent.EntityType, webhookEvent.EntityFullyQualifiedName);

        if (string.Equals(webhookEvent.EntityType, "table", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(webhookEvent.EntityFullyQualifiedName))
        {
            var omTable = await _client.GetTableByFqnAsync(webhookEvent.EntityFullyQualifiedName, ct);
            if (omTable != null)
            {
                // SEC E-09 / EX-06: the webhook path applies the same ServiceFilter / domain mapping as the full sync.
                if (!OpenMetadataTableIdentity.TryResolve(omTable, omOptions, out var resolved, out var reason, DefaultTenant))
                {
                    _logger.LogWarning("Ignoring OpenMetadata webhook table event for {Fqn}: {Reason}.", omTable.FullyQualifiedName, reason);
                    return true;
                }

                var tableId = resolved.Identifier;

                // EXT-16: the full sync's database-collision rule applies to the webhook path as well. Without an explicit
                // ServiceDatabaseToDomainMap, a sibling table of another database with the same service.schema.table is ambiguous
                // and must not be merged into the shared catalog entry. If the siblings cannot be listed, nothing is written (retry).
                if (omOptions.ServiceDatabaseToDomainMap.Count == 0 && await IsAmbiguousAcrossDatabasesAsync(omTable, resolved, omOptions, ct).ConfigureAwait(false))
                {
                    _logger.LogWarning(
                        "Ignoring OpenMetadata webhook table event for {Fqn}: {Identifier} is ambiguous across databases (configure OpenMetadata.ServiceDatabaseToDomainMap).",
                        omTable.FullyQualifiedName, tableId);
                    return true;
                }

                // SEC M-32: webhook-triggered updates use the same tighten-only merge.
                TableMetadata? existing;
                try
                {
                    existing = await _metadataRepo.GetTableMetadataAsync(tableId, ct);
                }
                catch (Autheris.Domain.Exceptions.TableMetadataUnavailableException)
                {
                    // the webhook never upserts an unavailable table as a new one.
                    _logger.LogWarning("Ignoring OpenMetadata webhook table event for {Fqn}: the stored table metadata is unavailable.", omTable.FullyQualifiedName);
                    return false;
                }

                if (IsCrossTenantOverwrite(existing, omTable, resolved))
                {
                    return false;
                }

                var (tableMeta, _) = MapToTableMetadata(omTable, tableId, omOptions, isNewTable: existing == null, existingSourceType: existing?.Table.SourceType, existingSourceName: existing?.Table.SourceName);
                var merged = Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(tableMeta, existing, out var suppressedRelaxations);
                if (suppressedRelaxations.Count > 0)
                {
                    _logger.LogWarning("OpenMetadata webhook for {Table}: suppressed {Count} required filter column group relaxation(s).", tableId, suppressedRelaxations.Count);
                }
                await _metadataRepo.UpsertTableMetadataAsync(merged, ct);
                await SyncColumnClassificationsForTablesAsync([(omTable, merged)], [], ct).ConfigureAwait(false);
                await _epochRepo.IncrementTableEpochAsync(tableId, ct);
                return true;
            }
        }
        else if (string.Equals(webhookEvent.EntityType, "policy", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(webhookEvent.EntityType, "role", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(webhookEvent.EntityType, "team", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(webhookEvent.EntityType, "user", StringComparison.OrdinalIgnoreCase))
        {
            var result = await SyncPermissionsAsync(dryRun: false, ct: ct);
            return result.Success;
        }

        return true;
    }

    private bool IsCrossTenantOverwrite(
        TableMetadata? existing,
        OpenMetadataTable omTable,
        OpenMetadataTableIdentity.ResolvedTable resolved,
        ICollection<string>? warnings = null)
    {
        if (existing != null &&
            !string.IsNullOrEmpty(existing.OwnerTenantId) &&
            !string.Equals(existing.OwnerTenantId, resolved.TenantId.Value, StringComparison.Ordinal))
        {
            var warning = $"Skipped OpenMetadata table {omTable.FullyQualifiedName}: existing table '{resolved.Identifier}' is owned by tenant '{existing.OwnerTenantId}', but sync resolved tenant '{resolved.TenantId}'. Cross-tenant overwrite prevented.";
            _logger.LogWarning("{Warning}", warning);
            warnings?.Add(warning);
            return true;
        }

        return false;
    }

    private static List<OpenMetadataPolicy> ResolvePolicies(
        IEnumerable<OpenMetadataEntityReference> policyRefs,
        IReadOnlyDictionary<Guid, OpenMetadataPolicy> byId,
        IReadOnlyDictionary<string, OpenMetadataPolicy> byName)
    {
        var resolved = new List<OpenMetadataPolicy>();
        foreach (var pRef in policyRefs)
        {
            if (pRef.Id.HasValue && byId.TryGetValue(pRef.Id.Value, out var policyById))
                resolved.Add(policyById);
            else if (!string.IsNullOrEmpty(pRef.Name) && byName.TryGetValue(pRef.Name, out var policyByName))
                resolved.Add(policyByName);
        }
        return resolved;
    }

    private static bool IsRuleApplicableToTable(OpenMetadataRule rule, TableIdentifier table)
    {
        // SEC H-19: resource "all" is no longer treated as "every table"; only the explicit entity type "table"
        // or explicitly named tables apply.
        if (rule.Resources.Any(r => string.Equals(r, "table", StringComparison.OrdinalIgnoreCase)))
            return true;

        return rule.Resources.Any(r =>
            string.Equals(r, table.TableName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(r, $"{table.Schema}.{table.TableName}", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(r, $"{table.Domain}.{table.Schema}.{table.TableName}", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// SEC H-19: Only unconditional rules with explicit data-read operations produce consents.
    /// Allow: ViewAll / ViewSampleData. Deny (tightening only): additionally "All".
    /// </summary>
    private bool TryGetDataAccessEffect(OpenMetadataRule rule, string policyName, out ConsentEffect effect)
    {
        var isDeny = string.Equals(rule.Effect, "deny", StringComparison.OrdinalIgnoreCase);
        effect = isDeny ? ConsentEffect.Deny : ConsentEffect.Allow;

        if (!isDeny && !string.Equals(rule.Effect, "allow", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(rule.Condition))
        {
            _logger.LogWarning("Ignoring OpenMetadata rule '{Rule}' in policy '{Policy}': conditional rules are not mapped to gateway consents.", rule.Name, policyName);
            return false;
        }

        var allowedOperations = isDeny ? DenyDataOperations : AllowDataOperations;
        if (!rule.Operations.Any(op => allowedOperations.Contains(op)))
        {
            _logger.LogDebug("Ignoring OpenMetadata rule '{Rule}' in policy '{Policy}': no data-read operation.", rule.Name, policyName);
            return false;
        }

        return true;
    }

    internal readonly record struct SyncConsentKey(TenantId TenantId, TableIdentifier Table, GranteeType GranteeType, Sid Grantee, ConsentEffect Effect)
    {
        public static SyncConsentKey From(Consent consent)
        {
            return new SyncConsentKey(consent.TenantId, consent.TableIdentifier, consent.GranteeType, consent.GranteeSid ?? default, consent.Effect);
        }
    }

    private static Consent CreateConsentForSid(GranteeType granteeType, Sid sid, TableMetadata table, TenantId tenantId, ConsentEffect effect, DateTimeOffset validFrom, DateTimeOffset validTo)
    {
        return new Consent
        {
            Id = Guid.NewGuid(),
            TableId = table.Table.Id,
            TableIdentifier = table.Identifier,
            TenantId = tenantId,
            ConsentRequestId = OpenMetadataSyncConsentMarker,
            GranteeType = granteeType,
            GranteeSid = sid,
            Effect = effect,
            ValidFrom = validFrom,
            ValidTo = validTo
        };
    }
}
