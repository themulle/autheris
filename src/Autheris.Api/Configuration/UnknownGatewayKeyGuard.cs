using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;

namespace Autheris.Api.Configuration;

/// <summary>
/// a key under the<c>Gateway</c> root that no options type declares is a typo or a removed option, and the binder would
/// silently ignore it, leaving the intended control at its default. This guard fails startup instead, in every environment, with no bypass.
/// It runs right after <see cref="DevConfiguration"/> (preset keys are injected there) and after <see cref="LegacySwitchGuard"/> and
/// <see cref="SerilogSectionGuard"/>, whose specific messages win. The error names keys only, never values, sorted, at most
/// <see cref="MaxListedKeys"/> of them (a mistyped key can itself be a secret, so each name is sanitised and truncated).
/// </summary>
public static class UnknownGatewayKeyGuard
{
    public const int MaxListedKeys = 20;
    public const int MaxKeyLength = 128;

    private const string RemovedProcedureHotReloadKey = GatewayConfigurationSchema.Root + ":SqlEndpoints:Procedures:EnableHotReload";

    private static readonly (string Key, string Message)[] RemovedProcedureDeclaredKeys =
    [
        (GatewayConfigurationSchema.Root + ":SqlEndpoints:Procedures:AllowDeclaredValidation", "SqlEndpoints:Procedures:AllowDeclaredValidation (removed; declared-only procedure validation is always active)"),
        (GatewayConfigurationSchema.Root + ":Procedures:AllowDeclaredValidation", "Procedures:AllowDeclaredValidation (removed; declared-only procedure validation is always active)"),
        (GatewayConfigurationSchema.Root + ":Rest:AllowDeclaredValidation", "Rest:AllowDeclaredValidation (removed; declared-only procedure validation is always active)")
    ];

    private static readonly (string Key, string Message)[] RemovedFlagKeys =
    [
        (GatewayConfigurationSchema.Root + ":CatalogSearch:Enabled", "CatalogSearch:Enabled (removed; catalog search validation and warm-up are always active, tune CatalogSearch:WarmupOnStartup instead)"),
        (GatewayConfigurationSchema.Root + ":Extensibility:Enabled", "Extensibility:Enabled (removed; the extensibility pipeline is always active)"),
        (GatewayConfigurationSchema.Root + ":Governance:QueryAnalysis:Enabled", "Governance:QueryAnalysis:Enabled (removed; the static query analysis endpoint is always mapped)"),
        (GatewayConfigurationSchema.Root + ":Webhooks:Enabled", "Webhooks:Enabled (removed; webhook delivery and dispatch are always active)"),
        ("Analytics:Aggregation:Enabled", "Analytics:Aggregation:Enabled (removed; governed aggregation is always active)"),
        (GatewayConfigurationSchema.Root + ":Analytics:Aggregation:Enabled", "Analytics:Aggregation:Enabled (removed; governed aggregation is always active)"),
        (GatewayConfigurationSchema.Root + ":AsyncJobs:Enabled", "AsyncJobs:Enabled (removed; asynchronous query jobs are always active)"),
        (GatewayConfigurationSchema.Root + ":GraphQL:Aggregation:Enabled", "GraphQL:Aggregation:Enabled (removed; typed GraphQL aggregation is always active)"),
        (GatewayConfigurationSchema.Root + ":GraphQL:Metrics:Enabled", "GraphQL:Metrics:Enabled (removed; GraphQL queryMetrics field is always active)"),
        (GatewayConfigurationSchema.Root + ":IncrementalDelivery:Enabled", "IncrementalDelivery:Enabled (removed; GraphQL incremental delivery is always active)"),
        (GatewayConfigurationSchema.Root + ":GoldenQueries:Enabled", "GoldenQueries:Enabled (removed; golden query catalog is always active)"),
        (GatewayConfigurationSchema.Root + ":WebSql:Paging:Enabled", "WebSql:Paging:Enabled (removed; WebSQL paging is always active)"),
        (GatewayConfigurationSchema.Root + ":WebSql:Cost:Enabled", "WebSql:Cost:Enabled (removed; WebSQL cost estimation is always active)"),
        (GatewayConfigurationSchema.Root + ":WebSql:CrossSource:DynamicKeySet:Enabled", "WebSql:CrossSource:DynamicKeySet:Enabled (removed; dynamic key-set planning is always active)"),
        (GatewayConfigurationSchema.Root + ":WebSql:CrossSource:PredicatePushdown:Enabled", "WebSql:CrossSource:PredicatePushdown:Enabled (removed; predicate pushdown is always active)"),
        (GatewayConfigurationSchema.Root + ":Arrow:Enabled", "Arrow:Enabled (removed; Arrow IPC export is always active)"),
        (GatewayConfigurationSchema.Root + ":ParquetEgress:Enabled", "ParquetEgress:Enabled (removed; Parquet egress is always active)"),
        (GatewayConfigurationSchema.Root + ":ResourceGroups:Enabled", "ResourceGroups:Enabled (removed; resource groups are always active)"),
        (GatewayConfigurationSchema.Root + ":Dbt:ImportDataOwners", "Dbt:ImportDataOwners (removed; per-table data owners no longer exist, Data Governance assigns owner groups to containers)")
    ];

    private static readonly (string Key, string Message)[] RemovedEventBusKeys =
    [
        (GatewayConfigurationSchema.Root + ":Events:DeliveryMode", "Gateway:Events:DeliveryMode (removed; moved to Gateway:EventBus:DeliveryMode)"),
        (GatewayConfigurationSchema.Root + ":Events:SubscriberQueueCapacity", "Gateway:Events:SubscriberQueueCapacity (removed; moved to Gateway:EventBus:SubscriberQueueCapacity)"),
        (GatewayConfigurationSchema.Root + ":Catalog:OpenLineageEndpoint", "Gateway:Catalog:OpenLineageEndpoint (removed; moved to Gateway:Lineage:OpenLineageEndpoint, provided by the lineage module)"),
        (GatewayConfigurationSchema.Root + ":Catalog:OpenLineageApiKey", "Gateway:Catalog:OpenLineageApiKey (removed; moved to Gateway:Lineage:OpenLineageApiKey, provided by the lineage module)")
    ];

    // Whole sections that moved into a module: every key under the old section fails startup and names the new path.
    private static readonly (string Prefix, string Message)[] RemovedModuleSections =
    [
        (GatewayConfigurationSchema.Root + ":CdcWebhooks", "Gateway:CdcWebhooks (removed; moved to Gateway:Events:CdcWebhooks, provided by the events module)"),
        (GatewayConfigurationSchema.Root + ":Catalog:OpenLineage", "Gateway:Catalog:OpenLineage (removed; moved to Gateway:Lineage, provided by the lineage module)"),
        (GatewayConfigurationSchema.Root + ":PostgreSqlCdc", "Gateway:PostgreSqlCdc (removed; the logical replication stub is gone, use Gateway:CustomQueryPoller)")
    ];

    // #1921: the OpenMetadata module and the data catalog synchronization were removed without a successor. Every key of these sections
    // fails startup with any value (including false or empty), in every environment, whether or not a module is enabled.
    private const string RemovedCatalogSync = "removed with the OpenMetadata module and the data catalog synchronization; delete the key";

    private static readonly (string Prefix, string Message)[] RemovedCatalogSyncSections =
    [
        (GatewayConfigurationSchema.Root + ":OpenMetadata", "Gateway:OpenMetadata (removed with the OpenMetadata module and the data catalog synchronization; delete the section)"),
        (GatewayConfigurationSchema.Root + ":Catalog:Enabled", $"Gateway:Catalog:Enabled ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:Provider", $"Gateway:Catalog:Provider ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:SyncIntervalMinutes", $"Gateway:Catalog:SyncIntervalMinutes ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:ActivateNewTables", $"Gateway:Catalog:ActivateNewTables ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:TagToMaskingRuleMap", $"Gateway:Catalog:TagToMaskingRuleMap ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:GdprArticle9Tags", $"Gateway:Catalog:GdprArticle9Tags ({RemovedCatalogSync})"),
        (GatewayConfigurationSchema.Root + ":Catalog:PiiTags", $"Gateway:Catalog:PiiTags ({RemovedCatalogSync})")
    ];

    private const string SingleDomain = "removed; Autheris has a single governance domain";

    // Tenancy configuration removed by the single-domain conversion: every matching key fails startup in every environment and names its
    // replacement. Keys outside the Gateway root (Authentication:Realms) are matched too.
    private static readonly (Regex Pattern, string Message)[] RemovedTenancyKeys =
    [
        (KeyPattern(@"Gateway:Tenancy(:.*)?"), $"Gateway:Tenancy ({SingleDomain}; delete the section)"),
        (KeyPattern(@"Gateway:TenantIsolation(:.*)?"), $"Gateway:TenantIsolation ({SingleDomain}; the tenant registry is gone, delete the section)"),
        (KeyPattern(@"Gateway:Authentication:ForwardAuth:(TenantHeader|TrustUpstreamTenant|AllowedTenantIds)(:.*)?"),
            $"Gateway:Authentication:ForwardAuth:TenantHeader/TrustUpstreamTenant/AllowedTenantIds ({SingleDomain}; the upstream proxy is the admission authority)"),
        (KeyPattern(@"Gateway:Authentication:BasicAuth:Users:[^:]+:TenantId"), $"Gateway:Authentication:BasicAuth:Users:*:TenantId ({SingleDomain})"),
        (KeyPattern(@"(Gateway:)?Authentication:Realms:Realms:[^:]+:FixedTenantId"), $"Authentication:Realms:Realms:*:FixedTenantId ({SingleDomain})"),
        (KeyPattern(@"(Gateway:)?Authentication:Realms:Realms:[^:]+:(TenantClaimName|TenantClaimMapping)(:.*)?"),
            $"Authentication:Realms:Realms:*:TenantClaimName/TenantClaimMapping ({SingleDomain}; restrict admission with Authentication:Realms:Realms:*:Admission:ClaimName and Admission:AllowedValues)"),
        (KeyPattern(@"Gateway:Federation:TenantHeaderName"), $"Gateway:Federation:TenantHeaderName ({SingleDomain}; no tenant header is forwarded to subgraphs)"),
        (KeyPattern(@"Gateway:DataSources:(RequireTenantColumn|TenantColumnExemptTables)(:.*)?"),
            $"Gateway:DataSources:RequireTenantColumn/TenantColumnExemptTables ({SingleDomain}; the automatic tenant column filter is gone, use per-table row filters)"),
        (KeyPattern(@"Gateway:DataSources:Connections:[^:]+:Databricks:Auth:(Tenants|FallbackToGlobalPrincipal)(:.*)?"),
            $"Gateway:DataSources:Connections:*:Databricks:Auth:Tenants/FallbackToGlobalPrincipal ({SingleDomain}; configure the principal on Databricks:Auth)"),
        (KeyPattern(@"Gateway:WebSql:(TenantDataSourceAllowlist|TenantDataSourceAllowlistMode)(:.*)?"),
            $"Gateway:WebSql:TenantDataSourceAllowlist/TenantDataSourceAllowlistMode ({SingleDomain}; use Gateway:DataSources:Allowlist)"),
        (KeyPattern(@"Gateway:Webhooks:Subscriptions:[^:]+:(TenantId|IsClusterWide)"),
            $"Gateway:Webhooks:Subscriptions:*:TenantId/IsClusterWide ({SingleDomain}; a subscription receives every matching event, platform events need IncludePlatformEvents)"),
        (KeyPattern(@"Gateway:UsageAccounting:Quotas:[^:]+:Tenant"), $"Gateway:UsageAccounting:Quotas:*:Tenant ({SingleDomain}; use Scope Global)"),
        (KeyPattern(@"Gateway:UsageAccounting:InitialTariffs:[^:]+:TenantId"), $"Gateway:UsageAccounting:InitialTariffs:*:TenantId ({SingleDomain}; a tariff applies to the whole domain)"),
        (KeyPattern(@"Gateway:OpenMetadata:(DefaultTenantId|ServiceDatabaseToTenantMap)(:.*)?"), $"Gateway:OpenMetadata:DefaultTenantId/ServiceDatabaseToTenantMap ({SingleDomain})"),
        (KeyPattern(@"Gateway:Catalog:SharedTables(:.*)?"), $"Gateway:Catalog:SharedTables ({SingleDomain}; every cataloged table is in scope)"),
        (KeyPattern(@"Gateway:CustomQueryPoller:Pollers:[^:]+:(TenantColumn|OwnerTenantId)"), $"Gateway:CustomQueryPoller:Pollers:*:TenantColumn/OwnerTenantId ({SingleDomain})"),
        (KeyPattern(@"Gateway:AsyncJobs:MaxConcurrentJobsPerTenant"), $"Gateway:AsyncJobs:MaxConcurrentJobsPerTenant ({SingleDomain}; use Gateway:AsyncJobs:MaxConcurrentJobs)"),
        (KeyPattern(@"Gateway:AsyncJobs:MaxQueuedJobsPerTenant"), $"Gateway:AsyncJobs:MaxQueuedJobsPerTenant ({SingleDomain}; use Gateway:AsyncJobs:MaxQueuedJobs)"),
        (KeyPattern(@"Gateway:ResourceGroups:(MaxConcurrentPerTenant|MaxConcurrentPerTenantPercent)"),
            $"Gateway:ResourceGroups:MaxConcurrentPerTenant/MaxConcurrentPerTenantPercent ({SingleDomain}; the tier MaxConcurrency is the limit)"),
        (KeyPattern(@"Gateway:ResourceGroups:MaxPersistentConnectionsPerTenant"), $"Gateway:ResourceGroups:MaxPersistentConnectionsPerTenant ({SingleDomain}; use Gateway:ResourceGroups:MaxPersistentConnections)"),
        (KeyPattern(@"Gateway:GraphQL:MaxSubscriptionsPerTenant"), $"Gateway:GraphQL:MaxSubscriptionsPerTenant ({SingleDomain}; use Gateway:GraphQL:MaxSubscriptions)"),
        (KeyPattern(@"Gateway:DuckDbOlap:MaxConcurrentQueriesPerTenant"), $"Gateway:DuckDbOlap:MaxConcurrentQueriesPerTenant ({SingleDomain}; use Gateway:DuckDbOlap:MaxConcurrentQueries)"),
        (KeyPattern(@"(Gateway:)?Docs:Quota:MaxDocumentsPerTenant"), $"Docs:Quota:MaxDocumentsPerTenant ({SingleDomain}; use Docs:Quota:MaxDocuments)"),
        (KeyPattern(@"(Gateway:)?Docs:Quota:MaxBytesPerTenant"), $"Docs:Quota:MaxBytesPerTenant ({SingleDomain}; use Docs:Quota:MaxBytes)"),
        (KeyPattern(@"Gateway:Catalog:Discovery:TenantOverrides(:.*)?"), $"Gateway:Catalog:Discovery:TenantOverrides ({SingleDomain}; use Gateway:Catalog:Discovery:RequiredRoles and RequiredScopes)"),
        (KeyPattern(@"Gateway:Events:CdcWebhooks:MaxSubscriptionsPerTenant"), $"Gateway:Events:CdcWebhooks:MaxSubscriptionsPerTenant ({SingleDomain}; use Gateway:Events:CdcWebhooks:MaxSubscriptions)"),
        (KeyPattern(@"Gateway:Telemetry:(Metrics:)?IncludeTenant"), $"Gateway:Telemetry:IncludeTenant ({SingleDomain}; telemetry carries no tenant attribute)")
    ];

    // Linear-time matching: the patterns are constant and need no backtracking, so a slow (e.g. CPU-starved) host cannot turn a
    // configuration key check into a start-up failure. The timeout stays as a defensive upper bound.
    internal static TimeSpan KeyPatternTimeout => TimeSpan.FromSeconds(2);

    internal static IEnumerable<Regex> RemovedTenancyKeyPatterns => RemovedTenancyKeys.Select(k => k.Pattern);

    private static Regex KeyPattern(string pattern) =>
        new("^" + pattern + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, KeyPatternTimeout);

    /// <summary>The messages of every removed tenancy key present in <paramref name="configuration"/> (deduplicated, configuration order).</summary>
    public static IReadOnlyList<string> FindRemovedTenancyKeys(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var found = new List<string>();
        foreach (var entry in configuration.AsEnumerable())
        {
            if (string.IsNullOrEmpty(entry.Key))
            {
                continue;
            }

            foreach (var (pattern, message) in RemovedTenancyKeys)
            {
                if (pattern.IsMatch(entry.Key) && !found.Contains(message))
                {
                    found.Add(message);
                }
            }
        }

        return found;
    }

    private static readonly (string Key, string Message)[] AllRemovedKeysWithMessage = [.. RemovedProcedureDeclaredKeys, .. RemovedFlagKeys];

    private const string RemovedAuthzReplacement = "removed by ADR-020; data access is granted by grant records";

    private static readonly string[] RemovedAuthzPrefixes =
    [
        GatewayConfigurationSchema.Root + ":Rebac",
        GatewayConfigurationSchema.Root + ":Insecure:danger_bypass_rebac"
    ];

    private const string RemovedCasbinPrefix = GatewayConfigurationSchema.Root + ":Casbin";

    private const string RemovedCasbinReplacement =
        "removed by ADR-020; data access is granted only by grant records (consents), column rules and virtual filters";

    private const string RemovedFinOpsPrefix = GatewayConfigurationSchema.Root + ":FinOps";

    private const string RemovedFinOpsMessage =
        "Gateway:FinOps was removed; usage is tracked by Gateway:UsageAccounting; quotas: Gateway:UsageAccounting:Quotas";

    private const string RemovedAuditWormPrefix = GatewayConfigurationSchema.Root + ":Audit:Worm";

    private const string RemovedAuditWormMessage =
        "Gateway:Audit:Worm was removed; the audit archive export is gone, retention keeps signed purge checkpoints and anchors; export archives via SIEM or database backup";

    private static readonly string[] RemovedSimpl12Prefixes =
    [
        GatewayConfigurationSchema.Root + ":Itsm",
        GatewayConfigurationSchema.Root + ":Backstage",
        GatewayConfigurationSchema.Root + ":Garnet",
        GatewayConfigurationSchema.Root + ":Catalog:Purview",
        GatewayConfigurationSchema.Root + ":Catalog:Collibra",
        GatewayConfigurationSchema.Root + ":Catalog:Alation",
        GatewayConfigurationSchema.Root + ":Catalog:DataHub",
        GatewayConfigurationSchema.Root + ":Catalog:WebhookSecret",
        GatewayConfigurationSchema.Root + ":Extensibility:EnableBreakGlass",
        GatewayConfigurationSchema.Root + ":Extensibility:RequireJustificationForBreakGlass",
        GatewayConfigurationSchema.Root + ":Extensibility:RequireRoleForBreakGlass",
        GatewayConfigurationSchema.Root + ":Extensibility:BreakGlassAllowedRoles",
        GatewayConfigurationSchema.Root + ":Extensibility:BreakGlassHeaderName",
        GatewayConfigurationSchema.Root + ":Extensibility:JustificationHeaderName",
        GatewayConfigurationSchema.Root + ":Extensibility:TicketValidationRegex",
        GatewayConfigurationSchema.Root + ":Governance:IndividualGrants:BreakGlassMaxHours",
        GatewayConfigurationSchema.Root + ":Governance:IndividualGrants:MaxBreakGlassDurationHours",
        GatewayConfigurationSchema.Root + ":HitLStepUp:AutoCreateItsmTicket",
        GatewayConfigurationSchema.Root + ":HitLStepUp:PreferredItsmSystem",
        GatewayConfigurationSchema.Root + ":RowFilters:KeySetCache",
        GatewayConfigurationSchema.Root + ":SqlEndpoints:MaxQueryTimeoutSeconds"
    ];

    // Runs before any module-section check: the removed key must be named even when the events module is absent or claims Gateway:Events.
    private static void ThrowIfRemovedEventBusKeys(IConfiguration configuration)
    {
        var found = new List<string>(FindRemovedTenancyKeys(configuration));
        foreach (var (removedKey, message) in RemovedEventBusKeys)
        {
            if (configuration.AsEnumerable().Any(kv => string.Equals(kv.Key, removedKey, StringComparison.OrdinalIgnoreCase)))
            {
                found.Add(message);
            }
        }

        foreach (var (prefix, message) in RemovedModuleSections.Concat(RemovedCatalogSyncSections))
        {
            if (configuration.AsEnumerable().Any(kv =>
                    !string.IsNullOrEmpty(kv.Key) &&
                    (kv.Key.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                     kv.Key.StartsWith(prefix + ":", StringComparison.OrdinalIgnoreCase))))
            {
                found.Add(message);
            }
        }

        if (found.Count > 0)
        {
            throw new InvalidOperationException(BuildMessage(found));
        }
    }

    public static void ThrowIfUnknownKeys(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        ThrowIfRemovedEventBusKeys(configuration);

        // This early pass runs before the modules load. The sections of the modules enabled in Gateway:Modules:Enabled are not judged
        // here: the module-aware pass after loading checks them against the sections the loaded modules actually claim, so an
        // enabled module that fails to load still stops startup, and a module that is not enabled never gets its keys accepted.
        var unknown = FindUnknownKeys(configuration, EnabledModuleSections(configuration));
        if (unknown.Count > 0)
        {
            foreach (var key in unknown)
            {
                if (TryMatchKnownModuleSection(key, GatewayConfigurationSchema.KnownModuleSections, out var section, out var moduleId))
                {
                    var pascal = ToPascalModuleName(moduleId);
                    throw new InvalidOperationException(
                        $"Configuration section '{Sanitize(section)}' (key '{Sanitize(key)}') requires module {moduleId} (Autheris.Modules.{pascal}), but module {moduleId} is not installed.");
                }
            }

            throw new InvalidOperationException(BuildMessage(unknown));
        }
    }

    private static string[] EnabledModuleSections(IConfiguration configuration)
    {
        var enabledIds = Autheris.Api.Hosting.ModuleLoader.ReadEnabledModuleIds(configuration)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return GatewayConfigurationSchema.KnownModuleSections
            .Where(kv => enabledIds.Contains(kv.Value))
            .Select(kv => kv.Key)
            .ToArray();
    }

    public static void ThrowIfUnknownKeys(
        IConfiguration configuration,
        Autheris.Api.Hosting.ModuleLoadResult moduleLoadResult,
        IReadOnlyDictionary<string, string>? knownModuleSections = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(moduleLoadResult);

        ThrowIfUnknownKeys(
            configuration,
            moduleLoadResult.LoadedModuleIds,
            moduleLoadResult.ClaimedConfigurationSections,
            knownModuleSections);
    }

    public static void ThrowIfUnknownKeys(
        IConfiguration configuration,
        IReadOnlyCollection<string> loadedModuleIds,
        IReadOnlyCollection<string>? claimedModuleSections = null,
        IReadOnlyDictionary<string, string>? knownModuleSections = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(loadedModuleIds);

        ThrowIfRemovedEventBusKeys(configuration);
        var loadedSet = new HashSet<string>(loadedModuleIds, StringComparer.OrdinalIgnoreCase);
        var claimedSet = claimedModuleSections is not null
            ? new HashSet<string>(claimedModuleSections, StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var effectiveKnownModules = knownModuleSections ?? GatewayConfigurationSchema.KnownModuleSections;

        foreach (var entry in configuration.GetSection(GatewayConfigurationSchema.Root).AsEnumerable(makePathsRelative: true))
        {
            if (string.IsNullOrEmpty(entry.Key))
            {
                continue;
            }

            var fullPath = GatewayConfigurationSchema.Root + ":" + entry.Key;
            if (IsClaimedByLoadedModule(fullPath, claimedSet))
            {
                continue;
            }

            if (TryMatchKnownModuleSection(fullPath, effectiveKnownModules, out var matchedSection, out var requiredModuleId) &&
                !loadedSet.Contains(requiredModuleId))
            {
                var pascal = ToPascalModuleName(requiredModuleId);
                throw new InvalidOperationException(
                    $"Configuration section '{Sanitize(matchedSection)}' (key '{Sanitize(fullPath)}') requires module {requiredModuleId} (Autheris.Modules.{pascal}), but module {requiredModuleId} is not installed.");
            }
        }

        var unknown = FindUnknownKeys(configuration, claimedSet);
        if (unknown.Count > 0)
        {
            throw new InvalidOperationException(BuildMessage(unknown));
        }
    }

    public static void Validate(
        IConfiguration configuration,
        IReadOnlyCollection<string> loadedModuleIds,
        IReadOnlyCollection<string>? claimedModuleSections = null,
        IReadOnlyDictionary<string, string>? knownModuleSections = null) =>
        ThrowIfUnknownKeys(configuration, loadedModuleIds, claimedModuleSections, knownModuleSections);

    public static void Validate(
        IConfiguration configuration,
        Autheris.Api.Hosting.ModuleLoadResult moduleLoadResult,
        IReadOnlyDictionary<string, string>? knownModuleSections = null) =>
        ThrowIfUnknownKeys(configuration, moduleLoadResult, knownModuleSections);

    /// <summary>Sorted, distinct unknown keys (full <c>Gateway:...</c> paths, shortest unknown prefix only).</summary>
    public static IReadOnlyList<string> FindUnknownKeys(
        IConfiguration configuration,
        IReadOnlyCollection<string>? claimedModuleSections = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var unknown = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // OD-11: differential privacy noise removed; small-group suppression applies
        foreach (var entry in configuration.AsEnumerable())
        {
            if (string.IsNullOrEmpty(entry.Key))
            {
                continue;
            }

            if (entry.Key.StartsWith("Analytics:Privacy:Noise", StringComparison.OrdinalIgnoreCase) ||
                entry.Key.StartsWith(GatewayConfigurationSchema.Root + ":Analytics:Privacy:Noise", StringComparison.OrdinalIgnoreCase))
            {
                unknown.Add("Analytics:Privacy:Noise (removed (OD-11); small-group suppression applies)");
                break;
            }
        }

        if (configuration.AsEnumerable().Any(kv => string.Equals(kv.Key, RemovedProcedureHotReloadKey, StringComparison.OrdinalIgnoreCase)))
        {
            unknown.Add("SqlEndpoints:Procedures:EnableHotReload (removed (WP-SIMPL-39); definitions are re-scanned each interval)");
        }

        foreach (var (removedKey, message) in AllRemovedKeysWithMessage)
        {
            if (configuration.AsEnumerable().Any(kv => string.Equals(kv.Key, removedKey, StringComparison.OrdinalIgnoreCase)))
            {
                unknown.Add(message);
            }
        }

        foreach (var removedPrefix in RemovedAuthzPrefixes)
        {
            if (configuration.GetSection(removedPrefix).Exists() ||
                configuration.AsEnumerable().Any(kv =>
                    !string.IsNullOrEmpty(kv.Key) &&
                    (kv.Key.Equals(removedPrefix, StringComparison.OrdinalIgnoreCase) ||
                     kv.Key.StartsWith(removedPrefix + ":", StringComparison.OrdinalIgnoreCase))))
            {
                unknown.Add($"{removedPrefix} ({RemovedAuthzReplacement})");
            }
        }

        // Casbin is gone without a data-path successor: every key of the section fails startup with any value.
        foreach (var key in configuration.AsEnumerable()
                     .Select(kv => kv.Key)
                     .Where(k => !string.IsNullOrEmpty(k) &&
                                 (k.Equals(RemovedCasbinPrefix, StringComparison.OrdinalIgnoreCase) ||
                                  k.StartsWith(RemovedCasbinPrefix + ":", StringComparison.OrdinalIgnoreCase)))
                     .Order(StringComparer.OrdinalIgnoreCase))
        {
            unknown.Add($"{key} ({RemovedCasbinReplacement})");
        }

        if (configuration.GetSection(RemovedFinOpsPrefix).Exists() ||
            configuration.AsEnumerable().Any(kv =>
                !string.IsNullOrEmpty(kv.Key) &&
                (kv.Key.Equals(RemovedFinOpsPrefix, StringComparison.OrdinalIgnoreCase) ||
                 kv.Key.StartsWith(RemovedFinOpsPrefix + ":", StringComparison.OrdinalIgnoreCase))))
        {
            unknown.Add(RemovedFinOpsMessage);
        }

        // The audit archive export is gone: every key of the section fails startup with any value (including false or empty).
        if (configuration.GetSection(RemovedAuditWormPrefix).Exists() ||
            configuration.AsEnumerable().Any(kv =>
                !string.IsNullOrEmpty(kv.Key) &&
                (kv.Key.Equals(RemovedAuditWormPrefix, StringComparison.OrdinalIgnoreCase) ||
                 kv.Key.StartsWith(RemovedAuditWormPrefix + ":", StringComparison.OrdinalIgnoreCase))))
        {
            unknown.Add(RemovedAuditWormMessage);
        }

        // Removed sections and keys fail startup with any value (including false or empty).
        foreach (var removedPrefix in RemovedSimpl12Prefixes)
        {
            if (configuration.GetSection(removedPrefix).Exists() ||
                configuration.AsEnumerable().Any(kv =>
                    !string.IsNullOrEmpty(kv.Key) &&
                    (kv.Key.Equals(removedPrefix, StringComparison.OrdinalIgnoreCase) ||
                     kv.Key.StartsWith(removedPrefix + ":", StringComparison.OrdinalIgnoreCase))))
            {
                unknown.Add(removedPrefix);
            }
        }

        foreach (var entry in configuration.GetSection(GatewayConfigurationSchema.Root).AsEnumerable(makePathsRelative: true))
        {
            if (string.IsNullOrEmpty(entry.Key))
            {
                continue;
            }

            var fullKey = GatewayConfigurationSchema.Root + ":" + entry.Key;
            if (string.Equals(fullKey, RemovedProcedureHotReloadKey, StringComparison.OrdinalIgnoreCase) ||
                AllRemovedKeysWithMessage.Any(r => string.Equals(fullKey, r.Key, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (claimedModuleSections is not null && IsClaimedByLoadedModule(fullKey, claimedModuleSections))
            {
                continue;
            }

            if (IsClaimedByLoadedModule(fullKey, RemovedAuthzPrefixes) ||
                IsClaimedByLoadedModule(fullKey, [RemovedCasbinPrefix, RemovedFinOpsPrefix, RemovedAuditWormPrefix]))
            {
                continue;
            }

            var segments = entry.Key.Split(':');
            var index = FirstUnknownSegment(segments);
            if (index >= 0)
            {
                unknown.Add(GatewayConfigurationSchema.Root + ":" + string.Join(':', segments.Take(index + 1)));
            }
        }

        AddUnknownRootBoundKeys(configuration, unknown);

        return unknown
            .Where(k => !unknown.Any(other => k.Length > other.Length && k.StartsWith(other + ":", StringComparison.OrdinalIgnoreCase)))
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();
    }

    // Sections bound from the configuration root (identity realms, analytics, docs, semantic, governance texts) are judged like the Gateway
    // root: a misspelled key in them would otherwise leave the intended setting at its default.
    private static void AddUnknownRootBoundKeys(IConfiguration configuration, HashSet<string> unknown)
    {
        foreach (var (rootPath, rootType) in GatewayConfigurationSchema.RootBound)
        {
            foreach (var entry in configuration.GetSection(rootPath).AsEnumerable(makePathsRelative: true))
            {
                if (string.IsNullOrEmpty(entry.Key))
                {
                    continue;
                }

                var fullKey = rootPath + ":" + entry.Key;
                if (fullKey.StartsWith("Analytics:Privacy:Noise", StringComparison.OrdinalIgnoreCase) ||
                    AllRemovedKeysWithMessage.Any(r => string.Equals(fullKey, r.Key, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var segments = entry.Key.Split(':');
                var index = FirstUnknownSegment(segments, rootPath, [rootType]);
                if (index >= 0)
                {
                    unknown.Add(rootPath + ":" + string.Join(':', segments.Take(index + 1)));
                }
            }
        }
    }

    private static bool IsClaimedByLoadedModule(string fullPath, IEnumerable<string> claimedSections)
    {
        foreach (var section in claimedSections)
        {
            if (string.IsNullOrWhiteSpace(section))
            {
                continue;
            }

            if (string.Equals(fullPath, section, StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(section + ":", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryMatchKnownModuleSection(
        string fullPath,
        IReadOnlyDictionary<string, string> knownModuleSections,
        out string matchedSection,
        out string moduleId)
    {
        foreach (var (section, modId) in knownModuleSections)
        {
            if (string.Equals(fullPath, section, StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(section + ":", StringComparison.OrdinalIgnoreCase))
            {
                matchedSection = section;
                moduleId = modId;
                return true;
            }
        }

        matchedSection = string.Empty;
        moduleId = string.Empty;
        return false;
    }

    /// <summary>The index of the first segment (relative to <c>Gateway</c>) that no type declares, or -1 when the whole key is known.</summary>
    internal static int FirstUnknownSegment(IReadOnlyList<string> segments) =>
        FirstUnknownSegment(segments, GatewayConfigurationSchema.Root, [typeof(GatewayOptions)]);

    internal static int FirstUnknownSegment(IReadOnlyList<string> segments, string rootPath, IReadOnlyList<Type> rootTypes)
    {
        var path = rootPath;
        var current = new List<Type>(rootTypes);
        current.AddRange(GatewayConfigurationSchema.TypesAt(path));

        for (var i = 0; i < segments.Count; i++)
        {
            var segment = segments[i];
            var childPath = path + ":" + segment;
            if (GatewayConfigurationSchema.IsOwnedByOtherGuard(childPath))
            {
                return -1;
            }

            var next = new List<Type>();
            foreach (var type in current)
            {
                switch (GatewayConfigurationSchema.Classify(type, out var element))
                {
                    case GatewayConfigurationSchema.Shape.FreeForm:
                        return -1;
                    case GatewayConfigurationSchema.Shape.Dictionary:
                        if (element is null || GatewayConfigurationSchema.Classify(element, out _) is
                            GatewayConfigurationSchema.Shape.Scalar or GatewayConfigurationSchema.Shape.FreeForm)
                        {
                            return -1;
                        }

                        next.Add(element);
                        break;
                    case GatewayConfigurationSchema.Shape.List:
                        if (element is not null && int.TryParse(segment, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                        {
                            next.Add(element);
                        }

                        break;
                    case GatewayConfigurationSchema.Shape.Complex:
                        var property = GatewayConfigurationSchema.FindProperty(type, segment);
                        if (property is not null)
                        {
                            next.Add(property.PropertyType);
                        }

                        break;
                }
            }

            next.AddRange(GatewayConfigurationSchema.TypesAt(childPath));
            if (next.Count == 0 && !GatewayConfigurationSchema.IsVirtualPrefix(childPath))
            {
                return i;
            }

            path = childPath;
            current = next;
        }

        return -1;
    }

    internal static string BuildMessage(IReadOnlyList<string> unknownKeys)
    {
        var builder = new StringBuilder();
        builder.Append("Unknown configuration keys under 'Gateway' (").Append(unknownKeys.Count).Append("): ");
        var listed = unknownKeys.Take(MaxListedKeys).Select(Sanitize).ToList();
        builder.Append(string.Join(", ", listed.Select(k => $"{k} ({k.Replace(":", "__", StringComparison.Ordinal)})")));
        if (unknownKeys.Count > MaxListedKeys)
        {
            builder.Append(" and ").Append(unknownKeys.Count - MaxListedKeys).Append(" more");
        }

        builder.Append(". Remove or correct them (keys of Authentication:Realms, Analytics, Docs, Semantic and Governance are listed with their full names). The Gateway never starts with keys it does not know, because a misspelled security setting would otherwise be ignored. Only key names are listed, never values.");
        return builder.ToString();
    }

    internal static string Sanitize(string key)
    {
        var builder = new StringBuilder(Math.Min(key.Length, MaxKeyLength));
        foreach (var c in key)
        {
            if (builder.Length >= MaxKeyLength)
            {
                builder.Append("...");
                break;
            }

            builder.Append(char.IsControl(c) || char.IsSurrogate(c) || char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator ? '?' : c);
        }

        return builder.ToString();
    }

    private static string ToPascalModuleName(string moduleId)
    {
        if (string.IsNullOrWhiteSpace(moduleId))
        {
            return string.Empty;
        }

        var parts = moduleId.Split(['-', '_'], StringSplitOptions.RemoveEmptyEntries);
        return string.Concat(parts.Select(p => char.ToUpperInvariant(p[0]) + p[1..]));
    }
}
