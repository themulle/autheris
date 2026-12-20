using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Cluster;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Autheris.Infrastructure.Health;

public sealed class GatewayHealthCheckService : IGatewayHealthCheckService
{
    private readonly IGovernanceRepository? _governanceRepository;
    private readonly IConnectionMultiplexer? _redisMultiplexer;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<GatewayHealthCheckService> _logger;
    private readonly IHostEnvironment? _environment;
    private readonly AuditChainIntegrityMonitor? _auditChainMonitor;
    private readonly ICatalogSearchEngine? _catalogSearchEngine;
    private readonly ICatalogVersionProvider? _catalogVersionProvider;
    private readonly IOptions<CatalogSearchOptions>? _catalogSearchOptions;
    private readonly TimeProvider _timeProvider;
    private readonly ICatalogDirtyFlag? _catalogDirtyFlag;
    private readonly GovernanceSchemaVersionReadinessCheck? _schemaReadinessCheck;
    private readonly DataSourceReadinessCheck? _dataSourceReadiness;
    private readonly ClusterPeerState? _clusterPeers;

    public GatewayHealthCheckService(
        IOptions<GatewayOptions> options,
        ILogger<GatewayHealthCheckService> logger,
        IGovernanceRepository? governanceRepository = null,
        IConnectionMultiplexer? redisMultiplexer = null,
        IHostEnvironment? environment = null,
        AuditChainIntegrityMonitor? auditChainMonitor = null,
        ICatalogSearchEngine? catalogSearchEngine = null,
        ICatalogVersionProvider? catalogVersionProvider = null,
        IOptions<CatalogSearchOptions>? catalogSearchOptions = null,
        TimeProvider? timeProvider = null,
        ICatalogDirtyFlag? catalogDirtyFlag = null,
        GovernanceSchemaVersionReadinessCheck? schemaReadinessCheck = null,
        DataSourceReadinessCheck? dataSourceReadiness = null,
        ClusterPeerState? clusterPeers = null)
    {
        _clusterPeers = clusterPeers;
        _dataSourceReadiness = dataSourceReadiness;
        _catalogDirtyFlag = catalogDirtyFlag;
        _schemaReadinessCheck = schemaReadinessCheck;
        _auditChainMonitor = auditChainMonitor;
        _options = options;
        _logger = logger;
        _governanceRepository = governanceRepository;
        _redisMultiplexer = redisMultiplexer;
        _environment = environment;
        _catalogSearchEngine = catalogSearchEngine;
        _catalogVersionProvider = catalogVersionProvider;
        _catalogSearchOptions = catalogSearchOptions;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public async Task<GatewayHealthReport> CheckReadinessAsync(CancellationToken ct = default)
    {
        var components = new List<HealthCheckComponentResult>(4);
        var ready = await AddLocalChecksAsync(components, ct).ConfigureAwait(false);
        return new GatewayHealthReport(ready, components);
    }

    /// <inheritdoc />
    public async Task<GatewayHealthReport> CheckHealthAsync(CancellationToken ct = default)
    {
        var components = new List<HealthCheckComponentResult>();
        var ready = await AddLocalChecksAsync(components, ct).ConfigureAwait(false);
        await AddSharedChecksAsync(components, ct).ConfigureAwait(false);
        return new GatewayHealthReport(ready, components);
    }

    /// <summary>
    /// Pod-local conditions: this replica cannot serve while others could. These are the only checks that fail readiness.
    /// </summary>
    private async Task<bool> AddLocalChecksAsync(List<HealthCheckComponentResult> components, CancellationToken ct)
    {
        bool ready = true;

        // Store initialization (migrations verified, audit chain loaded) runs once per process.
        if (_governanceRepository is GovernanceRepository repo)
        {
            var initialized = repo.IsInitialized;
            components.Add(new HealthCheckComponentResult(
                "GovernanceStore",
                initialized,
                initialized ? "Governance store initialized." : "Governance store not initialized yet (schema verification or initialization pending).",
                AffectsReadiness: true));
            ready &= initialized;
        }

        // Security invariants (H-5). DANGER entries make the component unhealthy and, outside Development, fail readiness
        // (defense in depth, startup validation already blocks DANGER there). WARN entries keep the component healthy but are
        // reported as "degraded: ...". The names of the active switches are never part of the description (it reaches health and
        // metrics responses and would tell a caller which protections are off); they are logged instead.
        var dangerBypasses = _options.Value.GetActiveDangerBypasses();
        var warnings = _options.Value.GetActiveWarnings();
        bool securityHealthy = dangerBypasses.Count == 0;
        string securityDesc;
        if (!securityHealthy)
        {
            securityDesc = "WARNING: Security bypasses are active (see gateway logs).";
            if (warnings.Count > 0)
            {
                securityDesc += " degraded: security-relevant settings are active (see gateway logs).";
            }
        }
        else if (warnings.Count > 0)
        {
            securityDesc = "degraded: security-relevant settings are active (see gateway logs).";
        }
        else
        {
            securityDesc = "No security bypasses active (Zero-Trust enforced).";
        }

        bool securityFailsReadiness = !securityHealthy && _environment != null && !_environment.IsDevelopment();
        components.Add(new HealthCheckComponentResult("SecurityConfiguration", securityHealthy, securityDesc, AffectsReadiness: securityFailsReadiness));
        if (!securityHealthy)
        {
            _logger.LogWarning("Health check detected active security bypasses: {Bypasses}", string.Join(", ", dangerBypasses));
            if (securityFailsReadiness)
            {
                ready = false;
            }
        }
        else if (warnings.Count > 0)
        {
            _logger.LogDebug("Health check: security-relevant settings active (permitted): {Warnings}", string.Join(", ", warnings));
        }

        // A schema newer than this binary (stale node after an upgrade) is local: newer replicas can serve. A failed re-read keeps
        // the last verdict, so a governance DB outage never fails readiness once the schema was verified.
        if (_schemaReadinessCheck is not null)
        {
            var schemaResult = await _schemaReadinessCheck.EvaluateAsync(ct).ConfigureAwait(false);
            components.Add(schemaResult);
            if (!schemaResult.IsHealthy)
            {
                ready = false;
            }
        }

        // Opt-in (Audit:FailReadinessOnChainViolation): a detected chain violation also fails readiness.
        if (AuditChainComponent() is { AffectsReadiness: true } chain)
        {
            components.Add(chain);
            ready = false;
        }

        return ready;
    }

    /// <summary>
    /// Dependencies shared by all replicas. An unhealthy result is reported as degraded and never fails readiness: the affected
    /// requests fail closed per request (typed 503) or fall back where that is designed (Redis rate limiting).
    /// </summary>
    private async Task AddSharedChecksAsync(List<HealthCheckComponentResult> components, CancellationToken ct)
    {
        // Governance database
        bool dbHealthy = false;
        string? dbDesc = null;
        HealthCheckComponentResult? auditPipeline = null;
        try
        {
            if (_governanceRepository is GovernanceRepository repo)
            {
                var engineName = repo.Dialect is PostgreSqlGovernanceDialect ? "PostgreSQL" : "SQL Server";
                dbHealthy = await repo.PingAsync(ct).ConfigureAwait(false);
                dbDesc = dbHealthy ? $"{engineName} Governance DB connection active." : $"{engineName} Governance DB not reachable (see gateway logs).";

                var auditFaulted = repo.IsAuditPipelineFaulted;
                auditPipeline = new HealthCheckComponentResult(
                    "AuditPipeline",
                    !auditFaulted,
                    auditFaulted ? "Audit pipeline is faulted; audited requests fail closed (see gateway logs)." : "Audit pipeline active.");
            }
            else if (_governanceRepository != null)
            {
                // Fallback check: verify catalog is queryable
                _ = await _governanceRepository.QueryTablesAsync(new CatalogTableQuery(Limit: 1), ct).ConfigureAwait(false);
                dbHealthy = true;
                dbDesc = "Governance DB query succeeded.";
            }
            else
            {
                dbHealthy = true;
                dbDesc = "No governance repository registered.";
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            dbHealthy = false;
            // The exception text (connection strings, host names, SQL) stays in the log; health details are fixed messages.
            dbDesc = "Governance DB query failed (see gateway logs).";
            _logger.LogError(ex, "Governance DB health check failed.");
        }
        components.Add(new HealthCheckComponentResult("GovernanceDb", dbHealthy, dbDesc));
        if (auditPipeline is { } pipeline)
        {
            components.Add(pipeline);
        }

        // #2011 M-6: the external anchor signature runs outside the write path; a failing signer is reported, writes continue.
        if ((_governanceRepository as GovernanceRepository)?.AuditAnchorSignatureStatus is { } anchorSignature)
        {
            components.Add(new HealthCheckComponentResult(
                "AuditAnchorSignature",
                anchorSignature.IsHealthy,
                anchorSignature.IsHealthy
                    ? "External audit anchor signature active."
                    : "External audit anchor signature failing; anchors are HMAC-signed and the signature is retried (see gateway logs)."));
        }

        // Review E-11: result of the periodic audit hash chain verification (degraded unless the opt-in made it a readiness check).
        if (AuditChainComponent() is { AffectsReadiness: false } chain)
        {
            components.Add(chain);
        }

        // Redis (if enabled): rate limiting falls back to the in-memory limiter, token revocation fails closed per request.
        if (_options.Value.Caching.Redis.Enabled)
        {
            bool redisHealthy = false;
            string? redisDesc = null;
            try
            {
                if (_redisMultiplexer != null && _redisMultiplexer.IsConnected)
                {
                    var ping = await _redisMultiplexer.GetDatabase().PingAsync().WaitAsync(ct).ConfigureAwait(false);
                    redisHealthy = true;
                    redisDesc = $"Redis ping successful ({ping.TotalMilliseconds:F1}ms).";
                }
                else
                {
                    redisHealthy = false;
                    redisDesc = "Redis multiplexer is not connected.";
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                redisHealthy = false;
                redisDesc = "Redis ping failed (see gateway logs).";
                _logger.LogError(ex, "Redis health check failed.");
            }
            components.Add(new HealthCheckComponentResult("Redis", redisHealthy, redisDesc));
        }

        // Catalog Search Index (Issue #458, #501)
        if (_catalogSearchEngine != null)
        {
            var searchDesc = await EvaluateCatalogSearchHealthAsync(ct).ConfigureAwait(false);
            components.Add(new HealthCheckComponentResult("CatalogSearchIndex", true, searchDesc));
        }

        // Catalog version sync: a failed catalog write scope flush leaves committed writes without a version bump until the
        // snapshot poll repairs it. The component stays healthy (degraded only) and never carries exception text.
        if (_catalogDirtyFlag is { IsDirty: true })
        {
            components.Add(new HealthCheckComponentResult(
                "CatalogVersionSync", true, "degraded: catalog version bump pending repair (see gateway logs)."));
        }

        // Runtime peer detection: several replicas without shared cluster state fail requests closed (503 CLUSTER_TOPOLOGY_CONFLICT)
        // outside Development; readiness is unchanged because the condition is not pod-local. Fixed texts only (no node names or counts).
        if (ClusterTopologyComponent() is { } topology)
        {
            components.Add(topology);
        }

        // Data sources: a failing source (the default one included) is degraded; its requests get a typed 503.
        if (_dataSourceReadiness is not null)
        {
            var sources = await _dataSourceReadiness.EvaluateAsync(ct).ConfigureAwait(false);
            if (sources is { } readiness)
            {
                components.Add(readiness.Component);
            }
        }
    }

    private HealthCheckComponentResult? ClusterTopologyComponent()
    {
        if (_clusterPeers is null)
        {
            return null;
        }

        var status = _clusterPeers.Status;
        if (status == ClusterTopologyStatus.Conflict)
        {
            return new HealthCheckComponentResult(
                "ClusterTopology",
                false,
                _clusterPeers.Enforced
                    ? "Several replicas run without shared cluster state; requests fail closed (see gateway logs)."
                    : "Several replicas run without shared cluster state (Development: not enforced, see gateway logs).");
        }

        if (!_clusterPeers.DetectionAvailable)
        {
            return new HealthCheckComponentResult("ClusterTopology", false, "Cluster peer detection unavailable (see gateway logs).");
        }

        return new HealthCheckComponentResult("ClusterTopology", true, "Cluster peer detection active.");
    }

    private HealthCheckComponentResult? AuditChainComponent()
    {
        if (_auditChainMonitor is null)
        {
            return null;
        }

        bool chainViolated = _auditChainMonitor.IsViolated;
        bool chainRunFailed = _auditChainMonitor.LastRunFailed;

        // A run that could not complete leaves the chain state unknown: unhealthy (degraded), like a violation. A violation detected
        // earlier stays reported even when later runs fail. Only a detected violation can fail readiness, and only on opt-in.
        bool chainHealthy = !chainViolated && !chainRunFailed;
        string chainDesc = chainViolated
            ? $"Audit hash chain verification FAILED (OnChainViolation policy: {_options.Value.Audit.OnChainViolation?.ToString() ?? "environment default"}; restart after forensic review)."
            : chainRunFailed
                ? "Last audit hash chain verification could not complete; chain state unknown (see gateway logs)."
                : _auditChainMonitor.LastCheckedAt == null
                    ? "Audit hash chain not verified yet."
                    : "Audit hash chain verified.";
        bool affectsReadiness = chainViolated && _options.Value.Audit.FailReadinessOnChainViolation;
        return new HealthCheckComponentResult("AuditChain", chainHealthy, chainDesc, affectsReadiness);
    }

    private const int CatalogSearchStalenessMultiplier = 3;

    private async Task<string> EvaluateCatalogSearchHealthAsync(CancellationToken ct)
    {
        var now = _timeProvider.GetUtcNow();
        var status = _catalogSearchEngine!.GetStatus(now);
        var lastErrorCode = status?.LastErrorCode;
        var lastIndexed = status?.LastSuccessUtc ?? _catalogSearchEngine.LastIndexedAt;
        var indexAge = status?.IndexAge ?? (lastIndexed.HasValue ? now - lastIndexed.Value : (TimeSpan?)null);

        if (!string.IsNullOrEmpty(lastErrorCode))
        {
            return $"degraded: catalog search index rebuild failed ({lastErrorCode}; see gateway logs).";
        }

        var refreshSeconds = _catalogSearchOptions?.Value.RefreshSeconds ?? 15;
        if (refreshSeconds > 0 &&
            indexAge.HasValue &&
            indexAge.Value > TimeSpan.FromSeconds((long)refreshSeconds * CatalogSearchStalenessMultiplier) &&
            _catalogVersionProvider != null)
        {
            try
            {
                var currentVersion = await _catalogVersionProvider.GetCatalogVersionAsync(ct).ConfigureAwait(false);
                var indexedVersion = (_catalogSearchEngine as ICatalogSearchStatusReader)?.LastIndexedVersion;
                if (indexedVersion is null ||
                    indexedVersion.Value != (currentVersion.StructureVersion, currentVersion.ContentVersion))
                {
                    return "degraded: catalog search index is stale (see gateway logs).";
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogDebug(ex, "Health check could not read catalog version for staleness check.");
            }
        }

        var isReady = _catalogSearchEngine.IsIndexReady;
        var tableCount = _catalogSearchEngine.IndexedTableCount;
        return isReady
            ? $"Catalog search index ready: {tableCount} tables indexed at {lastIndexed:O}."
            : "Catalog search index warming or not initialized.";
    }
}
