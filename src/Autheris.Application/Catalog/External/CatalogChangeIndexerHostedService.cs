namespace Autheris.Application.Catalog.External;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Periodically (every 60 s) and on catalog-change signals hashes the in-scope catalog objects,
/// updating <c>CATALOG_OBJECT_VERSIONS</c> and appending monotonic rows to <c>CATALOG_CHANGES</c>.
/// With a cluster state provider every sweep runs under the lease <see cref="LeaseKey"/>, so one replica sweeps per trigger instead of
/// all of them (the catalog-change signal is broadcast to every replica). A busy lease means another replica sweeps; the periodic tick
/// bounds the delay for a change it missed. The sweep is idempotent and serialized by a database lock, so an unreachable cluster state
/// store does not stop it: the replica sweeps without the lease.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.Leased, "Coordinates catalog change sweeps across replicas under a fenced distributed lease.")]
public sealed class CatalogChangeIndexerHostedService : BackgroundService
{
    private static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(60);

    /// <summary>Cluster-wide lease of one sweep.</summary>
    public const string LeaseKey = "catalog:change-indexer";

    private static readonly TimeSpan LeaseTtl = TimeSpan.FromMinutes(2);

    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IConsentRepository _consentRepository;
    private readonly IContainerOwnership _ownershipRepository;
    private readonly ICatalogChangeStore _changeStore;
    private readonly IDiscoveryArtifactStore? _artifactStore;
    private readonly ICatalogChangedSignal? _signal;
    private readonly IEventBus? _eventBus;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _interval;
    private readonly ILogger<CatalogChangeIndexerHostedService> _logger;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly IGovernanceDomainRepository? _domainRepository;
    private readonly IDataProductRepository? _productRepository;
    private readonly ICatalogVisibilityEvaluator _visibilityEvaluator;
    private readonly Autheris.Application.Catalog.ICatalogSnapshotProvider? _snapshotProvider;
    private readonly IDistributedClusterStateProvider? _clusterState;
    private IDisposable? _eventSubscription;

    public CatalogChangeIndexerHostedService(
        ITableMetadataRepository metadataRepository,
        IConsentRepository consentRepository,
        IContainerOwnership ownershipRepository,
        ICatalogChangeStore changeStore,
        IOptions<GatewayOptions> gatewayOptions,
        IDiscoveryArtifactStore? artifactStore = null,
        ICatalogChangedSignal? signal = null,
        IEventBus? eventBus = null,
        TimeProvider? timeProvider = null,
        ILogger<CatalogChangeIndexerHostedService>? logger = null,
        TimeSpan? interval = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        IGovernanceDomainRepository? domainRepository = null,
        IDataProductRepository? productRepository = null,
        ICatalogVisibilityEvaluator? visibilityEvaluator = null,
        Autheris.Application.Catalog.ICatalogSnapshotProvider? snapshotProvider = null,
        IDistributedClusterStateProvider? clusterState = null)
    {
        _clusterState = clusterState;
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _consentRepository = consentRepository ?? throw new ArgumentNullException(nameof(consentRepository));
        _ownershipRepository = ownershipRepository ?? throw new ArgumentNullException(nameof(ownershipRepository));
        _changeStore = changeStore ?? throw new ArgumentNullException(nameof(changeStore));
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        _artifactStore = artifactStore;
        _signal = signal;
        _eventBus = eventBus;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _interval = interval ?? DefaultInterval;
        _logger = logger ?? NullLogger<CatalogChangeIndexerHostedService>.Instance;
        _protectionProvider = protectionProvider;
        _domainRepository = domainRepository;
        _productRepository = productRepository;
        _visibilityEvaluator = visibilityEvaluator ?? new CatalogVisibilityEvaluator(gatewayOptions, timeProvider: _timeProvider);
        _snapshotProvider = snapshotProvider;
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        if (_eventBus is not null && _signal is not null)
        {
            _eventSubscription = _eventBus.Subscribe<object>(
                ICatalogVersionProvider.CatalogChangedEventChannel,
                _ =>
                {
                    _signal.Signal();
                    return Task.CompletedTask;
                });
        }

        return base.StartAsync(cancellationToken);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _eventSubscription?.Dispose();
        _eventSubscription = null;
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        using var timer = new PeriodicTimer(_interval, _timeProvider);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await SweepAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Catalog change indexer sweep failed ({ErrorType}); retrying on next tick.", ex.GetType().Name);
            }

            try
            {
                await WaitForNextTriggerAsync(timer, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>One triggered sweep: under the cluster lease when a cluster state provider is registered (see the class remarks).</summary>
    public async Task<ClusterLeaseOutcome> SweepAsync(CancellationToken ct = default)
    {
        if (_clusterState is null)
        {
            await IndexOnceAsync(ct).ConfigureAwait(false);
            return ClusterLeaseOutcome.Ran;
        }

        var outcome = await ClusterLeaseRunner.TryRunAsync(_clusterState, LeaseKey, LeaseTtl, (_, token) => IndexOnceAsync(token), ct)
            .ConfigureAwait(false);
        switch (outcome)
        {
            case ClusterLeaseOutcome.StateUnavailable:
                _logger.LogDebug("Catalog change indexer sweeps without its lease: cluster state unavailable.");
                await IndexOnceAsync(ct).ConfigureAwait(false);
                break;
            case ClusterLeaseOutcome.Busy:
                _logger.LogDebug("Catalog change indexer sweep skipped: another replica holds the lease.");
                break;
            case ClusterLeaseOutcome.LeaseLost:
                _logger.LogWarning("Catalog change indexer sweep lost its lease; the next trigger sweeps again.");
                break;
        }

        return outcome;
    }

    public async Task<int> IndexOnceAsync(CancellationToken ct = default)
    {
        IReadOnlyList<TableMetadata>? allTables = null;
        if (_snapshotProvider is not null)
        {
            try
            {
                var snapshot = await _snapshotProvider.GetSnapshotAsync(ct).ConfigureAwait(false);
                allTables = snapshot.Tables.Where(static t => t.Table.IsActive).ToList();
            }
            catch (Autheris.Domain.Exceptions.CatalogSnapshotNotReadyException)
            {
                allTables = null;
            }
        }

        allTables ??= await CatalogTablePageReader.ReadAllAsync(
            _metadataRepository,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        return await IndexCatalogAsync(allTables, ct).ConfigureAwait(false);
    }

    public async Task<int> IndexCatalogAsync(
        IReadOnlyList<TableMetadata>? preloadedTables = null,
        CancellationToken ct = default)
    {
        var allTables = preloadedTables ?? await CatalogTablePageReader.ReadAllAsync(
            _metadataRepository,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        var virtualFiltered = DiscoveryScope.DropForeignVirtualTables(allTables);
        var inScope = await _visibilityEvaluator.FilterInScopeAsync(virtualFiltered, _consentRepository, ct).ConfigureAwait(false);
        var activeTables = new List<TableMetadata>(inScope);
        var inScopeIds = new HashSet<TableIdentifier>(inScope.Count);
        foreach (var table in inScope)
        {
            inScopeIds.Add(table.Identifier);
        }

        var prefetchedProtections = await AddOwnContainerTablesAsync(virtualFiltered, inScopeIds, activeTables, ct).ConfigureAwait(false);
        activeTables.Sort(static (a, b) => DiscoveryService.CompareTableKeys(a.Identifier, b.Identifier));

        var existingVersions = await _changeStore.GetObjectVersionsAsync(ct).ConfigureAwait(false);
        var ownersByTable = activeTables.Count > 0
            ? await _ownershipRepository.GetDataOwnersForTableMetadataAsync(activeTables, ct).ConfigureAwait(false)
            : new Dictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>();
        var artifactsByTable = _artifactStore is not null && activeTables.Count > 0
            ? await _artifactStore.GetAllForTablesAsync(activeTables.Select(static t => t.Table.Id).ToList(), ct).ConfigureAwait(false)
            : null;
        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? batchProtections = null;
        if (_protectionProvider is not null && activeTables.Count > 0)
        {
            var missing = prefetchedProtections is null
                ? activeTables
                : activeTables.Where(t => !prefetchedProtections.ContainsKey(t.Identifier)).ToList();
            if (missing.Count > 0)
            {
                batchProtections = await _protectionProvider.ResolveManyAsync(missing, ct).ConfigureAwait(false);
            }
        }

        var upserts = new List<CatalogVersionUpsert>();
        var activeObjectIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var table in activeTables)
        {
            var objectId = table.Identifier.ToString();
            activeObjectIds.Add(objectId);

            var owners = ownersByTable.TryGetValue(table.Identifier, out var list) ? list : Array.Empty<ContainerOwnerEntry>();
            var artifacts = artifactsByTable is not null && artifactsByTable.TryGetValue(table.Table.Id, out var tableArtifacts)
                ? DiscoveryScope.SelectPrimaryArtifact(tableArtifacts)
                : null;
            var protection = prefetchedProtections is not null && prefetchedProtections.TryGetValue(table.Identifier, out var preloaded)
                ? preloaded
                : batchProtections is not null && batchProtections.TryGetValue(table.Identifier, out var batchResolved)
                    ? batchResolved
                    : _protectionProvider is null
                        ? null
                        : await _protectionProvider.GetAsync(table.Identifier, ct).ConfigureAwait(false);
            var hash = ExternalCatalogReader.ComputeAdminRepresentationHash(table, owners, artifacts, protection);

            if (!existingVersions.TryGetValue(objectId, out var prev)
                || prev.Removed
                || !string.Equals(prev.ContentHash, hash, StringComparison.OrdinalIgnoreCase))
            {
                upserts.Add(new CatalogVersionUpsert(objectId, hash, Removed: false));
            }
        }

        foreach (var prev in existingVersions.Values)
        {
            if (!prev.Removed && !activeObjectIds.Contains(prev.ObjectId))
            {
                upserts.Add(new CatalogVersionUpsert(prev.ObjectId, prev.ContentHash, Removed: true));
            }
        }

        if (upserts.Count == 0 && !existingVersions.Values.Any(static v => v.HasDuplicates))
        {
            return 0;
        }

        await _changeStore.ApplyVersionChangesAsync(upserts, _timeProvider.GetUtcNow(), ct).ConfigureAwait(false);
        return upserts.Count;
    }

    private async Task<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>?> AddOwnContainerTablesAsync(
        IReadOnlyList<TableMetadata> virtualFiltered,
        HashSet<TableIdentifier> inScopeIds,
        List<TableMetadata> activeTables,
        CancellationToken ct)
    {
        if (_protectionProvider is null || (_domainRepository is null && _productRepository is null))
        {
            return null;
        }

        var ownContainers = new HashSet<ContainerRef>();
        if (_domainRepository is not null)
        {
            var domains = await _domainRepository.ListAsync(IGovernanceDomainRepository.MaxPageSize, 0, ct).ConfigureAwait(false);
            foreach (var domain in domains)
            {
                if (!domain.IsSystemUnassigned)
                {
                    ownContainers.Add(new ContainerRef(ContainerKind.Domain, domain.Id));
                }
            }
        }

        if (_productRepository is not null)
        {
            var products = await _productRepository.ListProductsAsync(null, IGovernanceDomainRepository.MaxPageSize, ct).ConfigureAwait(false);
            foreach (var product in products)
            {
                ownContainers.Add(new ContainerRef(ContainerKind.DataProduct, product.Id));
            }
        }

        if (ownContainers.Count == 0)
        {
            return null;
        }

        var candidates = new List<TableMetadata>();
        foreach (var table in virtualFiltered)
        {
            if (table.Table.IsActive &&
                !inScopeIds.Contains(table.Identifier))
            {
                candidates.Add(table);
            }
        }

        if (candidates.Count == 0)
        {
            return null;
        }

        IReadOnlyDictionary<TableIdentifier, EffectiveProtection> resolved;
        try
        {
            resolved = candidates.Count > 1
                ? await _protectionProvider.ResolveManyAsync(candidates, ct).ConfigureAwait(false)
                : new Dictionary<TableIdentifier, EffectiveProtection>
                {
                    [candidates[0].Identifier] = await _protectionProvider.GetAsync(candidates[0].Identifier, ct).ConfigureAwait(false)
                };
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Catalog change indexer container resolution failed ({ErrorType}); skipping unconsented container additions.", ex.GetType().Name);
            return null;
        }

        foreach (var candidate in candidates)
        {
            if (resolved.TryGetValue(candidate.Identifier, out var prot) && ownContainers.Contains(prot.Container))
            {
                activeTables.Add(candidate);
            }
        }

        return resolved;
    }

    private async Task WaitForNextTriggerAsync(PeriodicTimer timer, CancellationToken stoppingToken)
    {
        if (_signal is null)
        {
            await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
            return;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var tickTask = timer.WaitForNextTickAsync(linkedCts.Token).AsTask();
        var signalTask = _signal.WaitAsync(linkedCts.Token).AsTask();
        await Task.WhenAny(tickTask, signalTask).ConfigureAwait(false);
        await linkedCts.CancelAsync().ConfigureAwait(false);
    }
}
