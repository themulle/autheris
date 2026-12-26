namespace Autheris.Application.Products;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.TableCache;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>The stage-1 result a read is served from: <see cref="Stale"/> when it is older than the load mode allows.</summary>
public sealed record ProductResult(TableIdentifier CacheKey, DateTimeOffset LoadedAt, bool Stale);

/// <summary>
/// Stage 1 of a data product view: loads the current definition under limits and a cluster lease into the table cache (shadow swap),
/// per load mode. A failed load keeps the previous result; a product whose loads keep failing is marked stale. Stage 2 (the caller's query on the result)
/// is decided by the decision point on the product object.
/// </summary>
public sealed class ProductLoadService(
    IDataProductRepository products,
    IProductQueryRunner runner,
    ITableCacheStore store,
    ITableCacheCatalog catalog,
    IDistributedClusterStateProvider cluster,
    IAuditWriter audit,
    TimeProvider? timeProvider = null,
    ILogger<ProductLoadService>? logger = null,
    IProductCatalogStore? catalogStore = null,
    IProductBaseObjectCheck? baseObjects = null,
    ProductUsageTracker? usage = null,
    ProductColumnClassEscalator? escalator = null) : IProductRefreshTimes
{
    private static readonly TimeSpan LeaseSlack = TimeSpan.FromSeconds(60);
    // Per definition: a reader of a new definition never joins the running load of an earlier one.
    private readonly ConcurrentDictionary<(TableIdentifier Key, string Binding), Lazy<Task<ProductResult>>> _inFlight = new();
    private readonly ConcurrentDictionary<TableIdentifier, DateTimeOffset> _lastAccess = new();
    private readonly ConcurrentDictionary<TableIdentifier, (string Schema, string Name)> _tracked = new();
    private readonly ConcurrentDictionary<TableIdentifier, (DateTimeOffset At, string State)> _lastAttempt = new();
    private readonly ConcurrentDictionary<TableIdentifier, bool> _deactivated = new();
    private readonly ProductLoadBackoff _backoff = new(timeProvider ?? TimeProvider.System);
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// True when a load of this definition (and these column classes) was started within <paramref name="span"/> (successful or not): the
    /// schedule worker never retries faster than that. An attempt of an earlier definition, or with other limits or load settings, does not count.
    /// </summary>
    public bool AttemptedWithin(DataProduct product, TimeSpan span) =>
        _lastAttempt.TryGetValue(ProductSource.CacheKey(product.Schema, product.Name), out var attempt)
        && string.Equals(attempt.State, ProductResultBinding.OfAttempt(product), StringComparison.Ordinal)
        && _time.GetUtcNow() - attempt.At < span;

    /// <summary>The load time of the current stage-1 result, or null when the product has none.</summary>
    public DateTimeOffset? LoadedAt(DataProduct product) =>
        catalog.TryGet(ProductSource.CacheKey(product.Schema, product.Name), out var meta) && meta is not null && ProductResultBinding.Matches(product, meta.DefinitionBinding)
            ? meta.LastRefreshedAt
            : null;

    /// <summary>Removes a cached result that was loaded under another definition (or none): it is never served, not even as a stale fallback.</summary>
    private async Task DropMismatchedAsync(DataProduct product, TableIdentifier key, bool recheck = false, CancellationToken ct = default)
    {
        if (!catalog.TryGet(key, out var meta) || meta is null || ProductResultBinding.Matches(product, meta.DefinitionBinding))
        {
            return;
        }

        // a reader may hold a product row from before a change that a load has already served: it never evicts the newer result
        if (recheck && await products.GetProductAsync(product.Schema, product.Name, ct).ConfigureAwait(false) is { } fresh
            && ProductResultBinding.Matches(fresh, meta.DefinitionBinding))
        {
            return;
        }

        catalog.Remove(key);
        try
        {
            await store.EvictAsync(key, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning("Evicting the result of an earlier definition of data product {Product} failed ({ExceptionType}).", $"{product.Schema}.{product.Name}", ex.GetType().Name);
        }
    }

    /// <summary>
    /// The limits of a load: the product limit lowered to the global cap (a zero means no limit on that side). A product without a runtime
    /// limit gets the default runtime (<see cref="ProductLoadCaps.DefaultRuntimeSeconds"/>, capped too): a load holds a source connection
    /// and its read locks for its whole runtime.
    /// </summary>
    internal static ProductLimits EffectiveLimits(ProductLimits product, ProductLoadCaps caps) => new(
        Cap(product.MaxRows, caps.MaxRows),
        Cap(product.MaxBytes, caps.MaxBytes),
        (int)Cap(product.MaxRuntimeSeconds > 0 ? product.MaxRuntimeSeconds : caps.DefaultRuntimeSeconds, caps.MaxRuntimeSeconds));

    /// <summary>
    /// Ends in-flight loads when the host stops. Loads run on their own token (a waiter that gives up never cancels the shared load), so
    /// without it a shutdown would wait for, or abandon, a load that still holds a source connection.
    /// </summary>
    public CancellationToken ShutdownToken { get; init; }

    /// <summary>The global caps of a load: fixed limits of the gateway, not configuration (tests set them per instance).</summary>
    internal ProductLoadCaps Caps { get; init; } = ProductLoadCaps.Default;

    /// <summary>Maximum time a read flight waits when another cluster node holds the load lease.</summary>
    internal TimeSpan LeaseWaitTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Delay between lease/catalog checks while waiting on another node's load.</summary>
    internal TimeSpan LeasePollInterval { get; init; } = TimeSpan.FromMilliseconds(25);

    private static long Cap(long requested, long cap) => cap <= 0 ? requested : requested <= 0 ? cap : Math.Min(requested, cap);

    /// <summary>
    /// Loads the product now (schedule trigger, manual load, on-demand miss, live query). Runs only the current definition: a caller
    /// that holds an older revision, or a stored definition that does not match its hash, is refused.
    /// </summary>
    public Task<ProductResult> LoadAsync(DataProduct requested, CancellationToken ct = default) => LoadAsync(requested, ProductLoadTrigger.Manual, ct);

    /// <summary>The load history of products (KPI views); null writes none.</summary>
    public ProductLoadHistory? History { get; init; }

    /// <summary>As <see cref="LoadAsync(DataProduct, CancellationToken)"/>, naming what started the load for the load history.</summary>
    public async Task<ProductResult> LoadAsync(DataProduct requested, ProductLoadTrigger trigger, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(requested);
        var current = await products.GetProductAsync(requested.Schema, requested.Name, ct).ConfigureAwait(false);
        if (current is null || current.Status == DataProductStatus.Retired || current.Kind != DataProductKind.View)
        {
            throw new ProductLoadException(ProductErrorCodes.Unavailable);
        }

        if (!string.Equals(current.DefinitionHash, requested.DefinitionHash, StringComparison.Ordinal) ||
            !string.Equals(ProductDefinitions.Hash(current.Definition), current.DefinitionHash, StringComparison.Ordinal))
        {
            throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
        }

        var key = ProductSource.CacheKey(current.Schema, current.Name);
        var limits = EffectiveLimits(current.Limits, Caps);
        var runtime = TimeSpan.FromSeconds(limits.MaxRuntimeSeconds > 0 ? limits.MaxRuntimeSeconds : ProductLoadCaps.FallbackRuntimeSeconds);
        var held = await cluster.TryAcquireLeaseAsync($"product-load:{key}", runtime + LeaseSlack, ct).ConfigureAwait(false)
            ?? throw new ProductLoadException(ProductErrorCodes.LoadInProgress);
        await using var lease = held;

        var started = _time.GetUtcNow();
        _lastAttempt[key] = (started, ProductResultBinding.OfAttempt(current));
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(runtime);
            // every run re-checks that the base objects are still active; a retired or deactivated one makes the product invalid
            if (baseObjects is not null && !await baseObjects.AllActiveAsync(current.BaseObjects, timeout.Token).ConfigureAwait(false))
            {
                throw new ProductLoadException(ProductErrorCodes.BaseObjectInactive);
            }

            current = await EscalateColumnClassesAsync(current, timeout.Token).ConfigureAwait(false);
            _lastAttempt[key] = (started, ProductResultBinding.OfAttempt(current));
            await DropMismatchedAsync(current, key, ct: timeout.Token).ConfigureAwait(false);
            var result = await StageAsync(current, key, limits, started, timeout.Token).ConfigureAwait(false);
            _backoff.Succeeded(key);
            await SetStatusAsync(current, DataProductStatus.Active, ct).ConfigureAwait(false);
            var rowsLoaded = catalog.TryGet(key, out var m) ? m?.RowCount : null;
            await audit.RecordRequiredAsync(Entry(AuditEventTypes.ProductLoaded, current, new { rows = rowsLoaded }, started), ct).ConfigureAwait(false);
            usage?.RecordLoad(current.Id, true, rowsLoaded ?? 0, (long)(_time.GetUtcNow() - started).TotalMilliseconds);
            if (History is { } history)
            {
                await history.RecordAsync(current.Id, trigger, started, rowsLoaded, catalog.TryGet(key, out var loadedMeta) ? loadedMeta?.SizeInBytes : null, null, CancellationToken.None).ConfigureAwait(false);
            }

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            var code = ex switch
            {
                ProductLoadException known => known.Code,
                OperationCanceledException => ProductErrorCodes.LimitExceeded, // the runtime limit
                _ => ProductErrorCodes.LoadFailed
            };
            logger?.LogWarning("Data product load failed with {Code} ({ExceptionType}).", code, ex.GetType().Name);
            var lasting = ProductLoadBackoff.IsLasting(code, ex);
            await RecordFailedStatusAsync(current, key, code, lasting, ct).ConfigureAwait(false);
            usage?.RecordLoad(current.Id, false, 0, 0);
            if (History is { } failedHistory)
            {
                await failedHistory.RecordAsync(current.Id, trigger, started, null, null, code, CancellationToken.None).ConfigureAwait(false);
            }

            await audit.RecordBestEffortAsync(Entry(AuditEventTypes.ProductLoadFailed, current, new { code, lasting }, started), ct).ConfigureAwait(false);
            throw ex as ProductLoadException ?? new ProductLoadException(code);
        }
    }

    /// <summary>
    /// The previous result stays. Only a read loads a live or onDemand product, so it stays readable (stale) without a result, and its status
    /// is written once per row of failures: one node that fails while others load must not rewrite product and catalog on every attempt. A
    /// scheduled product without a result is invalid until the schedule loads it, and every product is while a base object is inactive.
    /// </summary>
    private async Task RecordFailedStatusAsync(DataProduct current, TableIdentifier key, string code, bool lasting, CancellationToken ct)
    {
        if (code == ProductErrorCodes.DefinitionChanged)
        {
            return; // another writer changed the product during the load: nothing failed, the next read loads what is stored now
        }

        var record = _backoff.Failed(current, key, code, lasting);
        if (code == ProductErrorCodes.BaseObjectInactive || (current.Load.Mode == LoadMode.Schedule && LoadedAt(current) is null))
        {
            await SetStatusAsync(current, DataProductStatus.Invalid, ct).ConfigureAwait(false);
        }
        else if (record || current.Load.Mode == LoadMode.Schedule || current.Status == DataProductStatus.Invalid)
        {
            await SetStatusAsync(current, DataProductStatus.Stale, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// The product with the classes its columns have by the classifications of now. A base column that was classified after the last load
    /// protects the cached rows from the next read on, not only from the next load on: the stricter class is stored, and the result (same
    /// definition, same rows) stays usable for decisions that know it. When the masks of the source columns changed, the stored values were
    /// masked by other rules: the result keeps its old binding and is not served any more.
    /// </summary>
    internal async Task<DataProduct> WithCurrentClassesAsync(DataProduct product, CancellationToken ct)
    {
        var current = await EscalateColumnClassesAsync(product, ct).ConfigureAwait(false);
        if (!ReferenceEquals(current, product)
            && catalog.TryGet(ProductSource.CacheKey(product.Schema, product.Name), out var meta) && meta is not null
            && ProductResultBinding.Matches(product, meta.DefinitionBinding)
            && string.Equals(current.DefinitionHash, product.DefinitionHash, StringComparison.Ordinal)
            && ProductResultBinding.SameSourceProtection(current, product))
        {
            catalog.TryReplace(meta, meta with { DefinitionBinding = ProductResultBinding.Of(current) });
        }

        return current;
    }

    /// <summary>
    /// Every load takes the current classifications of the base columns (global and local) into account: a column of the product that now
    /// derives from a protected base column is stored as <c>PiiMasked</c> before the result is loaded.
    /// </summary>
    private async Task<DataProduct> EscalateColumnClassesAsync(DataProduct current, CancellationToken ct)
    {
        if (escalator is null || current.Columns.Count == 0)
        {
            return current;
        }

        var escalated = await escalator.EscalateAsync(current.Columns, ct).ConfigureAwait(false);
        if (ReferenceEquals(escalated, current.Columns))
        {
            return current;
        }

        var updated = current with { Columns = escalated, UpdatedAt = _time.GetUtcNow(), Version = current.Version + 1 };
        var outcome = await products.ReplaceProductAsync(updated, current.Version, null, ct).ConfigureAwait(false);
        if (outcome.Status != ProductWriteStatus.Replaced)
        {
            throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
        }

        var stored = outcome.Product ?? updated;
        await ReprojectAsync(stored, ct).ConfigureAwait(false);
        return stored;
    }

    private async Task<ProductResult> StageAsync(DataProduct product, TableIdentifier key, ProductLimits limits, DateTimeOffset started, CancellationToken ct)
    {
        var query = await runner.RunAsync(new ProductDefiner(product, limits), ct).ConfigureAwait(false);
        var counter = new Counter();
        var epoch = started.ToUnixTimeMilliseconds();
        string shadow;
        try
        {
            shadow = await store.StageShadowGenerationAsync(key, epoch, query.Columns, Limited(query.Rows, limits, counter, ct), ct).ConfigureAwait(false);
        }
        catch
        {
            await store.DropGenerationAsync(key, epoch, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        var expires = ProductFreshness.RetainUntil(product.Load, started);
        var meta = await store.SwapActiveGenerationAsync(key, epoch, shadow, counter.Rows, counter.Bytes, expires, replaceWithEmpty: true, ct).ConfigureAwait(false);
        catalog.Upsert(meta with
        {
            CachedColumns = query.Columns, IsHealthy = true, LastError = null, LastRefreshedAt = started, ExpiresAt = expires,
            DefinitionBinding = ProductResultBinding.Of(product)
        });
        return new ProductResult(key, started, false);
    }

    private sealed class Counter
    {
        public long Rows;
        public long Bytes;
    }

    private static async IAsyncEnumerable<IReadOnlyList<object?>> Limited(
        IAsyncEnumerable<IReadOnlyList<object?>> rows, ProductLimits limits, Counter counter, [EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var row in rows.WithCancellation(ct).ConfigureAwait(false))
        {
            counter.Rows++;
            counter.Bytes += row.Sum(static v => v switch { null => 1L, string s => s.Length * 2L, byte[] b => b.Length, _ => 8L });
            if ((limits.MaxRows > 0 && counter.Rows > limits.MaxRows) || (limits.MaxBytes > 0 && counter.Bytes > limits.MaxBytes))
            {
                throw new ProductLoadException(ProductErrorCodes.LimitExceeded);
            }

            yield return row;
        }
    }

    /// <summary>
    /// The result a read of <paramref name="product"/> is served from. <c>live</c> refreshes after <see cref="ProductFreshness.LiveMinFreshnessWindow"/>,
    /// one load at a time (concurrent callers share it); <c>onDemand</c> loads on the first access and after ttl expiry, one load at a time
    /// (concurrent callers share it); <c>schedule</c> serves the last scheduled load. A result older than <c>MaxStaleness</c> is never served (<c>PRODUCT_STALE</c>).
    /// After a failed load of <c>live</c> or <c>onDemand</c> the next read after its pause (<see cref="ProductLoadBackoff"/>) loads again.
    /// </summary>
    public async Task<ProductResult> GetResultAsync(DataProduct product, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var key = ProductSource.CacheKey(product.Schema, product.Name);
        _lastAccess[key] = _time.GetUtcNow();
        if (product.Load.Mode == LoadMode.OnDemand)
        {
            _tracked[key] = (product.Schema, product.Name);
        }

        await DropMismatchedAsync(product, key, recheck: true, ct: ct).ConfigureAwait(false);
        var state = StateOf(product, key, out var loadedAt);
        if (state == ProductFreshnessState.Fresh)
        {
            await EnsureBaseObjectsActiveAsync(product, ct).ConfigureAwait(false);
            return new ProductResult(key, loadedAt!.Value, false);
        }

        if (product.Load.Mode == LoadMode.Schedule)
        {
            return state switch
            {
                ProductFreshnessState.NotLoaded => throw new ProductLoadException(ProductErrorCodes.Unavailable),
                ProductFreshnessState.TooStale => throw new ProductLoadException(ProductErrorCodes.Stale),
                _ => await StaleResultAsync(product, key, loadedAt!.Value, ct).ConfigureAwait(false)
            };
        }

        return await SingleFlightAsync(product, key, loadedAt, ct).ConfigureAwait(false);
    }

    /// <summary>A cached result is never served once a base object was deactivated: the product turns invalid and the read fails like any unavailable product.</summary>
    private async Task EnsureBaseObjectsActiveAsync(DataProduct product, CancellationToken ct)
    {
        if (baseObjects is null || await baseObjects.AllActiveAsync(product.BaseObjects, ct).ConfigureAwait(false))
        {
            return;
        }

        var current = await products.GetProductAsync(product.Schema, product.Name, ct).ConfigureAwait(false);
        if (current is not null && current.Status != DataProductStatus.Retired)
        {
            await SetStatusAsync(current, DataProductStatus.Invalid, ct).ConfigureAwait(false);
        }

        throw new ProductLoadException(ProductErrorCodes.BaseObjectInactive);
    }

    private async Task<ProductResult> SingleFlightAsync(DataProduct product, TableIdentifier key, DateTimeOffset? loadedAt, CancellationToken ct)
    {
        try
        {
            if (_backoff.Active(product, key) is { } code)
            {
                throw new ProductLoadException(code);
            }

            // the load itself must not die with the first waiter that cancels: it runs on its own token, waiters only stop waiting
            var flight = _inFlight.GetOrAdd((key, ProductResultBinding.Of(product)), id => new Lazy<Task<ProductResult>>(() => RunFlightAsync(product, id)));
            return await flight.Value.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (ProductLoadException ex) when (loadedAt is not null &&
                                              ex.Code is not (ProductErrorCodes.Unavailable or ProductErrorCodes.DefinitionChanged or ProductErrorCodes.BaseObjectInactive))
        {
            // a failed reload serves the last result, marked stale, while MaxStaleness allows it
            return ProductFreshness.Evaluate(product, loadedAt, _time.GetUtcNow()) != ProductFreshnessState.TooStale
                ? await StaleResultAsync(product, key, loadedAt.Value, ct).ConfigureAwait(false)
                : throw new ProductLoadException(ProductErrorCodes.Stale);
        }
    }

    private async Task<ProductResult> StaleResultAsync(DataProduct product, TableIdentifier key, DateTimeOffset loadedAt, CancellationToken ct)
    {
        await EnsureBaseObjectsActiveAsync(product, ct).ConfigureAwait(false);
        return new ProductResult(key, loadedAt, true);
    }

    private async Task<ProductResult> RunFlightAsync(DataProduct product, (TableIdentifier Key, string Binding) flight)
    {
        var key = flight.Key;
        try
        {
            var clockStart = _time.GetUtcNow();
            var wallStart = Environment.TickCount64;
            var retrying = false;
            while (true)
            {
                if (retrying && await TryReadFreshResultAsync(product, key).ConfigureAwait(false) is { } alreadyShared)
                {
                    return alreadyShared;
                }

                try
                {
                    return await LoadAsync(product, ProductLoadTrigger.Demand, ShutdownToken).ConfigureAwait(false);
                }
                catch (ProductLoadException ex) when (ex.Code == ProductErrorCodes.LoadInProgress)
                {
                    if (await TryReadFreshResultAsync(product, key).ConfigureAwait(false) is { } shared)
                    {
                        return shared;
                    }

                    var clockElapsed = _time.GetUtcNow() - clockStart;
                    var wallElapsed = TimeSpan.FromMilliseconds(Environment.TickCount64 - wallStart);
                    if (clockElapsed >= LeaseWaitTimeout || wallElapsed >= LeaseWaitTimeout)
                    {
                        throw;
                    }

                    retrying = true;
                    await Task.Delay(LeasePollInterval, ShutdownToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _inFlight.TryRemove(flight, out Lazy<Task<ProductResult>>? _);
        }
    }

    private async Task<ProductResult?> TryReadFreshResultAsync(DataProduct product, TableIdentifier key)
    {
        if (!catalog.TryGet(key, out var meta) || meta is null)
        {
            return null;
        }

        if (!ProductResultBinding.Matches(product, meta.DefinitionBinding))
        {
            return null;
        }

        var at = meta.LastRefreshedAt;

        var current = await products.GetProductAsync(product.Schema, product.Name, CancellationToken.None).ConfigureAwait(false);
        if (current is null || current.Status == DataProductStatus.Retired || current.Kind != DataProductKind.View)
        {
            throw new ProductLoadException(ProductErrorCodes.Unavailable);
        }

        if (!string.Equals(current.DefinitionHash, product.DefinitionHash, StringComparison.Ordinal) ||
            !string.Equals(ProductDefinitions.Hash(current.Definition), current.DefinitionHash, StringComparison.Ordinal))
        {
            throw new ProductLoadException(ProductErrorCodes.DefinitionChanged);
        }

        if (ProductFreshness.Evaluate(current, at, _time.GetUtcNow()) != ProductFreshnessState.Fresh)
        {
            return null;
        }

        await EnsureBaseObjectsActiveAsync(current, CancellationToken.None).ConfigureAwait(false);
        return new ProductResult(key, at, false);
    }

    private ProductFreshnessState StateOf(DataProduct product, TableIdentifier key, out DateTimeOffset? loadedAt)
    {
        loadedAt = LoadedAt(product);
        return ProductFreshness.Evaluate(product, loadedAt, _time.GetUtcNow());
    }

    /// <summary>The <c>onDemand</c> products this process served since its start (the candidates of the idle drop; a result nobody reads here is not tracked).</summary>
    public IReadOnlyList<(string Schema, string Name)> TrackedOnDemand() => [.. _tracked.Values];

    /// <summary>Drops the results of <c>onDemand</c> products that no read touched for their idle period. Returns the number dropped.</summary>
    public async Task<int> DropIdleAsync(IReadOnlyList<DataProduct> candidates, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();
        var dropped = 0;
        foreach (var product in candidates.Where(static p => p.Load is { Mode: LoadMode.OnDemand, IdleDropMinutes: > 0 }))
        {
            var key = ProductSource.CacheKey(product.Schema, product.Name);
            var last = _lastAccess.TryGetValue(key, out var t) ? t : (catalog.TryGet(key, out var m) && m is not null ? m.LastRefreshedAt : now);
            if (now - last > TimeSpan.FromMinutes(product.Load.IdleDropMinutes) && catalog.Remove(key))
            {
                try
                {
                    await store.EvictAsync(key, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // one failing product never blocks the others; the type only, a store message can carry values
                    logger?.LogWarning("Dropping the idle result of data product {Product} failed ({ExceptionType}).", $"{product.Schema}.{product.Name}", ex.GetType().Name);
                    continue;
                }

                _lastAccess.TryRemove(key, out _);
                _tracked.TryRemove(key, out _);
                dropped++;
                await audit.RecordBestEffortAsync(Entry(AuditEventTypes.ProductIdleDropped, product, new { idleMinutes = product.Load.IdleDropMinutes }, now), ct).ConfigureAwait(false);
            }
        }

        return dropped;
    }

    private async Task SetStatusAsync(DataProduct current, DataProductStatus status, CancellationToken ct)
    {
        if (current.Status == status)
        {
            return;
        }

        var outcome = await products.ReplaceProductAsync(current with { Status = status, UpdatedAt = _time.GetUtcNow() }, current.Version, null, ct).ConfigureAwait(false);
        if (outcome.Status != ProductWriteStatus.Replaced)
        {
            logger?.LogInformation("The product changed while it was loaded; the load status was not recorded.");
            return;
        }

        await ReprojectAsync(outcome.Product ?? current with { Status = status }, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Exposure follows <see cref="ProductFreshness.IsExposable"/>: a product that turned invalid (or stale beyond MaxStaleness) is deactivated
    /// in the catalog at once (the catalog write publishes a restrictive change immediately). A failure is logged: the read path denies on its own.
    /// </summary>
    private async Task ReprojectAsync(DataProduct product, CancellationToken ct)
    {
        if (catalogStore is null)
        {
            return;
        }

        _deactivated.TryRemove(ProductSource.CacheKey(product.Schema, product.Name), out _);

        try
        {
            await catalogStore.PersistAsync(product, LoadedAt(product), ct).ConfigureAwait(false);
            await AuditReprojectAsync(product, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning("The catalog object of data product {Product} could not be re-projected ({ExceptionType}).", $"{product.Schema}.{product.Name}", ex.GetType().Name);
        }
    }

    private Task AuditReprojectAsync(DataProduct product, CancellationToken ct) =>
        audit.RecordAsync(
            Entry(AuditEventTypes.ProductReprojected, product, new { exposed = ProductFreshness.IsExposable(product, LoadedAt(product), _time.GetUtcNow()), status = product.Status.ToString() }, _time.GetUtcNow()),
            ct);

    /// <summary>
    /// Makes an invalid <c>live</c> or <c>onDemand</c> product readable again once all its base objects are active. Only a read loads such a
    /// product, and reads of an invalid one are denied. Nothing is loaded here: the product is stale until its next read.
    /// </summary>
    public async Task ReopenAsync(DataProduct product, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        if (product is { Kind: DataProductKind.View, Status: DataProductStatus.Invalid, Load.Mode: not LoadMode.Schedule }
            && (baseObjects is null || await baseObjects.AllActiveAsync(product.BaseObjects, ct).ConfigureAwait(false)))
        {
            await SetStatusAsync(product, DataProductStatus.Stale, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Deactivates the catalog object of stale products whose last result aged past <c>MaxStaleness</c> without any load attempt (no status
    /// transition would). Once per product until its next transition; a failure is retried on the next tick.
    /// </summary>
    public async Task ReprojectAgedAsync(IReadOnlyList<DataProduct> candidates, CancellationToken ct = default)
    {
        if (catalogStore is null)
        {
            return;
        }

        var now = _time.GetUtcNow();
        foreach (var product in candidates)
        {
            var key = ProductSource.CacheKey(product.Schema, product.Name);
            if (product.Status != DataProductStatus.Stale || ProductFreshness.IsExposable(product, LoadedAt(product), now) || !_deactivated.TryAdd(key, true))
            {
                continue;
            }

            try
            {
                await catalogStore.PersistAsync(product, LoadedAt(product), ct).ConfigureAwait(false);
                await AuditReprojectAsync(product, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deactivated.TryRemove(key, out _);
                logger?.LogWarning("The catalog object of data product {Product} could not be re-projected ({ExceptionType}).", $"{product.Schema}.{product.Name}", ex.GetType().Name);
            }
        }
    }

    /// <summary>Records a failure of a worker tick for one product (best effort, code only).</summary>
    public Task AuditFailureAsync(DataProduct product, string code, CancellationToken ct = default) =>
        audit.RecordBestEffortAsync(Entry(AuditEventTypes.ProductLoadFailed, product, new { code }, _time.GetUtcNow()), ct);

    private AuditLogEntry Entry(string eventType, DataProduct product, object details, DateTimeOffset at) => new()
    {
        EventType = eventType,
        ActorSid = new Sid("system:product-load"),
        TargetTable = $"products.{product.Schema}.{product.Name}",
        Decision = "ALLOW",
        DetailsJson = JsonSerializer.Serialize(new { productId = product.Id, definitionHash = product.DefinitionHash, mode = product.Load.Mode.ToString(), detail = details }),
        OccurredAt = at
    };
}

/// <summary>
/// Global caps of a data product load (0 = no cap): a product limit above a cap is lowered to the cap. <paramref name="DefaultRuntimeSeconds"/>
/// is the runtime limit of a product that sets none.
/// </summary>
internal sealed record ProductLoadCaps(long MaxRows, long MaxBytes, int MaxRuntimeSeconds, int DefaultRuntimeSeconds = ProductLoadCaps.FallbackRuntimeSeconds)
{
    /// <summary>Runtime limit of a product without <c>maxRuntimeSeconds</c>, and the hard fallback when every cap is off.</summary>
    public const int FallbackRuntimeSeconds = 300;

    public static ProductLoadCaps Default { get; } = new(10_000_000, 2L * 1024 * 1024 * 1024, 900);
}
