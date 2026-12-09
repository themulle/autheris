#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Audit;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Products;
using Autheris.Application.State;
using Autheris.Domain.Model;
using NSubstitute;
using TrinoSqlEngine;

namespace Autheris.Tests.Unit.Products;

/// <summary>Tenant-scoped in-memory product store with the version semantics of the SQL store.</summary>
internal sealed class InMemoryDataProductRepository : IDataProductRepository, IOnDemandProductStore
{
    private readonly Dictionary<(string Tenant, string Schema, string Name), DataProduct> _products = [];
    private readonly Dictionary<(string Tenant, Guid Product), List<DataProductVersion>> _versions = [];

    /// <summary>Number of keyed product lookups, so a test can prove a request was refused before any lookup.</summary>
    public int GetProductCalls { get; private set; }

    public Task<DataProduct?> GetProductAsync(TenantId tenant, string schema, string name, CancellationToken ct = default)
    {
        GetProductCalls++;
        return Task.FromResult(_products.GetValueOrDefault((tenant.Value, schema, name)));
    }

    public Task<DataProduct?> GetProductByIdAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
        Task.FromResult(_products.Values.FirstOrDefault(p => p.Tenant == tenant && p.Id == productId));

    public Task<IReadOnlyList<DataProduct>> ListProductsAsync(TenantId tenant, string? afterKey, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<DataProduct>>(_products.Values.Where(p => p.Tenant == tenant)
            .OrderBy(p => p.Schema, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal)
            .Where(p => afterKey is null || string.CompareOrdinal($"{p.Schema}/{p.Name}", afterKey) > 0).Take(limit).ToList());

    public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default)
    {
        var ordered = _products.Values.Where(p => p.Kind == DataProductKind.View && p.Load.Mode == LoadMode.Schedule && p.Status != DataProductStatus.Retired)
            .OrderBy(p => p.Tenant.Value, StringComparer.Ordinal).ThenBy(p => p.Schema, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal);
        var page = ordered.Where(p => after is null || string.CompareOrdinal($"{p.Tenant.Value}/{p.Schema}/{p.Name}", $"{after.Tenant.Value}/{after.Schema}/{after.Name}") > 0).Take(limit).ToList();
        return Task.FromResult<IReadOnlyList<DataProduct>>(page);
    }

    public Task<IReadOnlyList<DataProduct>> ListOnDemandProductsAsync(DataProduct? after, int limit, CancellationToken ct = default)
    {
        var ordered = _products.Values.Where(p => p.Kind == DataProductKind.View && p.Load.Mode == LoadMode.OnDemand && p.Status != DataProductStatus.Retired)
            .OrderBy(p => p.Tenant.Value, StringComparer.Ordinal).ThenBy(p => p.Schema, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal);
        var page = ordered.Where(p => after is null || string.CompareOrdinal($"{p.Tenant.Value}/{p.Schema}/{p.Name}", $"{after.Tenant.Value}/{after.Schema}/{after.Name}") > 0).Take(limit).ToList();
        return Task.FromResult<IReadOnlyList<DataProduct>>(page);
    }

    public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default)
    {
        var key = (product.Tenant.Value, product.Schema, product.Name);
        if (!_products.TryAdd(key, product))
        {
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.AlreadyExists));
        }

        _versions[(product.Tenant.Value, product.Id)] = [firstRevision];
        return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Created, product));
    }

    public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default)
    {
        var key = (product.Tenant.Value, product.Schema, product.Name);
        if (!_products.TryGetValue(key, out var current))
        {
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.NotFound));
        }

        if (current.Version != expectedVersion)
        {
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.VersionMismatch));
        }

        var stored = product with { Version = expectedVersion + 1 };
        _products[key] = stored;
        if (definitionRevision is not null)
        {
            _versions[(product.Tenant.Value, product.Id)].Add(definitionRevision with { Version = stored.Version });
        }

        return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Replaced, stored));
    }

    public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<DataProductVersion>>(_versions.GetValueOrDefault((tenant.Value, productId)) ?? []);

    public Task<bool> DeleteCreatedProductAsync(TenantId tenant, Guid productId, int expectedVersion, CancellationToken ct = default)
    {
        var match = _products.FirstOrDefault(kv => kv.Key.Tenant == tenant.Value && kv.Value.Id == productId && kv.Value.Version == expectedVersion && kv.Value.Status != DataProductStatus.Retired);
        if (match.Value is null)
        {
            return Task.FromResult(false);
        }

        _products.Remove(match.Key);
        _versions.Remove((tenant.Value, productId));
        return Task.FromResult(true);
    }

    /// <summary>Makes every revert throw, simulating a store outage during a compensating rollback.</summary>
    public bool FailReverts { get; set; }

    public Task<bool> RevertReplacedProductAsync(TenantId tenant, DataProduct previous, int expectedVersion, int? removeVersion = null, CancellationToken ct = default)
    {
        if (FailReverts)
        {
            throw new InvalidOperationException("product store down");
        }

        var key = (tenant.Value, previous.Schema, previous.Name);
        if (!_products.TryGetValue(key, out var current) || current.Id != previous.Id || current.Version != expectedVersion)
        {
            return Task.FromResult(false);
        }

        _products[key] = previous with { Tenant = tenant };
        if (removeVersion is { } versionToDelete && _versions.TryGetValue((tenant.Value, previous.Id), out var list))
        {
            list.RemoveAll(v => v.Version == versionToDelete);
        }

        return Task.FromResult(true);
    }
}

internal sealed class RecordingAuditWriter : IAuditWriter
{
    public List<AuditLogEntry> Entries { get; } = [];

    /// <summary>When set, recording an entry of this event type throws (nothing is recorded).</summary>
    public string? FailOnEventType { get; set; }

    public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
    {
        if (FailOnEventType is not null && entry.EventType == FailOnEventType)
        {
            throw new InvalidOperationException("Simulated audit outage.");
        }

        Entries.Add(entry);
        return Task.CompletedTask;
    }

    public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);

    public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
}

/// <summary>Lease double that is never lost.</summary>
internal sealed class StubLease : IDistributedLease
{
    public string ResourceKey => "stub";

    public long Token => 1;

    public CancellationToken LeaseLost => CancellationToken.None;

    public DateTimeOffset LastConfirmedAt => DateTimeOffset.UnixEpoch;

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

/// <summary>Disposable that does nothing.</summary>
internal sealed class NoopDisposable : IDisposable
{
    public void Dispose()
    {
    }
}

/// <summary>Product-only catalog writer double; applies the same identity guard as the SQL writer.</summary>
internal sealed class RecordingCatalogObjectWriter : IProductCatalogObjectWriter
{
    public List<TableMetadata> Written { get; } = [];

    public Task<TableMetadata> UpsertAsync(TenantId tenant, TableMetadata metadata, CancellationToken ct = default)
    {
        ProductSource.EnsureProductObject(tenant, metadata);
        Written.Add(metadata);
        return Task.FromResult(metadata);
    }
}

/// <summary>Records the projected catalog object of every persisted product; <see cref="Fail"/> makes the next persists throw.</summary>
internal sealed class RecordingCatalogStore : IProductCatalogStore
{
    public Dictionary<TableIdentifier, TableMetadata> Objects { get; } = [];

    public bool Fail { get; set; }

    /// <summary>When set, persists beyond this many successful ones throw.</summary>
    public int? FailAfterPersists { get; set; }

    private int _persists;

    public int Persists => _persists;

    public Func<DateTimeOffset> Now { get; set; } = () => DateTimeOffset.UnixEpoch;

    public Task PersistAsync(DataProduct product, CancellationToken ct = default) => PersistAsync(product, null, null, ct);

    public Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, CancellationToken ct = default) =>
        PersistAsync(product, loadedAt, procedure: null, ct);

    public Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, ProcedureDefinition? procedure, CancellationToken ct = default)
    {
        if (Fail || (FailAfterPersists is { } limit && _persists >= limit))
        {
            throw new InvalidOperationException("catalog down");
        }

        _persists++;

        var projected = ProductCatalogProjector.Project(product, loadedAt, Now(), procedure);
        Objects[projected.Identifier] = projected;
        return Task.CompletedTask;
    }
}

/// <summary>Wires the real services over in-memory stores: owners per table, a stored catalog with PII flags and a recording audit/outbox.</summary>
internal sealed class ProductHarness
{
    public static readonly TenantId Tenant = new("tenant-a");
    public static readonly Sid Alice = new("S-1-5-21-1001");
    public static readonly Sid Bob = new("S-1-5-21-1002");
    public static readonly Sid Carol = new("S-1-5-21-1003");
    public static readonly Sid Admin = new("S-1-5-21-9001");
    public static readonly Sid SyncIdentity = new("S-1-5-21-9002");

    public static readonly TableIdentifier Customers = new("crm", "public", "customers");
    public static readonly TableIdentifier Orders = new("crm", "public", "orders");
    public static readonly TableIdentifier Products = new("erp", "public", "items");

    public InMemoryDataProductRepository Store { get; } = new();

    /// <summary>The product cursor protector of the harness: real Data Protection with throw-away keys.</summary>
    public IProductCursorProtector Cursors { get; } = new Autheris.Api.Security.DataProtectionProductCursorProtector(new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider());

    public RecordingAuditWriter Audit { get; } = new();

    public IConsentEventOutbox Outbox { get; } = Substitute.For<IConsentEventOutbox>();

    public Dictionary<string, HashSet<TableIdentifier>> Owned { get; } = new(StringComparer.OrdinalIgnoreCase);


    public RecordingCatalogStore CatalogObjects { get; } = new();

    public ProductAuthorityService Authority { get; }

    public DataProductService Service { get; }

    /// <summary>A cluster state provider that grants every lease.</summary>
    public static IDistributedClusterStateProvider LeasingCluster()
    {
        var cluster = Substitute.For<IDistributedClusterStateProvider>();
        cluster.TryAcquireLeaseAsync(default!, default, default).ReturnsForAnyArgs(_ => new ValueTask<IDistributedLease?>(new StubLease()));
        return cluster;
    }

    public ProductHarness()
    {
        var ownership = Substitute.For<IContainerOwnership>();
        ownership.GetOwnedOrDelegatedTablesAsync(default, default!, default, default).ReturnsForAnyArgs(call =>
        {
            var sid = call.ArgAt<Sid>(0).Value;
            var requested = call.ArgAt<IReadOnlyCollection<TableIdentifier>>(1);
            IReadOnlySet<TableIdentifier> owned = Owned.TryGetValue(sid, out var set) ? requested.Where(set.Contains).ToHashSet() : new HashSet<TableIdentifier>();
            return Task.FromResult(owned);
        });
        ownership.GetAuthorizedApproverSidsForTableAsync(default, default, default).ReturnsForAnyArgs(call =>
        {
            var table = call.ArgAt<TableIdentifier>(0);
            IReadOnlySet<string> sids = Owned.Where(o => o.Value.Contains(table)).Select(o => o.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return Task.FromResult(sids);
        });

        var catalog = Substitute.For<IProductCatalogColumns>();
        catalog.GetColumnsAsync(default, default, default).ReturnsForAnyArgs(call => Task.FromResult(Columns(call.ArgAt<TableIdentifier>(1))));

        Authority = new ProductAuthorityService(ownership, Store);
        Service = new DataProductService(Store, Authority, catalog, FastSqlEngine.Default, ownership, Audit, Outbox, catalogStore: CatalogObjects, cursors: Cursors);
    }

    public static IReadOnlyList<CatalogColumnInfo>? Columns(TableIdentifier table) => table.TableName switch
    {
        "customers" => [new("id", "bigint", false), new("email", "varchar", true), new("segment", "varchar", false)],
        "orders" => [new("id", "bigint", false), new("customer_id", "bigint", false), new("total", "decimal", false)],
        "items" => [new("sku", "varchar", false), new("price", "decimal", false)],
        _ => null
    };

    public ProductCaller Caller(Sid sid, bool admin = false, bool viaSync = false) => new(sid, Tenant, admin, viaSync, admin);

    public ProductPutRequest Put(ProductCaller caller, string sql, Sid? owner = null, string name = "orders_view", DataProductKind kind = DataProductKind.View) =>
        new(caller, "sales", name, kind, sql, owner);

    public const string CustomerOrders = "SELECT o.id, o.total, c.segment FROM crm.public.orders o JOIN crm.public.customers c ON o.customer_id = c.id";
}
