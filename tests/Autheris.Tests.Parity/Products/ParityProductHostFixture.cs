using Autheris.Application.Products;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Parity.Dialects;
using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Seed;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Autheris.Tests.Parity.Products;

[CollectionDefinition(Name)]
public sealed class ParityProductCollection : ICollectionFixture<ParityProductHostFixture>
{
    public const string Name = "ParityProductHost";
}

/// <summary>
/// A data product the parity rows read: its identity in the catalog (<c>products.t_&lt;hash&gt;.&lt;schema&gt;__&lt;name&gt;</c>) and the
/// spelling of that identity on every channel.
/// </summary>
public sealed record ParityProduct(string Schema, string Name, string TenantSchema)
{
    public string Table => Schema + ProductSource.Separator + Name;

    public string ObjectName => $"{ProductSource.Name}.{TenantSchema}.{Table}";

    /// <summary>The tenant-neutral root query field a client of the product's tenant sends (#1776).</summary>
    public string GraphQlField => $"{ProductSource.Name}_{Schema}_{Name}";

    /// <summary>The root query field of the product in the shared GraphQL schema (its catalog identity; never a client name).</summary>
    public string GraphQlSchemaField => $"{ProductSource.Name}_{TenantSchema}_{Table}";

    public TableIdentifier Identifier => new(ProductSource.Name, TenantSchema, Table);
}

/// <summary>
/// Container host of the data product parity rows P1..P13 (block "products"): a PostgreSQL Testcontainers source <c>default</c>
/// (schema <c>public</c>), a second PostgreSQL database as source <c>second</c> (schema <c>public</c>), the table cache (memory tier), OData, WebSQL and governed procedures. Consent checks stay
/// ON (unlike every other parity host), so each cell is decided by the grants this fixture creates for the test caller. The products are created
/// through the production services after the host started; the stage-1 loads happen on that very host because the cached result lives in it.
/// Selected only by <c>Dialect=Container</c> (the <c>parity-nightly</c> job); it is never run locally.
/// </summary>
public sealed partial class ParityProductHostFixture : IAsyncLifetime, IParityHost
{
    /// <summary>Tenant of the test-auth client (<see cref="ParityHostSettings.CreateClient"/>).</summary>
    public const string TenantName = "tenant_parity";

    /// <summary>Identity of the test-auth client; every product grant names it.</summary>
    public const string ReaderSid = "S-1-5-PARITY";

    public const string ProductSchema = "parity";

    /// <summary>Copy of the sales table that only P4 reads; the base deny of that row never touches another row's base object.</summary>
    public const string DeniedBaseTable = "parity_sales_p4";

    private PostgreSqlContainer? _container;
    private string _workDir = string.Empty;
    private string _secondConnectionString = string.Empty;
    private string _govConnectionString = string.Empty;
    private WebApplicationFactory<Program>? _factory;
    private readonly Dictionary<string, ParityProduct> _products = new(StringComparer.Ordinal);

    public TenantId Tenant { get; } = new(TenantName);

    /// <summary>A product that was never created: the reference of the uniform "not found" answer.</summary>
    public ParityProduct Missing => Describe("p0_never_created");

    /// <summary>The seeded product of a row (<c>p1</c>..<c>p13</c>, procedures <c>p10</c> and <c>p11</c>).</summary>
    public ParityProduct this[string key]
    {
        get
        {
            RequireSeeded(key);
            return _products.TryGetValue(key, out var product) ? product : throw new KeyNotFoundException($"No seeded data product '{key}'.");
        }
    }

    /// <summary>Fails the calling row with the recorded reason when a seeding step of <paramref name="key"/> failed (nothing is swallowed: the fixture continues, the row fails).</summary>
    public void RequireSeeded(string key)
    {
        if (_failures.TryGetValue(key, out var reason))
        {
            reason += _notes.TryGetValue(key, out var note) ? " (also: " + note + ")" : string.Empty;
            throw new Xunit.Sdk.XunitException($"Fixture seeding of '{key}' failed, the row cannot run: {reason}");
        }
    }

    private readonly Dictionary<string, string> _failures = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _notes = new(StringComparer.Ordinal);

    /// <summary>The identity of a seeded product without the seeding check: for the rows whose decision does not depend on a successful seed.</summary>
    public ParityProduct Identity(string key) => _products.TryGetValue(key, out var product) ? product : throw new KeyNotFoundException($"No seeded data product '{key}'.");

    /// <summary>The product seeded for P9 may be refused at creation; both outcomes fail closed on every channel.</summary>
    public string P9Outcome { get; private set; } = "not seeded";

    public async Task InitializeAsync()
    {
        ParityRunGuard.EnsureEnabled();
        _workDir = Path.Combine(Path.GetTempPath(), "autheris-parity-products-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(_workDir, "procedures"));
        _govConnectionString = await ParityGovernanceDatabase.CreateAsync();
        _container = new PostgreSqlBuilder(TestImages.PostgreSql).Build();
        await _container.StartAsync();
        var connectionString = _container.GetConnectionString();
        await ParityPostgresHostFixture.SeedAsync(connectionString);
        await CreateProcedureObjectsAsync(connectionString);
        _secondConnectionString = await CreateSecondDatabaseAsync(connectionString);

        using (var seeding = NewHost(connectionString))
        {
            await ParityPostgresHostFixture.RegisterCatalogAsync(seeding);
            await ParityPostgresHostFixture.RegisterCatalogAsync(seeding, DeniedBaseTable);
            await ParityPostgresHostFixture.RegisterCatalogAsync(seeding, source: "second");
        }

        _factory = NewHost(connectionString);
        _ = _factory.Server;
        await SeedProductsAsync();
        await AwaitGraphQlSchemaAsync();
    }

    /// <summary>
    /// The GraphQL schema follows the catalog asynchronously (debounced change signal, then a rebuild that HotChocolate swaps in), so a query sent
    /// right after seeding can still hit a schema that lacks a product field and fail validation. Raise the catalog change and wait until the
    /// served schema holds the fields the GraphQL cells read. The wait is driven by executor-created events (no sleep, no per-request retry).
    /// A rebuild raised while seeding can already hold the first products but not the later ones, so the wait names every product a GraphQL cell
    /// reads as an existing field (#1827: P8 read a schema that held p1..p7 only).
    /// </summary>
    private async Task AwaitGraphQlSchemaAsync()
    {
        var required = GraphQlReadKeys
            .Where(k => _products.ContainsKey(k) && !_failures.ContainsKey(k))
            .Select(k => _products[k].GraphQlSchemaField)
            .ToArray();
        var events = Services.GetRequiredService<IRequestExecutorEvents>();
        var created = new SemaphoreSlim(0);

        // Subscribe before raising the change so no Created event is missed.
        using var subscription = events.Subscribe(new CreatedObserver(created));
        await Services.GetRequiredService<IEventBus>().PublishAsync<object>(Autheris.Application.Catalog.ICatalogVersionProvider.CatalogChangedEventChannel, 0);
        var provider = Services.GetRequiredService<IRequestExecutorProvider>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        string[] missing = required;
        while (true)
        {
            IRequestExecutor executor;
            try
            {
                executor = await provider.GetExecutorAsync(null, cts.Token);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                throw new TimeoutException($"The GraphQL executor was not built within 90 s (missing product fields [{string.Join(", ", missing)}]).");
            }

            var fields = executor.Schema.QueryType.Fields.Select(f => f.Name).ToHashSet(StringComparer.Ordinal);
            missing = required.Where(f => !fields.Contains(f)).ToArray();
            if (missing.Length == 0)
            {
                return;
            }

            try
            {
                await created.WaitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                throw new TimeoutException($"The GraphQL schema did not contain the product fields [{string.Join(", ", missing)}] within 90 s.");
            }
        }
    }

    /// <summary>The products whose GraphQL cells expect the field in the schema (allowed reads, the stale P8 and the GraphQL P13 product).</summary>
    internal static IReadOnlyList<string> GraphQlReadKeys { get; } = ["p1", "p2", "p4", "p5", "p6", "p7", "p8", P13Key("GraphQl")];

    private sealed class CreatedObserver(SemaphoreSlim created) : IObserver<RequestExecutorEvent>
    {
        public void OnNext(RequestExecutorEvent value)
        {
            if (value.Type == RequestExecutorEventType.Created)
            {
                created.Release();
            }
        }

        public void OnError(Exception error) { }

        public void OnCompleted() { }
    }

    public async Task DisposeAsync()
    {
        _factory?.Dispose();
        NpgsqlConnection.ClearAllPools();
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }

        try
        {
            Directory.Delete(_workDir, true);
        }
        catch (IOException)
        {
            // best effort
        }
    }

    public HttpClient CreateClient() =>
        ParityHostSettings.CreateClient(_factory ?? throw new InvalidOperationException("Host not started."), tenant: TenantName);

    internal IServiceProvider Services => (_factory ?? throw new InvalidOperationException("Host not started.")).Services;

    private ParityProduct Describe(string name) =>
        new(ProductSchema, name, Autheris.Application.Catalog.Semantic.SemanticVirtualTables.TenantSchema(Tenant));

    private WebApplicationFactory<Program> NewHost(string pgConnectionString) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        ParityHostSettings.Apply(b, _govConnectionString);
        // Grants must be evaluated: every other parity host bypasses consent checks. ParityHostSettings stays untouched for them.
        b.UseSetting("Gateway:Insecure:danger_bypass_consent_checks", "false");
        b.UseSetting("Gateway:DataSources:Connections:default:Provider", "PostgreSql");
        b.UseSetting("Gateway:DataSources:Connections:default:ConnectionString", pgConnectionString);
        b.UseSetting("Gateway:DataSources:Connections:default:DefaultSchema", ParityPostgresHostFixture.Schema);
        b.UseSetting("Gateway:DataSources:Connections:second:Provider", "PostgreSql");
        b.UseSetting("Gateway:DataSources:Connections:second:ConnectionString", _secondConnectionString);
        b.UseSetting("Gateway:DataSources:Connections:second:DefaultSchema", ParityPostgresHostFixture.Schema);
        b.UseSetting("Gateway:WebSql:Enabled", "true");
        b.UseSetting("Gateway:WebSql:AllowDml", "false");
        b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "default");
        b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
        b.UseSetting("Gateway:DataSources:Allowlist:0", "default");
        b.UseSetting("Gateway:DataSources:Allowlist:1", "second");
        // Products exist only where the table cache is enabled (the stage-1 result lives in it); the host wires it from this configuration.
        b.UseSetting("Gateway:TableCache:Enabled", "true");
        b.UseSetting("Gateway:TableCache:DefaultStorageTier", "Memory");
        b.UseSetting("Gateway:OData:Enabled", "true");
        b.UseSetting("Gateway:SqlEndpoints:Procedures:Enabled", "true");
        b.UseSetting("Gateway:SqlEndpoints:Procedures:Directory", Path.Combine(_workDir, "procedures"));
        b.UseSetting("Gateway:SqlEndpoints:Procedures:ConnectionName", "default");
        b.UseSetting("Gateway:SqlEndpoints:Procedures:AllowedSchemas:0", ParityPostgresHostFixture.Schema);
        // The schedule and idle-drop workers would race the explicit loads and back-dated results of the rows.
        b.ConfigureTestServices(services =>
        {
            CaptureProductLoadFailures(services);
            DropProductWorkers(services);
        });
    });

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _loadErrors = new(StringComparer.Ordinal);

    /// <summary>The recorded failure of the stage-1 query of a product (the load service reports a code only), or null.</summary>
    internal string? LoadError(string productName) => _loadErrors.TryGetValue(productName, out var text) ? text : null;

    /// <summary>
    /// Decorates the stage-1 query runner so the real exception of a failed load is on record (type, message and the first stack frames), because the load
    /// service itself keeps only a code; the fixture adds it to the message of a failed seeding step. The runner still runs the product definition exactly as the host wires it.
    /// </summary>
    private void CaptureProductLoadFailures(IServiceCollection services)
    {
        var descriptor = services.LastOrDefault(d => d.ServiceType == typeof(IProductQueryRunner));
        if (descriptor is null)
        {
            return;
        }

        services.Remove(descriptor);
        services.AddSingleton<IProductQueryRunner>(sp => new CapturingQueryRunner(new FederationProductQueryRunner(sp.GetRequiredService<IServiceScopeFactory>()), this));
    }

    private sealed class CapturingQueryRunner(IProductQueryRunner inner, ParityProductHostFixture fixture) : IProductQueryRunner
    {
        public async Task<ProductQueryResult> RunAsync(ProductDefiner definer, CancellationToken ct)
        {
            try
            {
                return await inner.RunAsync(definer, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var frames = (ex.StackTrace ?? string.Empty).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(3);
                var message = ex.Message.Length <= 400 ? ex.Message : ex.Message[..400] + "...";
                fixture._loadErrors[definer.Product.Name] = $"{ex.GetType().Name}: {message} | {string.Join(" | ", frames)}";
                throw;
            }
        }
    }

    private static void DropProductWorkers(IServiceCollection services)
    {
        foreach (var descriptor in services
                     .Where(d => d.ServiceType == typeof(IHostedService) &&
                                 (d.ImplementationType == typeof(ProductScheduleService) || d.ImplementationType == typeof(ProductIdleDropService)))
                     .ToList())
        {
            services.Remove(descriptor);
        }
    }

    /// <summary>The source <c>second</c>: another database on the same server holding <see cref="ParitySeed.SecondSales"/> in <c>public.parity_sales</c> (SQLite is no admitted dialect).</summary>
    private static async Task<string> CreateSecondDatabaseAsync(string serverConnectionString)
    {
        await using (var admin = new NpgsqlConnection(serverConnectionString))
        {
            await admin.OpenAsync();
            await using var create = admin.CreateCommand();
            create.CommandText = "CREATE DATABASE parity_second";
            await create.ExecuteNonQueryAsync();
        }

        var second = new NpgsqlConnectionStringBuilder(serverConnectionString) { Database = "parity_second" }.ConnectionString;
        await ParityPostgresHostFixture.SeedAsync(second, ParitySeed.SecondSales);
        return second;
    }

    /// <summary>The extra PostgreSQL objects: the P4 base table copy, a table function (P10, read) and a stored procedure (P11, write; not named <c>sp_*</c>: the procedure policy refuses system-style names).</summary>
    private static async Task CreateProcedureObjectsAsync(string connectionString)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"CREATE TABLE public.{DeniedBaseTable} AS SELECT * FROM public.parity_sales;" +
            "CREATE FUNCTION public.fn_parity_sales_by_region(p_region text) RETURNS TABLE (id integer, region text, qty integer) " +
            "LANGUAGE sql STABLE AS $$ SELECT s.id, s.region, s.qty FROM public.parity_sales s WHERE s.region = p_region ORDER BY s.id $$;" +
            "CREATE PROCEDURE public.proc_parity_touch_sale(p_id integer) LANGUAGE sql AS $$ UPDATE public.parity_sales SET note = note WHERE id = p_id $$;";
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>Back-dates the stage-1 result of a product (the cache metadata the freshness rules read) by <paramref name="age"/>; returns the new load time.</summary>
    internal DateTimeOffset BackdateResult(ParityProduct product, TimeSpan age)
    {
        var catalog = Services.GetRequiredService<ITableCacheCatalog>();
        var key = ProductSource.CacheKey(Tenant, product.Schema, product.Name);
        if (!catalog.TryGet(key, out var meta) || meta is null)
        {
            throw new InvalidOperationException($"Product '{product.Name}' has no cached result to back-date.");
        }

        var backdated = DateTimeOffset.UtcNow - age;
        catalog.Upsert(meta with { LastRefreshedAt = backdated, ExpiresAt = meta.ExpiresAt is null ? null : backdated });
        return backdated;
    }

    /// <summary>The load time of the current stage-1 result of a product, or null when it has none.</summary>
    internal DateTimeOffset? LoadedAt(ParityProduct product) =>
        Services.GetRequiredService<ITableCacheCatalog>().TryGet(ProductSource.CacheKey(Tenant, product.Schema, product.Name), out var meta) && meta is not null
            ? meta.LastRefreshedAt
            : null;
}
