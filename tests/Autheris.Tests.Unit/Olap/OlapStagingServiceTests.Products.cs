namespace Autheris.Tests.Unit.Olap;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Olap;
using Autheris.Application.Products;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Product tables on the OLAP channel: product-only reads are admitted under the default allowlist, everything else stays denied.</summary>
public sealed partial class OlapStagingServiceTests
{
    private const string GatewayDenied = "OLAP_CROSS_SOURCE_DENIED";
    private static readonly TableIdentifier ProductObject = ProductSource.ObjectOf("sales", "orders_view");
    private static readonly TableIdentifier ProductObjectB = ProductSource.ObjectOf("sales", "returns_view");

    private static TableMetadata ProductMeta(TableIdentifier id, string sourceName = ProductSource.Name) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = sourceName, SchemaName = id.Schema, TableName = id.TableName, IsActive = true, DataSourceType = DataSourceType.Sql },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "bigint" },
            new TableColumn { ColumnName = "email", DataType = "varchar" },
            new TableColumn { ColumnName = "segment", DataType = "varchar" }
        ]
    };

    private static TableAccessDecision AllClear(TableIdentifier id) =>
        TableAccessDecision.Allowed(id, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

    private static ClaimsPrincipal UserWithSid(string sid) =>
        new(new ClaimsIdentity([new Claim("user_sid", sid)], "Bearer"));

    private sealed class ProductFixture : IDisposable
    {
        private readonly ProductRowsConnection _cache = new(ProductRows());

        public OlapStagingService Sut { get; }

        public CapturingEngine Engine { get; } = new();

        public InMemoryTableMetadataRepository Metadata { get; }

        public IOptions<GatewayOptions> GatewayOptions { get; }

        public ITableCacheStore Store { get; }

        public ICrossDomainAccessResolver Resolver { get; }

        public SpyRegistry Registry { get; } = new();

        public SpyRouter? Router { get; }

        public SpyCost? Cost { get; }

        public List<OlapQueryRequest> Requests => Engine.Requests;

        public ProductFixture(
            Func<ClaimsPrincipal, TableIdentifier, TableAccessDecision>? decide = null,
            bool crossSourceEnabled = true,
            bool withRouter = true,
            bool withCostQuota = false,
            int crossSourceMaxTables = 5,
            int maxStagedRowsPerTable = 100_000,
            IEnumerable<TableMetadata>? extraTables = null)
        {
            Metadata = new InMemoryTableMetadataRepository([ProductMeta(ProductObject), ProductMeta(ProductObjectB), .. extraTables ?? []]);
            var meta = Metadata;
            Router = withRouter ? new SpyRouter() : null;
            Cost = withCostQuota ? new SpyCost() : null;
            var options = GatewayOptions = Options.Create(new GatewayOptions
            {
                DataSources = new SqlDataSourceOptions { Allowlist = ["sales", ProductSource.Name] },
                WebSql = new WebSqlOptions
                {
                    CrossSource = new CrossSourceOptions { Enabled = crossSourceEnabled, MaxTableCount = crossSourceMaxTables, AllowedTransports = ["WebSql", "Trino"] }
                },
                DuckDbOlap = new DuckDbOlapOptions { Enabled = true, MaxStagedRowsPerTable = maxStagedRowsPerTable }
            });
            Store = new CacheStore(_cache);
            Resolver = new FuncResolver(decide ?? ((_, id) => AllClear(id)));
            Sut = new OlapStagingService(
                Engine, meta, Registry, Resolver, StubColumnMaskingProvider.Asterisks, options,
                new InMemoryAuditWriter(), NullLogger<OlapStagingService>.Instance,
                new Autheris.Application.Federation.FederationGate(options), TrinoSqlEngine.FastSqlEngine.Default, new OlapRequestLimiter(options), Autheris.Tests.Common.Fakes.NoFederatedStaging.Instance,
                costQuota: Cost, productRouter: Router, productCache: Store, usageRecorder: new Autheris.Tests.Common.Fakes.RecordingUsageRecorder());
        }

        public Task<OlapStagingOutcome> RunAsync(ClaimsPrincipal user, string sql, params TableIdentifier[] tables) =>
            Sut.ExecuteAsync(user, Caller(), new OlapQueryCommand(sql, tables.Select(t => t.ToString()).ToList(), null), isDevelopment: false, "trace-p", CancellationToken.None);

        public Task<OlapStagingOutcome> RunAsync(params TableIdentifier[] tables) => RunAsync(User(), "SELECT 1", tables);

        public void Dispose() => _cache.Dispose();
    }

    private sealed class FuncResolver(Func<ClaimsPrincipal, TableIdentifier, TableAccessDecision> decide) : ICrossDomainAccessResolver
    {
        public Task<TableAccessDecision> ResolveAccessAsync(ClaimsPrincipal principal, TableIdentifier table, TableMetadata metadata, CancellationToken ct = default) =>
            Task.FromResult(decide(principal, table));
    }

    private sealed class CapturingEngine : IDuckDbOlapEngine
    {
        public List<OlapQueryRequest> Requests { get; } = [];

        public Task<OlapQueryResult> ExecuteOlapQueryAsync(OlapQueryRequest request, CancellationToken ct = default)
        {
            Requests.Add(request);
            return Task.FromResult(new OlapQueryResult(["x"], [new List<object?> { 1 }], 1, TimeSpan.FromMilliseconds(1)));
        }

        public Task<OlapQueryResult> ExecuteGeneratedAsync(GeneratedOlapQuery query, IReadOnlyList<OlapTableSource> sources, int? limit = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public void Dispose()
        {
        }
    }

    /// <summary>Registry that counts table lookups and answers with a default-sql connector when asked (a fallback a product must never reach).</summary>
    private sealed class SpyRegistry : IAutherisConnectorRegistry
    {
        private readonly Dictionary<TableIdentifier, IAutherisConnector> _byTable = [];

        public int TableLookups { get; private set; }

        public IAutherisConnector? Fallback { get; set; }

        public void ForTable(TableIdentifier table, IAutherisConnector connector) => _byTable[table] = connector;

        public bool TryGetConnectorForTable(TableIdentifier table, out IAutherisConnector? connector)
        {
            TableLookups++;
            connector = _byTable.TryGetValue(table, out var c) ? c : Fallback;
            return connector is not null;
        }

        public void RegisterConnector(string catalogName, IAutherisConnector connector) => throw new NotSupportedException();

        public void RegisterFactory(IAutherisConnectorFactory factory) => throw new NotSupportedException();

        public IAutherisConnector? GetConnector(string catalogName) => throw new NotSupportedException();

        public IReadOnlyCollection<IAutherisConnector> GetAllConnectors() => throw new NotSupportedException();
    }

    private sealed class SpyRouter : IProductResultRouter
    {
        public int Calls { get; private set; }

        public Task EnsureUnchangedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default) => Task.CompletedTask;

        public Task<TableCacheRoutingDecision> RouteAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(new TableCacheRoutingDecision(
                true, true, null,
                new TableCacheEntryMetadata(
                    table, TableCacheStorageTier.DuckDbDisk, "/p", "v_products", 1, DateTimeOffset.UtcNow, null, 3, 0,
                    null, true, null, ["id", "email", "segment"], null, TableCacheOfflinePolicy.FailClosed)));
        }
    }

    private sealed class SpyCost : IQueryCostQuota
    {
        public int AdmitCalls { get; private set; }

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            AdmitCalls++;
            throw new InvalidOperationException("not expected");
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) => Task.FromResult<CostQuotaResult?>(null);

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private static System.Data.DataTable ProductRows()
    {
        var table = new System.Data.DataTable();
        table.Columns.Add("id", typeof(long));
        table.Columns.Add("email", typeof(string));
        table.Columns.Add("segment", typeof(string));
        table.Rows.Add(1L, "a@x.io", "gold");
        table.Rows.Add(2L, "b@x.io", "silver");
        table.Rows.Add(3L, "c@x.io", "gold");
        return table;
    }

    /// <summary>A reader-only connection whose every command returns the fixed product rows.</summary>
    private sealed class ProductRowsConnection(System.Data.DataTable rows) : DbConnection
    {
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;

        public override string Database => "products";

        public override string DataSource => "products";

        public override string ServerVersion => "1";

        public override System.Data.ConnectionState State => System.Data.ConnectionState.Open;

        public override void ChangeDatabase(string databaseName) => throw new NotSupportedException();

        public override void Close()
        {
        }

        public override void Open()
        {
        }

        protected override DbTransaction BeginDbTransaction(System.Data.IsolationLevel isolationLevel) => throw new NotSupportedException();

        protected override DbCommand CreateDbCommand() => new ProductRowsCommand(this, rows);
    }

    private sealed class ProductRowsCommand(DbConnection connection, System.Data.DataTable rows) : DbCommand
    {
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string CommandText { get; set; } = string.Empty;

        public override int CommandTimeout { get; set; }

        public override System.Data.CommandType CommandType { get; set; } = System.Data.CommandType.Text;

        public override bool DesignTimeVisible { get; set; }

        public override System.Data.UpdateRowSource UpdatedRowSource { get; set; }

        protected override DbConnection? DbConnection { get; set; } = connection;

        protected override DbParameterCollection DbParameterCollection => throw new NotSupportedException();

        protected override DbTransaction? DbTransaction { get; set; }

        public override void Cancel()
        {
        }

        public override int ExecuteNonQuery() => throw new NotSupportedException();

        public override object? ExecuteScalar() => throw new NotSupportedException();

        public override void Prepare()
        {
        }

        protected override DbParameter CreateDbParameter() => throw new NotSupportedException();

        protected override DbDataReader ExecuteDbDataReader(System.Data.CommandBehavior behavior) => rows.CreateDataReader();
    }

    private sealed class CacheStore(DbConnection connection) : ITableCacheStore
    {
        public TableCacheStorageTier StorageTier => TableCacheStorageTier.DuckDbDisk;

        public Task<DbConnection> LeaseReaderConnectionAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(connection);

        public void ReturnReaderConnection(TableIdentifier table, DbConnection returned)
        {
        }

        public Task InitializeTableAsync(Autheris.Domain.Options.TableCache.TableCacheTargetOptions options, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<string> StageShadowGenerationAsync(TableIdentifier table, long epoch, IReadOnlyList<string> columns, IAsyncEnumerable<IReadOnlyList<object?>> rows, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableCacheEntryMetadata> SwapActiveGenerationAsync(TableIdentifier table, long epoch, string shadowIdentifier, long rowCount, long sizeInBytes, DateTimeOffset? expiresAt, bool replaceWithEmpty = false, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task DropGenerationAsync(TableIdentifier table, long epoch, CancellationToken ct = default) => throw new NotSupportedException();

        public Task ApplyMutationsAsync(TableIdentifier table, IReadOnlyList<TableCacheMutation> mutations, CancellationToken ct = default) => throw new NotSupportedException();

        public Task EvictAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductOnly_DefaultAllowlist_Admitted()
    {
        using var f = new ProductFixture();

        var outcome = await f.RunAsync(ProductObject);

        outcome.StatusCode.ShouldBe(200);
        f.Requests.ShouldHaveSingleItem().CrossSource.ShouldBeTrue();
        f.Requests[0].Sources.ShouldHaveSingleItem().GovernedRows.Count.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_SingleProduct_ClassifiedCrossSource_EnabledFalseDenied()
    {
        using var f = new ProductFixture(crossSourceEnabled: false);

        var outcome = await f.RunAsync(ProductObject);

        outcome.StatusCode.ShouldBe(403);
        outcome.ErrorCode.ShouldBe(GatewayDenied);
        f.Requests.ShouldBeEmpty();
        f.Router!.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductPlusSourceTable_Denied()
    {
        var sqlMeta = new TableMetadata
        {
            Identifier = Orders,
            Table = new Table { SourceName = "sales", SchemaName = "public", TableName = "orders", IsActive = true, DataSourceType = DataSourceType.Sql },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };
        using var f = new ProductFixture(withCostQuota: true, extraTables: [sqlMeta]);
        f.Registry.ForTable(Orders, new StubAutherisConnector("sales", [new Dictionary<string, object?> { ["id"] = 1 }]));

        var outcome = await f.RunAsync(ProductObject, Orders);

        outcome.StatusCode.ShouldBe(403);
        outcome.ErrorCode.ShouldBe(GatewayDenied);
        f.Cost!.AdmitCalls.ShouldBe(0);
        f.Router!.Calls.ShouldBe(0);
        f.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductTable_NeverResolvesRegistryConnector()
    {
        using var f = new ProductFixture();
        f.Registry.Fallback = new StubAutherisConnector("default-sql", [new Dictionary<string, object?> { ["id"] = 99 }]);

        var outcome = await f.RunAsync(ProductObject);

        outcome.StatusCode.ShouldBe(200);
        f.Registry.TableLookups.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductTable_NoRouter_DeniedNoConnector()
    {
        using var f = new ProductFixture(withRouter: false);
        f.Registry.Fallback = new StubAutherisConnector("default-sql", [new Dictionary<string, object?> { ["id"] = 99 }]);

        var outcome = await f.RunAsync(ProductObject);

        // the no-connector denial carries no error code and the generic access-denied text
        outcome.StatusCode.ShouldBe(403);
        outcome.ErrorCode.ShouldBeNull();
        outcome.Error.ShouldBe($"Access denied to table '{ProductObject}'.");
        outcome.Result.ShouldBeNull();
        f.Registry.TableLookups.ShouldBe(0);
        f.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductOnly_SourceNameOnlyProduct_DeniedNoConnector()
    {
        // a foreign domain that claims the product source name never gets a product connector and never falls back to the registry
        var foreign = ProductMeta(new TableIdentifier("sales", "public", "fake"), ProductSource.Name);
        using var f = new ProductFixture(extraTables: [foreign]);

        var outcome = await f.RunAsync(foreign.Identifier);

        outcome.StatusCode.ShouldBe(403);
        f.Registry.TableLookups.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT * FROM read_csv('/etc/passwd')", OlapSqlRejectedException.ConstructNotAllowed)]
    [InlineData("ATTACH '/tmp/x.db' AS x", OlapSqlRejectedException.Invalid)]
    [InlineData("SET threads = 1", OlapSqlRejectedException.Invalid)]
    public async Task Olap_ProductRead_TableFunctionOrAttachOrSessionProperty_Rejected(string sql, string expectedCode)
    {
        using var f = new ProductFixture();

        var outcome = await f.RunAsync(User(), sql, ProductObject);

        outcome.StatusCode.ShouldBe(400);
        outcome.ErrorCode.ShouldBe(expectedCode);
        outcome.Result.ShouldBeNull();
        f.Router!.Calls.ShouldBe(0);
        f.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductRead_MaskingAndRowFilterAppliedBeforeStaging()
    {
        using var f = new ProductFixture(decide: (_, id) => Restricted(id));

        var outcome = await f.RunAsync(ProductObject);

        outcome.StatusCode.ShouldBe(200);
        var rows = f.Requests.ShouldHaveSingleItem().Sources.ShouldHaveSingleItem().GovernedRows;
        rows.Count.ShouldBe(2);
        rows.ShouldAllBe(r => (string?)r["segment"] == "gold" && (string?)r["email"] == "***");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductRead_TwoCallersTwoGrants_NoSharedRows()
    {
        using var f = new ProductFixture(decide: (user, id) => user.FindFirst("user_sid")!.Value == "S-A" ? AllClear(id) : Restricted(id));

        (await f.RunAsync(UserWithSid("S-A"), "SELECT 1", ProductObject)).StatusCode.ShouldBe(200);
        (await f.RunAsync(UserWithSid("S-B"), "SELECT 1", ProductObject)).StatusCode.ShouldBe(200);

        f.Requests.Count.ShouldBe(2);
        var a = f.Requests[0].Sources.Single().GovernedRows;
        var b = f.Requests[1].Sources.Single().GovernedRows;
        a.Count.ShouldBe(3);
        a.Select(r => (string?)r["email"]).ShouldBe(["a@x.io", "b@x.io", "c@x.io"]);
        b.Count.ShouldBe(2);
        b.ShouldAllBe(r => (string?)r["email"] == "***" && (string?)r["segment"] == "gold");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductRead_StagedRowCapExceeded_Denied()
    {
        using var f = new ProductFixture(maxStagedRowsPerTable: 2);

        var outcome = await f.RunAsync(ProductObject);

        // the row cap carries no error code; the fixed message pins the denial
        outcome.StatusCode.ShouldBe(400);
        outcome.ErrorCode.ShouldBeNull();
        outcome.Error.ShouldBe($"Table '{ProductObject}' exceeds maximum allowed staging rows (2).");
        outcome.Result.ShouldBeNull();
        f.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_ProductOnly_OverMaxTableCount_Denied()
    {
        using var f = new ProductFixture(crossSourceMaxTables: 1);

        var outcome = await f.RunAsync(ProductObject, ProductObjectB);

        outcome.StatusCode.ShouldBe(400);
        outcome.ErrorCode.ShouldBe("OLAP_TABLE_COUNT");
        f.Router!.Calls.ShouldBe(0);
        f.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_RealRegistration_WithProductServicesWired_ProductTableGetsAConnector()
    {
        // the real registrations: the table cache (store, product router, product read audit) and the OLAP service
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["TableCache:DefaultStorageTier"] = "Memory" })
            .Build();
        var real = new ServiceCollection();
        Autheris.Api.Extensions.DependencyInjection.TableCacheServiceCollectionExtensions.AddGovernedTableCache(real, config);
        real.ShouldContain(d => d.ServiceType == typeof(IProductResultRouter));
        real.ShouldContain(d => d.ServiceType == typeof(ITableCacheStore));
        real.ShouldContain(d => d.ServiceType == typeof(IProductReadAudit));
        var sql = new ServiceCollection();
        Autheris.Api.Extensions.DependencyInjection.GatewaySqlEngineServiceExtensions.AddAutherisSqlEngine(sql, new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } });
        sql.ShouldContain(d => d.ServiceType == typeof(IOlapStagingService) && d.ImplementationType == typeof(OlapStagingService));
        sql.ShouldContain(d => d.ServiceType == typeof(IFederatedStagingService) && d.ImplementationType == typeof(FederatedStagingService));

        // the service resolves from the container with the three product services wired; a product table then gets a connector
        using var f = new ProductFixture();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDuckDbOlapEngine>(f.Engine);
        services.AddSingleton<ITableMetadataRepository>(f.Metadata);
        services.AddSingleton<IAutherisConnectorRegistry>(f.Registry);
        services.AddSingleton(f.Resolver);
        services.AddSingleton<Autheris.Domain.Interfaces.IColumnMaskingProvider>(StubColumnMaskingProvider.Asterisks);
        services.AddSingleton(f.GatewayOptions);
        services.AddSingleton<Autheris.Application.Audit.IAuditWriter>(new InMemoryAuditWriter());
        services.AddSingleton<Autheris.Application.Federation.IFederationGate>(new Autheris.Application.Federation.FederationGate(f.GatewayOptions));
        services.AddSingleton<TrinoSqlEngine.ISqlEngine>(TrinoSqlEngine.FastSqlEngine.Default);
        services.AddSingleton<IOlapRequestLimiter>(new OlapRequestLimiter(f.GatewayOptions));
        services.AddSingleton<IFederatedStagingService>(NoFederatedStaging.Instance);
        services.AddSingleton<Autheris.Application.Usage.IUsageRecorder>(new Autheris.Tests.Common.Fakes.RecordingUsageRecorder());
        services.AddSingleton<IProductResultRouter>(f.Router!);
        services.AddSingleton(f.Store);
        services.AddSingleton<IProductReadAudit>(new NoReadAudit());
        services.AddScoped<IOlapStagingService, OlapStagingService>();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var sut = scope.ServiceProvider.GetRequiredService<IOlapStagingService>();
        var outcome = await sut.ExecuteAsync(
            User(), Caller(), new OlapQueryCommand("SELECT 1", [ProductObject.ToString()], null), isDevelopment: true, "trace-di", CancellationToken.None);

        outcome.StatusCode.ShouldBe(200);
        outcome.Error.ShouldBeNull();
        f.Router!.Calls.ShouldBe(1);
    }

    private sealed class NoReadAudit : IProductReadAudit
    {
        public Task RecordReadAsync(ClaimsPrincipal principal, string schema, string name, int rowCount, CancellationToken ct = default) => Task.CompletedTask;
    }

    private static TableAccessDecision Restricted(TableIdentifier id) => TableAccessDecision.Allowed(
        id,
        new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["email"] = ColumnAccessLevel.Mask,
            ["segment"] = ColumnAccessLevel.Clear
        },
        rowFilterSql: "segment = 'gold'");
}
