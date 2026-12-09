namespace Autheris.Tests.Integration.Products;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Integration.Governance;
using Autheris.Tests.Integration.Governance.Contract;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// End-to-end integration tests against real PostgreSQL and SQL Server governance stores covering
/// procedure product sync plan -> apply -> catalog detail (kind=procedure + declared outputs on first apply) ->
/// governed CALL execution, plus atomic rollback on catalog persist failure.
/// </summary>
[Trait("Category", "Security")]
public abstract class ProcedureProductSyncIntegrationTestsBase : IAsyncLifetime
{
    private static readonly Sid SyncIdentity = new("S-1-5-21-9002");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-1001");
    private static readonly Sid CallerSid = new("S-1-5-21-2002");
    private const string DdlHash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private string _emptyProcDir = string.Empty;

    protected GovernanceTestStore Store { get; private set; } = null!;

    protected abstract Task<GovernanceTestStore> CreateStoreAsync();

    public async Task InitializeAsync()
    {
        _emptyProcDir = Path.Combine(Path.GetTempPath(), "autheris-int-proc-sync-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_emptyProcDir);
        Store = await CreateStoreAsync().ConfigureAwait(false);
        if (!Store.IsAvailable)
        {
            return;
        }

        await SeedDatabaseObjectsAsync().ConfigureAwait(false);
    }

    public async Task DisposeAsync()
    {
        if (Store is not null)
        {
            await Store.DisposeAsync().ConfigureAwait(false);
        }

        if (!string.IsNullOrEmpty(_emptyProcDir) && Directory.Exists(_emptyProcDir))
        {
            try
            {
                Directory.Delete(_emptyProcDir, recursive: true);
            }
            catch
            {
                // Best-effort temp directory cleanup.
            }
        }
    }

    private async Task SeedDatabaseObjectsAsync()
    {
        if (Store.IsSqlServer)
        {
            await Store.ExecuteNonQueryAsync("IF SCHEMA_ID(N'main') IS NULL EXEC(N'CREATE SCHEMA main');").ConfigureAwait(false);
            await Store.ExecuteNonQueryAsync(
                "CREATE TABLE main.orders (order_id int NOT NULL, region nvarchar(64) NOT NULL, total int NOT NULL); " +
                "INSERT INTO main.orders VALUES (1, N'EU', 100), (2, N'US', 200), (3, N'EU', 300);").ConfigureAwait(false);
            await Store.ExecuteNonQueryAsync(
                "CREATE PROCEDURE main.usp_orders_by_region @p_region nvarchar(64) AS " +
                "SELECT order_id, region, total FROM main.orders WHERE region = @p_region ORDER BY order_id;").ConfigureAwait(false);
        }
        else
        {
            await Store.ExecuteNonQueryAsync(
                "CREATE SCHEMA IF NOT EXISTS main; " +
                "CREATE TABLE main.orders (order_id integer NOT NULL, region text NOT NULL, total integer NOT NULL); " +
                "INSERT INTO main.orders VALUES (1, 'EU', 100), (2, 'US', 200), (3, 'EU', 300); " +
                "CREATE FUNCTION main.fn_orders_by_region(p_region text) RETURNS TABLE (order_id integer, region text, total integer) " +
                "LANGUAGE sql STABLE AS $$ SELECT o.order_id, o.region, o.total FROM main.orders o WHERE o.region = p_region ORDER BY o.order_id $$;").ConfigureAwait(false);
        }

        var ordersId = new TableIdentifier("procedures", "main", "orders");
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = ordersId,
            OwnerTenantId = Store.TenantA.Value,
            Table = new Table
            {
                SourceType = Store.Provider,
                SourceName = ordersId.Domain,
                SchemaName = ordersId.Schema,
                TableName = ordersId.TableName,
                DisplayName = "orders",
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.Table
            },
            Columns =
            [
                new TableColumn { ColumnName = "order_id", DataType = "int" },
                new TableColumn { ColumnName = "region", DataType = "varchar(64)" },
                new TableColumn { ColumnName = "total", DataType = "int" }
            ]
        }).ConfigureAwait(false);
    }

    private string BuildProcYaml(string name = "orders_by_region")
    {
        var procTarget = Store.IsSqlServer ? "main.usp_orders_by_region" : "main.fn_orders_by_region";
        var kindLine = Store.IsSqlServer ? "kind: procedure\n" : "kind: tvf\n";
        return
            $"name: {name}\n" +
            "schema: main\n" +
            $"owner_group_sid: {OwnerGroupSid.Value}\n" +
            "data_source: procedures\n" +
            $"procedure: {procTarget}\n" +
            kindLine +
            "mode: read\n" +
            "rls: session-context\n" +
            "parameters:\n" +
            "  - name: p_region\n" +
            "    type: nvarchar(64)\n" +
            "    required: true\n" +
            "result_table: main.orders\n" +
            "referenced_tables:\n" +
            "  - main.orders\n" +
            "outputs:\n" +
            "  - name: order_id\n" +
            "    type: int\n" +
            "  - name: region\n" +
            "    type: nvarchar(64)\n" +
            "  - name: total\n" +
            "    type: int\n" +
            "cleared_columns:\n" +
            "  - order_id\n" +
            "  - region\n" +
            "  - total\n" +
            "cleared_reason: Aggregated regional order summary approved for product consumers\n" +
            "integrity:\n" +
            $"  ddl_hash: {DdlHash}\n";
    }

    private (
        ProductSyncService Sync,
        InMemoryProcedureRegistry Registry,
        IOptions<GatewayOptions> Options,
        ToggleFailingCatalogStore CatalogStore) BuildPipeline()
    {
        var gatewayOptions = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["procedures"] = new()
                    {
                        Provider = Store.Provider,
                        ConnectionString = Store.ConnectionString,
                        DefaultSchema = "main"
                    }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    Directory = _emptyProcDir,
                    ConnectionName = "procedures",
                    AllowedSchemas = ["main"],
                    RequireDdlHashForDeclared = true,
                    MaxTimeoutSeconds = 60
                }
            }
        };
        var options = Microsoft.Extensions.Options.Options.Create(gatewayOptions);
        var registry = new InMemoryProcedureRegistry();
        var virtualFilters = new EmptyVirtualFilterSnapshotProvider();
        var loader = new ProcedureDefinitionLoader(registry, options, null, null, virtualFilters);

        var realCatalogStore = new ProductCatalogStore(
            Store.Services.GetRequiredService<IProductCatalogObjectWriter>(),
            Store.Services.GetRequiredService<Autheris.Application.Governance.Classification.IColumnClassificationService>(),
            TimeProvider.System,
            registry);
        var toggleCatalogStore = new ToggleFailingCatalogStore(realCatalogStore);

        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();
        var auditWriter = Store.Services.GetRequiredService<IAuditWriter>();
        var ownership = Store.Services.GetRequiredService<IContainerOwnership>();
        var authority = Store.Services.GetRequiredService<ProductAuthorityService>();
        var catalogColumns = Store.Services.GetRequiredService<IProductCatalogColumns>();

        var productService = new DataProductService(
            productsRepo,
            authority,
            catalogColumns,
            FastSqlEngine.Default,
            ownership,
            auditWriter,
            catalogStore: toggleCatalogStore,
            writeInvalidator: Store.Services.GetService<IGovernanceWriteInvalidator>());

        var sync = new ProductSyncService(
            productService,
            productsRepo,
            auditWriter,
            registry,
            TimeProvider.System,
            loader,
            Store.ProcedureDefinitions,
            Store.TableMetadata,
            virtualFilters,
            Store.GovernanceDomains,
            Store.Services.GetService<IGovernanceWriteInvalidator>());

        return (sync, registry, options, toggleCatalogStore);
    }

    private ProductCaller SyncCaller() => new(SyncIdentity, Store.TenantA, IsDataProductAdmin: false, ViaSyncPath: true);

    private ClaimsPrincipal MakeCallerPrincipal(Sid sid)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid.Value),
            new Claim("tenant_id", Store.TenantA.Value)
        ], "Bearer"));
        principal.AddIdentity(new ClaimsIdentity(
            [GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)],
            "Bearer"));
        return principal;
    }

    [RequiresContainerRuntimeFact]
    public async Task Plan_apply_catalog_detail_and_governed_call_succeed_end_to_end()
    {
        if (!Store.IsAvailable) return;

        var (sync, registry, options, _) = BuildPipeline();
        var file = new ProductSyncFile("main/orders_by_region.proc.yaml", BuildProcYaml());
        var request = new ProductSyncRequest(SyncCaller(), "0123456789abcdef", [file]);

        // 1. Plan returns Create without persisting anything.
        var plan = await sync.PlanAsync(request);
        plan.Applied.ShouldBeFalse();
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();
        (await productsRepo.GetProductAsync(Store.TenantA, "main", "orders_by_region")).ShouldBeNull();

        // 2. First apply persists DATA_PRODUCTS, TABLES (object_kind='procedure' + outputs), and PROCEDURE_DEFINITIONS.
        var applied = await sync.ApplyAsync(request);
        applied.Applied.ShouldBeTrue();
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        // 3. Reload directly from the real DB (bypassing metadata cache) to verify persistence & CHECK constraint.
        Store.InvalidateMetadataCache();
        var productObjectId = ProductSource.ObjectOf(Store.TenantA, "main", "orders_by_region");
        var storedMeta = await Store.TableMetadata.GetTableMetadataAsync(productObjectId);
        storedMeta.ShouldNotBeNull();
        storedMeta!.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        storedMeta.Table.IsActive.ShouldBeTrue();
        storedMeta.Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "region", "total"], ignoreOrder: true);

        var storedProc = await Store.ProcedureDefinitions.GetAsync(Store.TenantA, "orders_by_region");
        storedProc.ShouldNotBeNull();
        storedProc!.State.ShouldBe(SyncedProcedureStates.Active);

        // 4. Grant consent on the product catalog object for CallerSid and verify catalog detail + governed CALL.
        var now = TimeProvider.System.GetUtcNow();
        var consentId = Guid.NewGuid();
        var columnRules = storedMeta.Columns.Select(c => new ConsentColumnRule
        {
            Id = Guid.NewGuid(),
            ConsentId = consentId,
            TableColumnId = c.Id,
            ColumnName = c.ColumnName,
            AccessLevel = ColumnAccessLevel.Clear
        }).ToList();

        await Store.Consents.CreateConsentAsync(new Consent
        {
            Id = consentId,
            TenantId = Store.TenantA,
            TableId = storedMeta.Table.Id,
            TableIdentifier = productObjectId,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            ValidFrom = now.AddMinutes(-5),
            ValidTo = now.AddDays(7),
            ColumnRules = columnRules
        });

        var pdp = new AccessDecisionPoint(
            options,
            resolutionService: Store.Services.GetService<IConsentResolutionService>(),
            consentRepository: Store.Consents,
            cacheService: null,
            protectionProvider: Store.Services.GetRequiredService<IProtectionSnapshotProvider>(),
            accessPolicySettings: Store.Services.GetService<Autheris.Application.Governance.Policy.IAccessPolicySettingsProvider>(),
            productRepository: productsRepo);

        var discovery = new DiscoveryService(
            Store.TableMetadata,
            pdp,
            Store.Consents,
            Store.ConsentApprovals,
            Store.Services.GetRequiredService<IContainerOwnership>(),
            new EmptyDiscoveryArtifactStore(),
            Store.Services.GetRequiredService<IAuditWriter>(),
            options,
            Microsoft.Extensions.Options.Options.Create(new CatalogDiscoveryOptions()),
            procedureRegistry: registry);

        var reader = new ExternalCatalogReader(
            Store.TableMetadata,
            discovery,
            Store.Consents,
            Store.Services.GetRequiredService<IContainerOwnership>(),
            Store.ConsentWorkflowConfig,
            new EmptyCatalogChangeStore(),
            options,
            procedureRegistry: registry,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var callerPrincipal = MakeCallerPrincipal(CallerSid);
        var detail = await reader.GetObjectAsync(callerPrincipal, Store.TenantA, productObjectId.ToString());
        detail.IsSuccess.ShouldBeTrue();
        detail.Value!.Kind.ShouldBe("procedure");
        detail.Value.Parameters.ShouldNotBeNull();
        detail.Value.Parameters!.Select(static p => p.Name).ShouldBe(["p_region"]);
        detail.Value.Outputs.ShouldNotBeNull();
        detail.Value.Outputs!.Select(static o => o.Name).ShouldBe(["order_id", "region", "total"]);

        // 5. Governed CALL against the real PostgreSQL TVF / SQL Server stored procedure.
        var invoker = new ProcedureInvoker(
            new ProcedureConnectionProvider(new SqlConnectionFactory(new DevelopmentEnvironment()), options),
            options);
        var executor = new GovernedProcedureExecutionService(
            registry,
            invoker,
            options,
            Store.AuditLogs,
            tableRepository: Store.TableMetadata,
            consentRepository: Store.Consents,
            consentResolution: Store.Services.GetService<IConsentResolutionService>(),
            auditWriter: Store.Services.GetRequiredService<IAuditWriter>(),
            concurrencyGate: new Autheris.Application.Services.TableReadConcurrencyGate(),
            accessDecisionPoint: pdp,
            transportGate: Autheris.Tests.Integration.TestDoubles.GovernedPipelineHarness.AllowingTransportGate.Instance,
            productRepository: productsRepo);

        // Unauthorized caller is denied fail-closed.
        var ungrantedPrincipal = MakeCallerPrincipal(new Sid("S-1-5-21-9999"));
        await Should.ThrowAsync<KeyNotFoundException>(() => executor.ExecuteAsync(
            "orders_by_region",
            new Dictionary<string, object?> { ["p_region"] = "EU" },
            ungrantedPrincipal,
            Store.TenantA));

        // Granted caller executes the synced procedure and receives the governed rows.
        var callResult = await executor.ExecuteAsync(
            "orders_by_region",
            new Dictionary<string, object?> { ["p_region"] = "EU" },
            callerPrincipal,
            Store.TenantA);

        callResult.Columns.ShouldBe(["order_id", "region", "total"]);
        callResult.Rows.Count.ShouldBe(2);
        callResult.Rows[0]["order_id"].ShouldBe(1);
        callResult.Rows[0]["region"].ShouldBe("EU");
        callResult.Rows[0]["total"].ShouldBe(100);
        callResult.Rows[1]["order_id"].ShouldBe(3);
        callResult.Rows[1]["total"].ShouldBe(300);
    }

    [RequiresContainerRuntimeFact]
    public async Task Failed_catalog_persist_leaves_no_product_and_subsequent_apply_succeeds()
    {
        if (!Store.IsAvailable) return;

        var (sync, registry, _, catalogStore) = BuildPipeline();
        var file = new ProductSyncFile("main/atomic_proc.proc.yaml", BuildProcYaml("atomic_proc"));
        var request = new ProductSyncRequest(SyncCaller(), "fedcba9876543210", [file]);
        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();

        catalogStore.Fail = true;
        var ex = await Should.ThrowAsync<ProductException>(() => sync.ApplyAsync(request));
        ex.Code.ShouldBe(ProductErrorCodes.CatalogPersistFailed);

        // No half-created product or procedure row remains in the real governance DB.
        (await productsRepo.GetProductAsync(Store.TenantA, "main", "atomic_proc")).ShouldBeNull();
        (await Store.ProcedureDefinitions.GetAsync(Store.TenantA, "atomic_proc")).ShouldBeNull();
        registry.TryGet("atomic_proc", out _).ShouldBeFalse();

        // Dropping the file in a subsequent plan does not retire or burn the name.
        var emptyPlan = await sync.PlanAsync(new ProductSyncRequest(SyncCaller(), "fedcba9876543211", [], AllowEmpty: true));
        emptyPlan.Items.ShouldBeEmpty();

        // Once catalog persistence recovers, plan reports Create and apply succeeds cleanly.
        catalogStore.Fail = false;
        var retryPlan = await sync.PlanAsync(request);
        retryPlan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        var applied = await sync.ApplyAsync(request);
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        Store.InvalidateMetadataCache();
        var storedMeta = await Store.TableMetadata.GetTableMetadataAsync(ProductSource.ObjectOf(Store.TenantA, "main", "atomic_proc"));
        storedMeta.ShouldNotBeNull();
        storedMeta!.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        storedMeta.Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "region", "total"], ignoreOrder: true);
    }

    [RequiresContainerRuntimeFact]
    public async Task Synced_procedure_with_open_visibility_and_domain_is_visible_to_ungranted_caller_and_requestable()
    {
        if (!Store.IsAvailable) return;

        var now = TimeProvider.System.GetUtcNow();
        var domainId = Guid.NewGuid();
        var domain = new GovernanceDomain(
            domainId,
            Store.TenantA,
            "Sales Analytics",
            "Sales governance domain",
            null,
            new Sid("S-1-5-21-3001"),
            ProtectionClass.Confidential,
            CatalogVisibilityMode.OnRequest,
            IsSystemUnassigned: false,
            Version: 0,
            now,
            now);
        var createdDomain = await Store.GovernanceDomains.UpsertAsync(domain, expectedVersion: 0, SyncIdentity);
        createdDomain.Succeeded.ShouldBeTrue();

        var (sync, registry, options, _) = BuildPipeline();
        var yaml = BuildProcYaml("open_orders_proc") + "visibility: Open\ndomain: Sales Analytics\n";
        var file = new ProductSyncFile("main/open_orders_proc.proc.yaml", yaml);
        var applied = await sync.ApplyAsync(new ProductSyncRequest(SyncCaller(), "0123456789abcde0", [file]));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();
        var product = await productsRepo.GetProductAsync(Store.TenantA, "main", "open_orders_proc");
        product.ShouldNotBeNull();
        product!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        var assignedContainer = await Store.GovernanceDomains.GetContainerForTableAsync(Store.TenantA, product.Id);
        assignedContainer.Container.ShouldBe(new ContainerRef(ContainerKind.Domain, domainId));

        Store.InvalidateMetadataCache();
        var productObjectId = ProductSource.ObjectOf(Store.TenantA, "main", "open_orders_proc");
        var protectionProvider = Store.Services.GetRequiredService<IProtectionSnapshotProvider>();
        var containerVisibility = Store.Services.GetRequiredService<IContainerVisibilitySnapshotProvider>();
        var pdp = Store.CreateAccessDecisionPoint();

        var discovery = new DiscoveryService(
            Store.TableMetadata,
            pdp,
            Store.Consents,
            Store.ConsentApprovals,
            Store.Services.GetRequiredService<IContainerOwnership>(),
            new EmptyDiscoveryArtifactStore(),
            Store.Services.GetRequiredService<IAuditWriter>(),
            options,
            Microsoft.Extensions.Options.Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protectionProvider,
            containerVisibility: containerVisibility,
            procedureRegistry: registry);

        var reader = new ExternalCatalogReader(
            Store.TableMetadata,
            discovery,
            Store.Consents,
            Store.Services.GetRequiredService<IContainerOwnership>(),
            Store.ConsentWorkflowConfig,
            new EmptyCatalogChangeStore(),
            options,
            protectionProvider: protectionProvider,
            containerVisibility: containerVisibility,
            procedureRegistry: registry,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var ungrantedPrincipal = MakeCallerPrincipal(new Sid("S-1-5-21-7777"));
        var detail = await reader.GetObjectAsync(ungrantedPrincipal, Store.TenantA, productObjectId.ToString());
        detail.IsSuccess.ShouldBeTrue();
        detail.Value!.Kind.ShouldBe("procedure");
        detail.Value.CallerState.ShouldNotBeNull();
        detail.Value.CallerState!.Access.ShouldBe("none");
        detail.Value.Columns.ShouldBeEmpty();
        detail.Value.SamplesAvailable.ShouldBeFalse();
        detail.Value.Parameters!.Select(static p => p.Name).ShouldBe(["p_region"]);
        detail.Value.Outputs!.Select(static o => o.Name).ShouldBe(["order_id", "region", "total"]);

        var approverResolver = Store.Services.GetRequiredService<ApproverResolver>();
        var route = await approverResolver.ResolveAsync(
            Store.TenantA,
            ConsentRequestKind.Data,
            new PermissionTarget(Table: productObjectId),
            requester: new Sid("S-1-5-21-7777"),
            granteeRef: "S-1-5-21-7777");
        route.Container.ShouldBe(new ContainerRef(ContainerKind.DataProduct, product.Id));
        route.OwnerGroupSid.ShouldBe(OwnerGroupSid);
    }

    private sealed class ToggleFailingCatalogStore(IProductCatalogStore inner) : IProductCatalogStore
    {
        public bool Fail { get; set; }

        public Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, CancellationToken ct = default) =>
            PersistAsync(product, loadedAt, procedure: null, ct);

        public Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, ProcedureDefinition? procedure, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("Simulated catalog persistence failure.");
            }

            return inner.PersistAsync(product, loadedAt, procedure, ct);
        }
    }

    private sealed class EmptyVirtualFilterSnapshotProvider : IVirtualFilterSnapshotProvider
    {
        private static readonly VirtualFilterSnapshot Empty = new(0, [], []);
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(Empty);
        public void Invalidate() { }
    }

    private sealed class EmptyDiscoveryArtifactStore : IDiscoveryArtifactStore
    {
        public Task<DiscoveryArtifacts?> GetAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<DiscoveryArtifacts?>(null);
        public Task<bool> UpsertAsync(DiscoveryArtifacts artifacts, Sid actorSid, CancellationToken ct = default) =>
            Task.FromResult(false);
        public Task<bool> DeleteAsync(Guid tableId, Sid actorSid, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    private sealed class EmptyCatalogChangeStore : ICatalogChangeStore
    {
        public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(new Dictionary<string, CatalogObjectVersionRow>());
        public Task<long> ApplyVersionChangesAsync(TenantId tenantId, IReadOnlyList<CatalogVersionUpsert> upserts, DateTimeOffset changedAt, CancellationToken ct = default) =>
            Task.FromResult(0L);
        public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(TenantId tenantId, long sinceSeq, int limit, CancellationToken ct = default) =>
            Task.FromResult(new CatalogChangesFeedResult([], 0));
        public Task<IReadOnlyList<TenantId>> ListKnownTenantIdsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TenantId>>([]);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlProcedureProductSyncIntegrationTests(GovernancePostgresFixture fixture) : ProcedureProductSyncIntegrationTestsBase
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "proc_product_sync");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerProcedureProductSyncIntegrationTests(GovernanceSqlServerFixture fixture) : ProcedureProductSyncIntegrationTestsBase
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "proc_product_sync");
}
