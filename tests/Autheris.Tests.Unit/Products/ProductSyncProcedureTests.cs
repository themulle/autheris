namespace Autheris.Tests.Unit.Products;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ProductSyncProcedureTests : IDisposable
{
    private const string ValidProcYaml =
        "name: orders_proc\n" +
        "schema: sales\n" +
        "product_owner: S-1-5-21-1001\n" +
        "data_source: procedures\n" +
        "procedure: api.usp_get_orders\n" +
        "mode: read\n" +
        "rls: session-context\n" +
        "result_table: public.orders\n" +
        "tables:\n" +
        "  - public.orders\n" +
        "outputs:\n" +
        "  - order_id\n" +
        "  - total\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    private const string PgConnectionString = "Host=pg-secret-host.internal;Database=ledger;Username=writer;Password=PgSecretValue";

    private readonly string _emptyProcDir = Path.Combine(Path.GetTempPath(), "autheris-sync-proc-" + Guid.NewGuid().ToString("N"));
    private readonly ProductHarness _h = new();
    private readonly InMemoryProcedureRegistry _registry = new();
    private readonly InMemoryProcedureDefinitionRepository _procRepo = new();
    private readonly InMemoryTableMetadataRepository _tableRepo = new();
    private readonly StubVirtualFilterSnapshotProvider _virtualFilters = new();
    private readonly IOptions<GatewayOptions> _options;
    private readonly ProcedureDefinitionLoader _loader;
    private readonly ProductSyncService _sync;

    public ProductSyncProcedureTests()
    {
        Directory.CreateDirectory(_emptyProcDir);
        _tableRepo.Add(new TableIdentifier("procedures", "public", "orders"), ["order_id", "total"]);
        _h.Owned[ProductHarness.SyncIdentity.Value] = [new TableIdentifier("procedures", "api", "usp_get_orders")];

        var sources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["procedures"] = new() { Provider = "SqlServer", ConnectionString = "Server=.;Database=proc;" },
                ["ora"] = new() { Provider = "Oracle", ConnectionString = "Data Source=ora;" },
                ["pgproc"] = new() { Provider = "PostgreSql", ConnectionString = PgConnectionString },
                ["pghidden"] = new() { Provider = "PostgreSql", ConnectionString = PgConnectionString }
            }
        };
        _options = Options.Create(new GatewayOptions
        {
            DataSources = sources,
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    Directory = _emptyProcDir,
                    ConnectionName = "procedures",
                    AllowedSchemas = ["api"],
                    AllowedDataSources = ["ora", "pgproc"],
                    RequireDdlHashForDeclared = true,
                    MaxTimeoutSeconds = 60
                }
            }
        });
        _loader = new ProcedureDefinitionLoader(_registry, _options, null, null, _virtualFilters);
        _sync = new ProductSyncService(
            _h.Service,
            _h.Store,
            _h.Audit,
            _registry,
            TimeProvider.System,
            _loader,
            _procRepo,
            _tableRepo,
            _virtualFilters);
    }

    public void Dispose()
    {
        if (Directory.Exists(_emptyProcDir))
        {
            Directory.Delete(_emptyProcDir, recursive: true);
        }
    }

    private ProductSyncRequest Request(string commit, params ProductSyncFile[] files) =>
        new(_h.Caller(ProductHarness.SyncIdentity, viaSync: true), commit, files);

    [Fact]
    public async Task Plan_and_apply_register_procedure_without_directory_file()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);

        var plan = await _sync.PlanAsync(Request("abcdef1", file));
        plan.Applied.ShouldBeFalse();
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _procRepo.GetAsync("orders_proc")).ShouldBeNull();

        var applied = await _sync.ApplyAsync(Request("abcdef1", file));
        applied.Applied.ShouldBeTrue();
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.State.ShouldBe(ProcedureState.Active);
        registered.Definition.ProcedureName.ShouldBe("api.usp_get_orders");

        var stored = await _procRepo.GetAsync("orders_proc");
        stored.ShouldNotBeNull();
        stored!.State.ShouldBe(SyncedProcedureStates.Active);
        stored.CommitSha.ShouldBe("abcdef1");
        stored.DdlHash.ShouldBe("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        var secondPlan = await _sync.PlanAsync(Request("abcdef2", file));
        secondPlan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Unchanged);
    }

    [Fact]
    public async Task Plan_detects_yaml_change_even_when_target_procedure_is_unchanged()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        await _sync.ApplyAsync(Request("abcdef1", file));

        var updatedYaml = ValidProcYaml.Replace("sha256:0123", "sha256:9999", StringComparison.Ordinal);
        var updatedFile = new ProductSyncFile("sales/orders_proc.proc.yaml", updatedYaml);

        var plan = await _sync.PlanAsync(Request("abcdef2", updatedFile));
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Change);

        var applied = await _sync.ApplyAsync(Request("abcdef2", updatedFile));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Change);
        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.DdlHash.ShouldStartWith("sha256:9999");
        (await _procRepo.GetAsync("orders_proc"))!.CommitSha.ShouldBe("abcdef2");
    }

    [Fact]
    public async Task Removing_proc_yaml_retires_product_and_unregisters_procedure()
    {
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml)));
        _registry.TryGet("orders_proc", out _).ShouldBeTrue();

        var retireReq = Request("abcdef2") with { Retire = ["sales.orders_proc"] };
        var plan = await _sync.PlanAsync(retireReq);
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Retire);
        _registry.TryGet("orders_proc", out _).ShouldBeTrue();

        var applied = await _sync.ApplyAsync(retireReq with { PlanHash = plan.PlanHash });
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Retire);

        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _h.Store.GetProductAsync("sales", "orders_proc"))!.Status.ShouldBe(DataProductStatus.Retired);
        var stored = await _procRepo.GetAsync("orders_proc");
        stored!.State.ShouldBe(SyncedProcedureStates.Retired);
        stored.CommitSha.ShouldBe("abcdef2");
    }

    [Fact]
    public async Task Sync_rejects_procedure_when_kill_switch_is_off()
    {
        var disabledSync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            disabledSync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedureNotEnabled);
    }

    [Theory]
    [InlineData("procedure: dbo.usp_get_orders\n", "procedure: api.usp_get_orders\n", ProductSyncReasons.ProcedurePolicyRejected)]
    [InlineData("procedure: api.sp_get_orders\n", "procedure: api.usp_get_orders\n", ProductSyncReasons.ProcedurePolicyRejected)]
    [InlineData("data_source: ora\n", "data_source: procedures\n", ProductSyncReasons.ProcedurePolicyRejected)]
    [InlineData("data_source: unknown_ds\n", "data_source: procedures\n", ProductSyncReasons.ProcedurePolicyRejected)]
    public async Task Sync_enforces_procedure_policy_rules(string replacement, string original, string expectedReason)
    {
        var yaml = ValidProcYaml.Replace(original, replacement, StringComparison.Ordinal);
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yaml))));

        ex.Reason.ShouldBe(expectedReason);
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("procedure")]
    [InlineData("tvf")]
    public async Task Sync_rejects_write_procedure_on_postgresql_with_dedicated_reason(string kind)
    {
        var yaml = ValidProcYaml
            .Replace("data_source: procedures\n", "data_source: pgproc\n", StringComparison.Ordinal)
            .Replace("mode: read\n", $"mode: write\nkind: {kind}\n", StringComparison.Ordinal);
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", yaml);

        var planEx = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", file)));
        var applyEx = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.ApplyAsync(Request("abcdef1", file)));

        planEx.Reason.ShouldBe(ProductSyncReasons.ProcedureWriteDialectUnsupported);
        applyEx.Reason.ShouldBe(ProductSyncReasons.ProcedureWriteDialectUnsupported);
        applyEx.FileIndex.ShouldBe(0);
        applyEx.Message.ShouldBe(ProductSyncRejectedException.StableCode);
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _procRepo.ListActiveAsync()).ShouldBeEmpty();
        (await _h.Store.GetProductAsync("sales", "orders_proc")).ShouldBeNull();
        _h.Audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.ProductSyncRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains(ProductSyncReasons.ProcedureWriteDialectUnsupported, StringComparison.Ordinal));
        _h.Audit.Entries.ShouldAllBe(e => e.DetailsJson == null ||
            (!e.DetailsJson.Contains("pg-secret-host", StringComparison.Ordinal) && !e.DetailsJson.Contains("PgSecretValue", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Sync_write_procedure_on_non_allowlisted_postgresql_source_keeps_policy_reason()
    {
        // the dedicated reason must not reveal the dialect of a source that procedures may not use
        var yaml = ValidProcYaml
            .Replace("data_source: procedures\n", "data_source: pghidden\n", StringComparison.Ordinal)
            .Replace("mode: read\n", "mode: write\n", StringComparison.Ordinal);

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [Fact]
    public async Task Sync_read_procedure_on_postgresql_is_not_refused_as_write()
    {
        var yaml = ValidProcYaml
            .Replace("data_source: procedures\n", "data_source: pgproc\n", StringComparison.Ordinal)
            .Replace("mode: read\n", "mode: read\nkind: procedure\n", StringComparison.Ordinal);

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [Fact]
    public async Task Sync_rejects_missing_ddl_hash_when_required()
    {
        var yamlWithoutHash = ValidProcYaml[..ValidProcYaml.IndexOf("integrity:", StringComparison.Ordinal)];
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yamlWithoutHash))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [Fact]
    public async Task Sync_rejects_unregistered_referenced_table()
    {
        var yaml = ValidProcYaml.Replace("public.orders", "public.missing_table", StringComparison.Ordinal);
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedureTableNotRegistered);
    }

    private const string TwoTableProcYaml =
        "name: orders_proc\n" +
        "schema: sales\n" +
        "product_owner: S-1-5-21-1001\n" +
        "data_source: procedures\n" +
        "procedure: api.usp_get_orders\n" +
        "mode: read\n" +
        "rls: session-context\n" +
        "result_table: public.orders\n" +
        "referenced_tables:\n" +
        "  - public.order_lines\n" +
        "  - public.orders\n" +
        "outputs:\n" +
        "  - order_id\n" +
        "  - total\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    private static readonly TableIdentifier ProcedureObject = new("procedures", "api", "usp_get_orders");
    private static readonly TableIdentifier OrdersTable = new("procedures", "public", "orders");
    private static readonly TableIdentifier OrderLinesTable = new("procedures", "public", "order_lines");

    [Fact]
    public async Task Apply_stores_the_resolved_result_and_referenced_tables_as_base_objects_after_the_procedure()
    {
        _tableRepo.Add(OrderLinesTable, ["order_id", "line"]);

        var plan = await _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", TwoTableProcYaml)));
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", TwoTableProcYaml)));

        var stored = (await _h.Store.GetProductAsync("sales", "orders_proc"))!;
        // The procedure stays first: it is the identity of the product; the result table leads the tables it reads.
        stored.BaseObjects.ShouldBe([ProcedureObject, OrdersTable, OrderLinesTable]);
    }

    [Fact]
    public async Task Unregistered_referenced_table_refuses_the_commit_and_stores_no_product()
    {
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", TwoTableProcYaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedureTableNotRegistered);
        (await _h.Store.GetProductAsync("sales", "orders_proc")).ShouldBeNull();
    }

    [Fact]
    public async Task Existing_procedure_product_gets_its_tables_on_the_next_sync()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        await _sync.ApplyAsync(Request("abcdef1", file));
        // A product synced before its tables were stored carries the procedure only.
        var legacy = (await _h.Store.GetProductAsync("sales", "orders_proc"))!;
        (await _h.Store.ReplaceProductAsync(legacy with { BaseObjects = [ProcedureObject], Version = legacy.Version + 1 }, legacy.Version, null))
            .Status.ShouldBe(ProductWriteStatus.Replaced);

        var plan = await _sync.PlanAsync(Request("abcdef2", file));
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Change);
        var applied = await _sync.ApplyAsync(Request("abcdef2", file));

        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Change);
        (await _h.Store.GetProductAsync("sales", "orders_proc"))!.BaseObjects.ShouldBe([ProcedureObject, OrdersTable]);
        (await _sync.PlanAsync(Request("abcdef3", file))).Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Unchanged);
    }

    [Fact]
    public async Task Synced_procedure_product_shows_the_contact_of_its_table_domain_owned_by_the_same_group()
    {
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml)));
        var (ownership, productObject) = await OwnershipOverSyncedProductAsync(new Sid("S-1-5-21-1001"), "Jane Doe");

        var owner = (await ownership.GetDataOwnersForTableAsync(productObject)).ShouldHaveSingleItem();

        owner.DisplayName.ShouldBe("Jane Doe");
        owner.AdSid.ShouldBe(new Sid("S-1-5-21-1001"));
    }

    [Fact]
    public async Task Synced_procedure_product_never_borrows_the_contact_of_a_domain_owned_by_another_group()
    {
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml)));
        var (ownership, productObject) = await OwnershipOverSyncedProductAsync(new Sid("S-1-5-21-2002"), "Other Team <other@example.com>");

        var owner = (await ownership.GetDataOwnersForTableAsync(productObject)).ShouldHaveSingleItem();

        owner.DisplayName.ShouldBeEmpty();
        owner.Email.ShouldBeEmpty();
        owner.AdSid.ShouldBe(new Sid("S-1-5-21-1001"));
    }

    [Fact]
    public async Task Procedure_put_without_declaration_keeps_only_the_procedure_as_base_object()
    {
        var put = new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_rest", DataProductKind.Procedure, "procedures.api.usp_get_orders", ProductHarness.Bob);

        (await _h.Service.PutAsync(put)).BaseObjects.ShouldBe([ProcedureObject]);

        // A declaration from any caller but the synchronisation never contributes base objects.
        var declaration = ProcedureDefinitionParser.ParseYaml(ValidProcYaml, "orders_proc", allowRlsNone: false, maxTimeoutSeconds: 300);
        var withDeclaration = put with { Name = "orders_rest2", Procedure = declaration };
        (await _h.Service.PutAsync(withDeclaration)).BaseObjects.ShouldBe([ProcedureObject]);
    }

    /// <summary>The ownership view over the synced product and its result table, which lies in a domain owned by <paramref name="domainOwner"/>.</summary>
    private async Task<(ContainerOwnership Ownership, TableIdentifier ProductObject)> OwnershipOverSyncedProductAsync(Sid domainOwner, string contact)
    {
        var product = (await _h.Store.GetProductAsync("sales", "orders_proc"))!;
        var productObject = ProductSource.CacheKey(product.Schema, product.Name);
        var tableId = Guid.NewGuid();
        var tables = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(
            new TableMetadata
            {
                Identifier = productObject,
                Table = new Table { Id = product.Id, SourceName = ProductSource.Name, SchemaName = productObject.Schema, TableName = productObject.TableName, IsActive = true }
            },
            new TableMetadata
            {
                Identifier = OrdersTable,
                Table = new Table { Id = tableId, SourceName = OrdersTable.Domain, SchemaName = OrdersTable.Schema, TableName = OrdersTable.TableName, IsActive = true }
            });
        var domain = new GovernanceDomain(
            Guid.NewGuid(), "Sales", null, contact, domainOwner, ProtectionClass.Internal, CatalogVisibilityMode.Open, false, 1,
            DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);
        return (new ContainerOwnership(tables, new SingleDomainRepository(domain, tableId), products: _h.Store), productObject);
    }

    [Fact]
    public async Task Sync_rejects_incomplete_contract_without_outputs()
    {
        var yaml = ValidProcYaml.Replace("outputs:\n  - order_id\n  - total\n", string.Empty, StringComparison.Ordinal);
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", yaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedureContractIncomplete);
    }

    [Fact]
    public async Task Sync_rejects_procedure_missing_row_scope_when_active_virtual_filter_exists()
    {
        _virtualFilters.Snapshot = new VirtualFilterSnapshot(
            1,
            [],
            [
                new VirtualFilterAccessProfile
                {
                    Name = "orders-rls",
                    Status = FilterApprovalStatus.Active,
                    PendingDeletion = false,
                    Scope = "procedures.public.orders",
                    Bindings = [new FilterBinding { FilterName = "orders-rls", TargetPattern = "procedures.public.orders" }]
                }
            ]);

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [Fact]
    public async Task Replica_and_restart_reconcile_synced_procedures_without_directory_conflict()
    {
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml)) with { Repository = "repo-a" });

        // Simulate a second replica / host restart with a brand-new empty InMemoryProcedureRegistry
        var replicaRegistry = new InMemoryProcedureRegistry();
        var replicaLoader = new ProcedureDefinitionLoader(replicaRegistry, _options, null, null, _virtualFilters);
        var services = new ServiceCollection();
        services.AddSingleton<IProcedureDefinitionRepository>(_procRepo);
        services.AddSingleton<ITableMetadataRepository>(_tableRepo);
        services.AddSingleton<IVirtualFilterSnapshotProvider>(_virtualFilters);
        var scopeFactory = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var registration = new ProcedureRegistrationService(replicaLoader, replicaRegistry, scopeFactory, _options);

        await registration.ValidateDueAsync(CancellationToken.None);

        replicaRegistry.TryGet("orders_proc", out var loaded).ShouldBeTrue();
        loaded!.State.ShouldBe(ProcedureState.Active);

        // Retiring on primary replica is reconciled on secondary replica
        var retireReq = Request("abcdef2") with { AllowEmpty = true, Repository = "repo-a", RemoveAll = true };
        var retirePlan = await _sync.PlanAsync(retireReq);
        await _sync.ApplyAsync(retireReq with { PlanHash = retirePlan.PlanHash });
        await registration.ValidateDueAsync(CancellationToken.None);
        replicaRegistry.TryGet("orders_proc", out _).ShouldBeFalse();
    }

    private static ProductSyncFile ProcedureFile(string schema) =>
        new($"{schema}/orders_proc.proc.yaml", ValidProcYaml.Replace("schema: sales\n", $"schema: {schema}\n", StringComparison.Ordinal));

    [Fact]
    public async Task Procedure_name_of_another_product_is_refused_and_its_product_stays_callable()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")) with { Repository = "org/repo-a" });

        var refused = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-b" }));

        refused.Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
        refused.FileIndex.ShouldBe(0);
        await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.ApplyAsync(Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-b" }));
        (await _procRepo.GetAsync("orders_proc"))!.ProductSchema.ShouldBe("sales");
        (await _h.Store.GetProductAsync("hr", "orders_proc")).ShouldBeNull();

        // the owner of the name goes on as before
        (await _sync.ApplyAsync(Request("abcdef3", ProcedureFile("sales")) with { Repository = "org/repo-a" })).Applied.ShouldBeTrue();
    }

    [Fact]
    public async Task Two_products_of_one_commit_cannot_declare_the_same_procedure_name()
    {
        var refused = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", ProcedureFile("sales"), ProcedureFile("hr"))));

        refused.Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
    }

    [Fact]
    public async Task Moving_a_procedure_to_another_schema_in_one_commit_keeps_it_registered()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")) with { Repository = "org/repo-a" });

        var move = Request("abcdef2", ProcedureFile("hr")) with { Repository = "org/repo-a" };
        var plan = await _sync.PlanAsync(move);
        plan.Items.Select(i => i.Action).ShouldBe([ProductSyncAction.Create, ProductSyncAction.Retire]);
        await _sync.ApplyAsync(move with { PlanHash = plan.PlanHash });

        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.ProductSchema.ShouldBe("hr");
        var stored = (await _procRepo.GetAsync("orders_proc"))!;
        (stored.ProductSchema, stored.State).ShouldBe(("hr", SyncedProcedureStates.Active));
    }

    [Fact]
    public async Task Procedure_name_is_free_again_after_its_product_was_retired()
    {
        await _sync.ApplyAsync(Request("abcdef1", ProcedureFile("sales")));
        var retire = Request("abcdef2") with { Retire = ["sales.orders_proc"] };
        await _sync.ApplyAsync(retire with { PlanHash = (await _sync.PlanAsync(retire)).PlanHash });

        (await _sync.ApplyAsync(Request("abcdef3", ProcedureFile("hr")))).Applied.ShouldBeTrue();
        _registry.TryGet("orders_proc", out _).ShouldBeTrue();
    }

    [Fact]
    public async Task Procedure_name_of_a_directory_file_without_a_product_is_refused()
    {
        await File.WriteAllTextAsync(
            Path.Combine(_emptyProcDir, "orders_proc.proc.yaml"),
            ValidProcYaml.Replace("schema: sales\n", string.Empty, StringComparison.Ordinal).Replace("product_owner: S-1-5-21-1001\n", string.Empty, StringComparison.Ordinal));
        _loader.LoadFromDirectory().ShouldBe(1);

        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", ProcedureFile("sales")))))
            .Reason.ShouldBe(ProductSyncReasons.ProcedureNameTaken);
    }

    [Fact]
    public async Task Directory_managed_procedure_is_not_overwritten_by_db_reconciliation_and_hands_over_when_file_removed()
    {
        var dirFile = Path.Combine(_emptyProcDir, "orders_proc.proc.yaml");
        var localYaml = ValidProcYaml + "summary: from-local-dir\n";
        await File.WriteAllTextAsync(dirFile, localYaml);

        _loader.LoadFromDirectory().ShouldBe(1);
        await _sync.ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml + "summary: from-git\n")));

        var services = new ServiceCollection();
        services.AddSingleton<IProcedureDefinitionRepository>(_procRepo);
        services.AddSingleton<ITableMetadataRepository>(_tableRepo);
        services.AddSingleton<IVirtualFilterSnapshotProvider>(_virtualFilters);
        var scopeFactory = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var registration = new ProcedureRegistrationService(_loader, _registry, scopeFactory, _options);

        await registration.ValidateDueAsync(CancellationToken.None);
        _registry.TryGet("orders_proc", out var fromDir).ShouldBeTrue();
        fromDir!.Definition.Summary.ShouldBe("from-local-dir");

        // Remove legacy local file: DB-synced definition takes over cleanly on next reconciliation
        File.Delete(dirFile);
        _loader.Rescan();
        await registration.ValidateDueAsync(CancellationToken.None);

        _registry.TryGet("orders_proc", out var fromGit).ShouldBeTrue();
        fromGit!.State.ShouldBe(ProcedureState.Active);
        fromGit.Definition.Summary.ShouldBe("from-git");
    }

    [Fact]
    public async Task First_apply_projects_procedure_kind_and_declared_outputs_into_catalog_object()
    {
        var writer = new RecordingCatalogObjectWriter();
        var catalogStore = new ProductCatalogStore(writer, new Autheris.Tests.Unit.Governance.Classification.RecordingColumnClassificationService(), TimeProvider.System, _registry);
        var service = new DataProductService(
            _h.Store,
            _h.Authority,
            new StubProductCatalogColumns(),
            TrinoSqlEngine.FastSqlEngine.Default,
            new StubContainerOwnership(),
            _h.Audit,
            _h.Outbox,
            catalogStore: catalogStore);
        var sync = new ProductSyncService(
            service,
            _h.Store,
            _h.Audit,
            _registry,
            TimeProvider.System,
            _loader,
            _procRepo,
            _tableRepo,
            _virtualFilters);

        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        var applied = await sync.ApplyAsync(Request("abcdef1", file));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        writer.Written.Count.ShouldBe(1);
        var firstWrite = writer.Written[0];
        firstWrite.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        firstWrite.Table.SamplesDisabled.ShouldBeTrue();
        firstWrite.Table.IsActive.ShouldBeTrue();
        firstWrite.Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "total"]);

        // Updating outputs in YAML projects the new outputs on the update apply (not stale ones from the registry).
        _tableRepo.Add(new TableIdentifier("procedures", "public", "orders"), ["order_id", "total", "currency"]);
        var updatedYaml = ValidProcYaml.Replace("  - total\n", "  - total\n  - currency\n", StringComparison.Ordinal);
        var updated = await sync.ApplyAsync(Request("abcdef2", new ProductSyncFile("sales/orders_proc.proc.yaml", updatedYaml)));
        updated.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Change);

        writer.Written.Count.ShouldBe(2);
        writer.Written[1].Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "total", "currency"]);
    }

    [Fact]
    public async Task Failed_catalog_persist_on_create_leaves_no_product_and_does_not_burn_name()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        _h.CatalogObjects.Fail = true;

        var ex = await Should.ThrowAsync<ProductException>(() => _sync.ApplyAsync(Request("abcdef1", file)));
        ex.Code.ShouldBe(ProductErrorCodes.CatalogPersistFailed);

        // No half-created product, no procedure row, no registry entry.
        (await _h.Store.GetProductAsync("sales", "orders_proc")).ShouldBeNull();
        (await _procRepo.GetAsync("orders_proc")).ShouldBeNull();
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();

        // Dropping the file in a later plan must not retire anything (name is not burned).
        var emptyPlan = await _sync.PlanAsync(Request("abcdef2") with { AllowEmpty = true });
        emptyPlan.Items.ShouldBeEmpty();

        // Once catalog persistence recovers, the same file plans Create and applies cleanly with outputs.
        _h.CatalogObjects.Fail = false;
        var retryPlan = await _sync.PlanAsync(Request("abcdef2", file));
        retryPlan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        var applied = await _sync.ApplyAsync(Request("abcdef2", file));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        var catalogObject = _h.CatalogObjects.Objects[ProductSource.ObjectOf("sales", "orders_proc")];
        catalogObject.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        catalogObject.Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "total"]);
    }

    [Fact]
    public async Task Failed_procedure_repository_upsert_rolls_back_product_and_deactivates_catalog_object()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        _procRepo.FailOnUpsert = true;

        await Should.ThrowAsync<InvalidOperationException>(() => _sync.ApplyAsync(Request("abcdef1", file)));

        (await _h.Store.GetProductAsync("sales", "orders_proc")).ShouldBeNull();
        (await _procRepo.GetAsync("orders_proc")).ShouldBeNull();
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        _h.CatalogObjects.Objects[ProductSource.ObjectOf("sales", "orders_proc")].Table.IsActive.ShouldBeFalse();

        // Subsequent plan/apply after recovery succeeds cleanly.
        _procRepo.FailOnUpsert = false;
        var retryPlan = await _sync.PlanAsync(Request("abcdef2", file));
        retryPlan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        var applied = await _sync.ApplyAsync(Request("abcdef2", file));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        _h.CatalogObjects.Objects[ProductSource.ObjectOf("sales", "orders_proc")].Table.IsActive.ShouldBeTrue();
    }

    [Fact]
    public async Task Failed_second_item_in_batch_compensates_first_item()
    {
        const string viewYaml =
            "schema: sales\nname: orders_view\nkind: view\nproduct_owner: S-1-5-21-1001\ndefinition: |\n  SELECT o.id, o.total FROM crm.public.orders o\n";
        var viewFile = new ProductSyncFile("sales/orders_view.product.yaml", viewYaml);
        var procFile = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);

        _procRepo.FailOnUpsert = true;
        await Should.ThrowAsync<InvalidOperationException>(() => _sync.ApplyAsync(Request("abcdef1", viewFile, procFile)));

        // Neither the first view product nor the second procedure product remains.
        (await _h.Store.GetProductAsync("sales", "orders_view")).ShouldBeNull();
        (await _h.Store.GetProductAsync("sales", "orders_proc")).ShouldBeNull();
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _sync.PlanAsync(Request("abcdef2") with { AllowEmpty = true })).Items.ShouldBeEmpty();
    }

    [Fact]
    public async Task Failed_catalog_persist_on_update_reverts_product_and_versions()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        await _sync.ApplyAsync(Request("abcdef1", file));
        var before = (await _h.Store.GetProductAsync("sales", "orders_proc"))!;
        var versionsBefore = await _h.Store.GetProductVersionsAsync(before.Id);

        var updatedYaml = ValidProcYaml.Replace("sha256:0123", "sha256:9999", StringComparison.Ordinal);
        _h.CatalogObjects.Fail = true;
        var ex = await Should.ThrowAsync<ProductException>(() => _sync.ApplyAsync(Request("abcdef2", new ProductSyncFile("sales/orders_proc.proc.yaml", updatedYaml))));
        ex.Code.ShouldBe(ProductErrorCodes.CatalogPersistFailed);

        var after = (await _h.Store.GetProductAsync("sales", "orders_proc"))!;
        after.Version.ShouldBe(before.Version);
        after.DefinitionHash.ShouldBe(before.DefinitionHash);
        (await _h.Store.GetProductVersionsAsync(before.Id)).Count.ShouldBe(versionsBefore.Count);
        (await _procRepo.GetAsync("orders_proc"))!.CommitSha.ShouldBe("abcdef1");
        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.DdlHash.ShouldStartWith("sha256:0123");
    }

    private sealed class InMemoryProcedureDefinitionRepository : IProcedureDefinitionRepository
    {
        private readonly Dictionary<string, SyncedProcedureDefinition> _rows = [];

        public bool FailOnUpsert { get; set; }

        public Task<SyncedProcedureDefinition?> GetAsync(string name, CancellationToken ct = default) =>
            Task.FromResult(_rows.GetValueOrDefault(name.Trim().ToLowerInvariant()));

        public Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<SyncedProcedureDefinition>>(
                _rows.Values
                    .Where(r => string.Equals(r.State, SyncedProcedureStates.Active, StringComparison.Ordinal))
                    .OrderBy(r => r.Name, StringComparer.Ordinal)
                    .ToList());

        public Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default)
        {
            if (FailOnUpsert)
            {
                throw new InvalidOperationException("procedure repository down");
            }

            _rows[definition.Name.Trim().ToLowerInvariant()] = definition;
            return Task.CompletedTask;
        }

        public Task DeactivateByProductAsync(
            string productSchema,
            string productName,
            string commitSha,
            DateTimeOffset updatedAt,
            CancellationToken ct = default)
        {
            foreach (var key in _rows.Keys.ToList())
            {
                var row = _rows[key];
                if (string.Equals(row.ProductSchema, productSchema, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(row.ProductName, productName, StringComparison.OrdinalIgnoreCase))
                {
                    _rows[key] = row with { State = SyncedProcedureStates.Retired, CommitSha = commitSha, UpdatedAt = updatedAt };
                }
            }

            return Task.CompletedTask;
        }

        public Task DeleteAsync(string name, CancellationToken ct = default)
        {
            _rows.Remove(name.Trim().ToLowerInvariant());
            return Task.CompletedTask;
        }
    }

    private sealed class InMemoryTableMetadataRepository : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = [];

        public void Add(TableIdentifier id, IReadOnlyList<string> columns)
        {
            _tables[id] = new TableMetadata
            {
                Identifier = id,
                Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "nvarchar" }).ToList()
            };
        }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken cancellationToken = default) =>
            Task.FromResult(_tables.GetValueOrDefault(identifier));

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.ToList());

        public Task<IReadOnlyList<TableMetadata>> GetTablesByDataSourceAsync(string dataSource, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.Where(t => t.Identifier.Domain == dataSource).ToList());

        public Task<IReadOnlyList<TableMetadata>> GetTablesByIdsAsync(IReadOnlyCollection<TableIdentifier> identifiers, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(identifiers.Where(_tables.ContainsKey).Select(id => _tables[id]).ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken cancellationToken = default)
        {
            _tables[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }

        public Task DeleteTableMetadataAsync(TableIdentifier identifier, CancellationToken cancellationToken = default)
        {
            _tables.Remove(identifier);
            return Task.CompletedTask;
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier identifier,
            IReadOnlyList<string> primaryKeyColumns,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken cancellationToken = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    /// <summary>One domain holding one table; every other table is unassigned.</summary>
    private sealed class SingleDomainRepository(GovernanceDomain domain, Guid tableId) : IGovernanceDomainRepository
    {
        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(domainId == domain.Id ? domain : null);

        public Task<ContainerDefaults> GetContainerForTableAsync(Guid id, CancellationToken ct = default) =>
            Task.FromResult(id == tableId
                ? new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domain.Id), domain.OwnerGroupSid, ProtectionClass.Internal, CatalogVisibilityMode.Open, IsValid: true)
                : ContainerDefaults.Unassigned);

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain d, int expectedVersion, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteAsync(Guid id, int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task AssignTablesAsync(Guid id, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid id, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task SetProtectionAsync(Guid id, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetTableProtectionAsync(Guid id, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubVirtualFilterSnapshotProvider : IVirtualFilterSnapshotProvider
    {
        public VirtualFilterSnapshot Snapshot { get; set; } = new(0, [], []);

        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(Snapshot);

        public void Invalidate()
        {
        }
    }

    private sealed class StubProductCatalogColumns : IProductCatalogColumns
    {
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(ProductHarness.Columns(table));
    }

    private sealed class StubContainerOwnership : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

}
