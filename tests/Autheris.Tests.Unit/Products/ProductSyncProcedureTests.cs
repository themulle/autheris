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
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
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
        _tableRepo.Add(new TableIdentifier("pg", "public", "orders"), ["order_id", "total"]);
        _h.Owned[ProductHarness.SyncIdentity.Value] =
        [
            new TableIdentifier("procedures", "api", "usp_get_orders"),
            new TableIdentifier("pg", "api", "usp_get_orders")
        ];

        var sources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["procedures"] = new() { Provider = "SqlServer", ConnectionString = "Server=.;Database=proc;" },
                ["ora"] = new() { Provider = "Oracle", ConnectionString = "Data Source=ora;" },
                ["pg"] = new() { Provider = "PostgreSql", ConnectionString = "Host=pg;" }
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
                    AllowedDataSources = ["ora", "pg"],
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

    private static string WriteYaml(string dataSource) =>
        ValidProcYaml.Replace("data_source: procedures", "data_source: " + dataSource, StringComparison.Ordinal)
            .Replace("mode: read", "mode: write", StringComparison.Ordinal);

    private ProductSyncService SyncWithProbe(IProcedureTargetProbe? probe) =>
        new(_h.Service, _h.Store, _h.Audit, _registry, TimeProvider.System, _loader, _procRepo, _tableRepo, _virtualFilters,
            procedureTargetProbe: probe);

    private sealed class ScriptedProbe(Func<string?> result) : IProcedureTargetProbe
    {
        public int Calls { get; private set; }

        public Task<string?> CheckWriteTargetAsync(ProcedureDefinition definition, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(result());
        }
    }

    [Fact]
    public async Task Apply_PostgreSqlWriteProcedure_ProbeAdmits_Synced()
    {
        var probe = new ScriptedProbe(() => null);

        var result = await SyncWithProbe(probe).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", WriteYaml("pg"))));

        result.Applied.ShouldBeTrue();
        probe.Calls.ShouldBe(1);
        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.Mode.ShouldBe(ProcedureMode.Write);
    }

    [Fact]
    public async Task Apply_PostgreSqlWriteProcedure_ProbeRejects_PolicyRejected()
    {
        var probe = new ScriptedProbe(() => "PG_SECRET_PROBE_CODE");

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            SyncWithProbe(probe).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", WriteYaml("pg")))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
        ex.Message.ShouldNotContain("PG_SECRET_PROBE_CODE");
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Apply_PostgreSqlWriteProcedure_ProbeThrows_FailsClosed()
    {
        var probe = new ScriptedProbe(() => throw new InvalidOperationException("boom"));

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            SyncWithProbe(probe).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", WriteYaml("pg")))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Apply_PostgreSqlWriteProcedure_NoProbe_FailsClosed()
    {
        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            SyncWithProbe(null).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", WriteYaml("pg")))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [Fact]
    public async Task Apply_PostgreSqlReadProcedure_StillRejected_ProbeNotConsulted()
    {
        var probe = new ScriptedProbe(() => null);

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            SyncWithProbe(probe).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml",
                ValidProcYaml.Replace("data_source: procedures", "data_source: pg", StringComparison.Ordinal)))));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
        probe.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Apply_SqlServerWriteProcedure_ProbeNotConsulted()
    {
        var probe = new ScriptedProbe(() => "PG_ANY");

        var result = await SyncWithProbe(probe).ApplyAsync(Request("abcdef1", new ProductSyncFile("sales/orders_proc.proc.yaml", WriteYaml("procedures"))));

        result.Applied.ShouldBeTrue();
        probe.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Plan_and_apply_register_procedure_without_directory_file()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);

        var plan = await _sync.PlanAsync(Request("abcdef1", file));
        plan.Applied.ShouldBeFalse();
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc")).ShouldBeNull();

        var applied = await _sync.ApplyAsync(Request("abcdef1", file));
        applied.Applied.ShouldBeTrue();
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.State.ShouldBe(ProcedureState.Active);
        registered.Definition.ProcedureName.ShouldBe("api.usp_get_orders");

        var stored = await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc");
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
        (await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc"))!.CommitSha.ShouldBe("abcdef2");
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
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc"))!.Status.ShouldBe(DataProductStatus.Retired);
        var stored = await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc");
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
        var catalogStore = new ProductCatalogStore(writer, new NoopClassificationRepository(), TimeProvider.System, _registry);
        var service = new DataProductService(
            _h.Store,
            _h.Authority,
            new StubProductCatalogColumns(),
            TrinoSqlEngine.FastSqlEngine.Default,
            new StubContainerOwnership(),
            _h.Audit,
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
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc")).ShouldBeNull();
        (await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc")).ShouldBeNull();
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
        var catalogObject = _h.CatalogObjects.Objects[ProductSource.ObjectOf(ProductHarness.Tenant, "sales", "orders_proc")];
        catalogObject.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        catalogObject.Columns.Select(static c => c.ColumnName).ShouldBe(["order_id", "total"]);
    }

    [Fact]
    public async Task Failed_procedure_repository_upsert_rolls_back_product_and_deactivates_catalog_object()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        _procRepo.FailOnUpsert = true;

        await Should.ThrowAsync<InvalidOperationException>(() => _sync.ApplyAsync(Request("abcdef1", file)));

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc")).ShouldBeNull();
        (await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc")).ShouldBeNull();
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        _h.CatalogObjects.Objects[ProductSource.ObjectOf(ProductHarness.Tenant, "sales", "orders_proc")].Table.IsActive.ShouldBeFalse();

        // Subsequent plan/apply after recovery succeeds cleanly.
        _procRepo.FailOnUpsert = false;
        var retryPlan = await _sync.PlanAsync(Request("abcdef2", file));
        retryPlan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);

        var applied = await _sync.ApplyAsync(Request("abcdef2", file));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Create);
        _h.CatalogObjects.Objects[ProductSource.ObjectOf(ProductHarness.Tenant, "sales", "orders_proc")].Table.IsActive.ShouldBeTrue();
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
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc")).ShouldBeNull();
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();
        (await _sync.PlanAsync(Request("abcdef2") with { AllowEmpty = true })).Items.ShouldBeEmpty();
    }

    [Fact]
    public async Task Failed_catalog_persist_on_update_reverts_product_and_versions()
    {
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", ValidProcYaml);
        await _sync.ApplyAsync(Request("abcdef1", file));
        var before = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc"))!;
        var versionsBefore = await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id);

        var updatedYaml = ValidProcYaml.Replace("sha256:0123", "sha256:9999", StringComparison.Ordinal);
        _h.CatalogObjects.Fail = true;
        var ex = await Should.ThrowAsync<ProductException>(() => _sync.ApplyAsync(Request("abcdef2", new ProductSyncFile("sales/orders_proc.proc.yaml", updatedYaml))));
        ex.Code.ShouldBe(ProductErrorCodes.CatalogPersistFailed);

        var after = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_proc"))!;
        after.Version.ShouldBe(before.Version);
        after.DefinitionHash.ShouldBe(before.DefinitionHash);
        (await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id)).Count.ShouldBe(versionsBefore.Count);
        (await _procRepo.GetAsync(ProductHarness.Tenant, "orders_proc"))!.CommitSha.ShouldBe("abcdef1");
        _registry.TryGet("orders_proc", out var registered).ShouldBeTrue();
        registered!.Definition.DdlHash.ShouldStartWith("sha256:0123");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_TwoTenants_SameNamedProcedure_IsolatedInRegistryAndReconcile()
    {
        var tenantA = ProductHarness.Tenant;
        var tenantB = new TenantId("tenant-b");
        var callerA = new ProductCaller(ProductHarness.SyncIdentity, tenantA, false, true, false);
        var callerB = new ProductCaller(ProductHarness.SyncIdentity, tenantB, false, true, false);

        var yamlA = ValidProcYaml + "summary: tenant-a-proc\n";
        var yamlB = ValidProcYaml.Replace("sha256:0123", "sha256:bbbb", StringComparison.Ordinal) + "summary: tenant-b-proc\n";

        await _sync.ApplyAsync(new ProductSyncRequest(callerA, "abcdef1", [new ProductSyncFile("sales/orders_proc.proc.yaml", yamlA)]));
        await _sync.ApplyAsync(new ProductSyncRequest(callerB, "abcdef2", [new ProductSyncFile("sales/orders_proc.proc.yaml", yamlB)]));

        _registry.TryGet(tenantA, "orders_proc", out var regA).ShouldBeTrue();
        regA!.Definition.Summary.ShouldBe("tenant-a-proc");
        regA.Definition.DdlHash.ShouldStartWith("sha256:0123");

        _registry.TryGet(tenantB, "orders_proc", out var regB).ShouldBeTrue();
        regB!.Definition.Summary.ShouldBe("tenant-b-proc");
        regB.Definition.DdlHash.ShouldStartWith("sha256:bbbb");

        // Ambiguous tenant-less lookup fails closed when two tenants declare the same procedure name.
        _registry.TryGet("orders_proc", out _).ShouldBeFalse();

        // Replica reconciliation loads both tenants' procedures deterministically without skipping either.
        var replicaRegistry = new InMemoryProcedureRegistry();
        var replicaLoader = new ProcedureDefinitionLoader(replicaRegistry, _options, null, null, _virtualFilters);
        var services = new ServiceCollection();
        services.AddSingleton<IProcedureDefinitionRepository>(_procRepo);
        services.AddSingleton<ITableMetadataRepository>(_tableRepo);
        services.AddSingleton<IVirtualFilterSnapshotProvider>(_virtualFilters);
        var scopeFactory = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var registration = new ProcedureRegistrationService(replicaLoader, replicaRegistry, scopeFactory, _options);

        await registration.ValidateDueAsync(CancellationToken.None);

        replicaRegistry.TryGet(tenantA, "orders_proc", out var repA).ShouldBeTrue();
        repA!.State.ShouldBe(ProcedureState.Active);
        repA.Definition.Summary.ShouldBe("tenant-a-proc");

        replicaRegistry.TryGet(tenantB, "orders_proc", out var repB).ShouldBeTrue();
        repB!.State.ShouldBe(ProcedureState.Active);
        repB.Definition.Summary.ShouldBe("tenant-b-proc");

        // Retiring in tenant B leaves tenant A intact in both the primary registry and reconciled replica.
        var retireBReq = new ProductSyncRequest(callerB, "abcdef3", [], Retire: ["sales.orders_proc"]);
        var retireBPlan = await _sync.PlanAsync(retireBReq);
        await _sync.ApplyAsync(retireBReq with { PlanHash = retireBPlan.PlanHash });

        _registry.TryGet(tenantB, "orders_proc", out _).ShouldBeFalse();
        _registry.TryGet(tenantA, "orders_proc", out var stillA).ShouldBeTrue();
        stillA!.Definition.Summary.ShouldBe("tenant-a-proc");

        await registration.ValidateDueAsync(CancellationToken.None);
        replicaRegistry.TryGet(tenantB, "orders_proc", out _).ShouldBeFalse();
        replicaRegistry.TryGet(tenantA, "orders_proc", out var repStillA).ShouldBeTrue();
        repStillA!.State.ShouldBe(ProcedureState.Active);
        repStillA.Definition.Summary.ShouldBe("tenant-a-proc");
    }

    private sealed class InMemoryProcedureDefinitionRepository : IProcedureDefinitionRepository
    {
        private readonly Dictionary<(string Tenant, string Name), SyncedProcedureDefinition> _rows = [];

        public bool FailOnUpsert { get; set; }

        public Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default) =>
            Task.FromResult(_rows.GetValueOrDefault((tenantId.Value, name.Trim().ToLowerInvariant())));

        public Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<SyncedProcedureDefinition>>(
                _rows.Values
                    .Where(r => string.Equals(r.State, SyncedProcedureStates.Active, StringComparison.Ordinal))
                    .OrderBy(r => r.TenantId.Value, StringComparer.Ordinal)
                    .ThenBy(r => r.Name, StringComparer.Ordinal)
                    .ToList());

        public Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default)
        {
            if (FailOnUpsert)
            {
                throw new InvalidOperationException("procedure repository down");
            }

            _rows[(definition.TenantId.Value, definition.Name.Trim().ToLowerInvariant())] = definition;
            return Task.CompletedTask;
        }

        public Task DeactivateByProductAsync(
            TenantId tenantId,
            string productSchema,
            string productName,
            string commitSha,
            DateTimeOffset updatedAt,
            CancellationToken ct = default)
        {
            foreach (var key in _rows.Keys.ToList())
            {
                var row = _rows[key];
                if (row.TenantId == tenantId
                    && string.Equals(row.ProductSchema, productSchema, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(row.ProductName, productName, StringComparison.OrdinalIgnoreCase))
                {
                    _rows[key] = row with { State = SyncedProcedureStates.Retired, CommitSha = commitSha, UpdatedAt = updatedAt };
                }
            }

            return Task.CompletedTask;
        }

        public Task DeleteAsync(TenantId tenantId, string name, CancellationToken ct = default)
        {
            _rows.Remove((tenantId.Value, name.Trim().ToLowerInvariant()));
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

        public Task<IReadOnlyList<TableMetadata>> GetTablesByTenantAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.ToList());

        public Task<TableMetadata?> GetTableMetadataForTenantAsync(TenantId tenantId, TableIdentifier identifier, CancellationToken cancellationToken = default) =>
            GetTableMetadataAsync(identifier, cancellationToken);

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
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(ProductHarness.Columns(table));
    }

    private sealed class StubContainerOwnership : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    private sealed class NoopClassificationRepository : IClassificationRepository
    {
        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataClassification>>([]);
        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) =>
            Task.FromResult<DataClassification?>(null);
        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, CancellationToken ct = default) =>
            Task.FromResult(classification);
        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);
        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) =>
            Task.FromResult<ClassificationMaskRule?>(null);
        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, CancellationToken ct = default) =>
            Task.FromResult(rule);
        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ColumnClassification>>([]);
        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([]);
        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) =>
            Task.FromResult(maskOverride);
        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) =>
            Task.FromResult(false);
        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) =>
            Task.FromResult(false);
    }
}
