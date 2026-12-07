namespace Autheris.Tests.Unit.Products;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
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
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog.Discovery;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

[Trait("Category", "Security")]
public sealed class ProductSyncVisibilityAndDomainTests : IDisposable
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid SyncIdentity = new("S-1-5-21-9002");
    private static readonly Sid ProductOwner = new("S-1-5-21-1001");
    private static readonly Sid OtherOwner = new("S-1-5-21-1002");
    private static readonly Sid DomainOwner = new("S-1-5-21-3001");
    private static readonly Sid RegularUser = new("S-1-5-21-5001");
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

    private const string BaseViewYaml =
        "schema: sales\n" +
        "name: orders_view\n" +
        "kind: view\n" +
        "product_owner: S-1-5-21-1001\n" +
        "definition: |\n" +
        "  SELECT o.id, o.total FROM crm.public.orders o\n";

    private const string BaseProcYaml =
        "name: orders_proc\n" +
        "schema: sales\n" +
        "product_owner: S-1-5-21-1001\n" +
        "data_source: procedures\n" +
        "procedure: api.usp_get_orders\n" +
        "mode: read\n" +
        "rls: session-context\n" +
        "parameters:\n" +
        "  - name: customer_id\n" +
        "    type: int\n" +
        "    required: true\n" +
        "result_table: public.orders\n" +
        "tables:\n" +
        "  - public.orders\n" +
        "outputs:\n" +
        "  - name: order_id\n" +
        "    type: int\n" +
        "  - name: total\n" +
        "    type: decimal(10,2)\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    private readonly string _emptyProcDir = Path.Combine(Path.GetTempPath(), "autheris-sync-vis-" + Guid.NewGuid().ToString("N"));
    private readonly InMemoryDataProductRepository _products = new();
    private readonly RecordingAuditWriter _audit = new();
    private readonly InMemoryDomainRepo _domains = new();
    private readonly InMemoryProcedureRegistry _registry = new();
    private readonly InMemoryProcDefRepo _procRepo = new();
    private readonly InMemoryTableRepo _tables = new();
    private readonly StubVirtualFilters _virtualFilters = new();
    private readonly ProductCatalogStore _catalogStore;
    private readonly DataProductService _productService;
    private readonly ProductSyncService _sync;
    private readonly IOptions<GatewayOptions> _gatewayOptions;

    public ProductSyncVisibilityAndDomainTests()
    {
        Directory.CreateDirectory(_emptyProcDir);
        _tables.Add(new TableIdentifier("procedures", "public", "orders"), ["order_id", "total"]);

        _gatewayOptions = Options.Create(new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["procedures"] = new() { Provider = "SqlServer", ConnectionString = "Server=.;Database=proc;" }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    Directory = _emptyProcDir,
                    ConnectionName = "procedures",
                    AllowedSchemas = ["api"],
                    RequireDdlHashForDeclared = true,
                    MaxTimeoutSeconds = 60
                }
            }
        });

        var ownership = new StubContainerOwnership();
        var authority = new ProductAuthorityService(ownership, _products);
        _catalogStore = new ProductCatalogStore(new RecordingTableWriter(_tables), new NoopClassificationRepo(), TimeProvider.System, _registry);
        _productService = new DataProductService(
            _products, authority, new StubProductCatalogColumns(), FastSqlEngine.Default, ownership, _audit, outbox: null, catalogStore: _catalogStore);
        var loader = new ProcedureDefinitionLoader(_registry, _gatewayOptions, null, null, _virtualFilters);
        _sync = new ProductSyncService(
            _productService, _products, _audit, _registry, TimeProvider.System, loader, _procRepo, _tables, _virtualFilters, _domains);
    }

    public void Dispose()
    {
        if (Directory.Exists(_emptyProcDir))
        {
            Directory.Delete(_emptyProcDir, recursive: true);
        }
    }

    private static ProductSyncRequest Request(string commit, params ProductSyncFile[] files) =>
        new(new ProductCaller(SyncIdentity, TenantA, IsDataProductAdmin: false, ViaSyncPath: true), commit, files);

    private static GovernanceDomain MakeDomain(
        TenantId tenant,
        string name,
        CatalogVisibilityMode visibility = CatalogVisibilityMode.OnRequest,
        Guid? id = null) =>
        new(id ?? Guid.NewGuid(), tenant, name, null, null, DomainOwner, ProtectionClass.Confidential, visibility, false, 1, Now, Now);

    [Theory]
    [InlineData("Open", CatalogVisibilityMode.Open)]
    [InlineData("open", CatalogVisibilityMode.Open)]
    [InlineData("OPEN", CatalogVisibilityMode.Open)]
    [InlineData("OnRequest", CatalogVisibilityMode.OnRequest)]
    [InlineData("on_request", CatalogVisibilityMode.OnRequest)]
    [InlineData("ON_REQUEST", CatalogVisibilityMode.OnRequest)]
    public async Task Sync_parses_visibility_case_insensitively_for_both_product_and_proc_yaml(
        string rawVisibility,
        CatalogVisibilityMode expected)
    {
        var viewFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + $"visibility: {rawVisibility}\n");
        var procFile = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"visibility: {rawVisibility}\n");

        var plan = await _sync.PlanAsync(Request("abcdef1", viewFile, procFile));
        plan.Items.Count.ShouldBe(2);
        plan.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Create);

        var applied = await _sync.ApplyAsync(Request("abcdef1", viewFile, procFile));
        applied.Items.Count.ShouldBe(2);

        (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!.Visibility.ShouldBe(expected);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Visibility.ShouldBe(expected);
    }

    [Theory]
    [InlineData("Hidden")]
    [InlineData("hidden")]
    [InlineData("Public")]
    [InlineData("bogus")]
    [InlineData("\"\"")]
    public async Task Sync_rejects_invalid_visibility_for_both_product_and_proc_yaml(string invalidVisibility)
    {
        var viewFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + $"visibility: {invalidVisibility}\n");
        var exView = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", viewFile)));
        exView.Reason.ShouldBe(ProductSyncReasons.FieldInvalid);

        var procFile = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"visibility: {invalidVisibility}\n");
        var exProc = await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef2", procFile)));
        exProc.Reason.ShouldBe(ProductSyncReasons.FieldInvalid);

        (await _products.GetProductAsync(TenantA, "sales", "orders_view")).ShouldBeNull();
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc")).ShouldBeNull();
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("\"   \"")]
    public async Task Sync_rejects_blank_domain_syntax(string blankDomain)
    {
        var viewFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + $"domain: {blankDomain}\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", viewFile))))
            .Reason.ShouldBe(ProductSyncReasons.FieldInvalid);

        var procFile = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"domain: {blankDomain}\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef2", procFile))))
            .Reason.ShouldBe(ProductSyncReasons.FieldInvalid);
    }

    [Fact]
    public async Task Sync_fails_closed_for_unknown_cross_tenant_unassigned_or_unavailable_domain()
    {
        await _domains.SeedAsync(MakeDomain(TenantB, "sales-b", CatalogVisibilityMode.Open));
        await _domains.EnsureUnassignedAsync(TenantA);

        var unknownByName = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: missing-domain\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef1", unknownByName))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        var foreignDomain = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: sales-b\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef2", foreignDomain))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        var unknownByGuid = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"domain: {Guid.NewGuid():D}\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef3", unknownByGuid))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        var emptyGuid = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"domain: {Guid.Empty:D}\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef4", emptyGuid))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        var unassignedName = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: Unassigned\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => _sync.PlanAsync(Request("abcdef5", unassignedName))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        var syncWithoutDomains = new ProductSyncService(_productService, _products, _audit);
        var withDomain = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: anything\n");
        (await Should.ThrowAsync<ProductSyncRejectedException>(() => syncWithoutDomains.ApplyAsync(Request("abcdef6", withDomain))))
            .Reason.ShouldBe(ProductSyncReasons.DomainUnknown);

        (await _products.GetProductAsync(TenantA, "sales", "orders_view")).ShouldBeNull();
        _audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.ProductSyncRejected && e.Decision == "DENY");
    }

    [Fact]
    public async Task Omitted_visibility_and_domain_preserve_defaults_and_manual_settings_on_plan_and_apply()
    {
        var salesDomain = MakeDomain(TenantA, "Sales Analytics", CatalogVisibilityMode.Open);
        await _domains.SeedAsync(salesDomain);

        var viewFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml);
        var procFile = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml);

        await _sync.ApplyAsync(Request("abcdef1", viewFile, procFile));
        var createdView = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        var createdProc = (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!;
        createdView.Visibility.ShouldBe(CatalogVisibilityMode.OnRequest);
        createdProc.Visibility.ShouldBe(CatalogVisibilityMode.OnRequest);

        // Manually promote visibility and assign a governance domain outside Git sync.
        await _products.ReplaceProductAsync(
            createdView with { Visibility = CatalogVisibilityMode.Open },
            createdView.Version,
            definitionRevision: null);
        await _products.ReplaceProductAsync(
            createdProc with { Visibility = CatalogVisibilityMode.Open },
            createdProc.Version,
            definitionRevision: null);
        await _domains.AssignTablesAsync(TenantA, salesDomain.Id, [createdView.Id, createdProc.Id], DomainOwner);

        // Re-syncing the same files (without visibility/domain) plans Unchanged and keeps manual values intact.
        var plan = await _sync.PlanAsync(Request("abcdef2", viewFile, procFile));
        plan.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Unchanged);

        var applied = await _sync.ApplyAsync(Request("abcdef2", viewFile, procFile));
        applied.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Unchanged);

        (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _domains.GetContainerForTableAsync(TenantA, createdView.Id)).Container.Id.ShouldBe(salesDomain.Id);
        (await _domains.GetContainerForTableAsync(TenantA, createdProc.Id)).Container.Id.ShouldBe(salesDomain.Id);

        // Even when definition changes while visibility/domain remain omitted, manual values are preserved.
        var updatedViewFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml.Replace("o.id, o.total", "o.id", StringComparison.Ordinal));
        var updatedProcFile = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml.Replace("sha256:0123", "sha256:9999", StringComparison.Ordinal));
        var changePlan = await _sync.PlanAsync(Request("abcdef3", updatedViewFile, updatedProcFile));
        changePlan.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Change);

        await _sync.ApplyAsync(Request("abcdef3", updatedViewFile, updatedProcFile));
        (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _domains.GetContainerForTableAsync(TenantA, createdView.Id)).Container.Id.ShouldBe(salesDomain.Id);
        (await _domains.GetContainerForTableAsync(TenantA, createdProc.Id)).Container.Id.ShouldBe(salesDomain.Id);
    }

    [Fact]
    public async Task Explicit_visibility_or_domain_diff_is_reported_in_plan_and_applied_without_silent_overwrites()
    {
        var domainA = MakeDomain(TenantA, "sales-domain", CatalogVisibilityMode.OnRequest);
        var domainB = MakeDomain(TenantA, "finance-domain", CatalogVisibilityMode.Open);
        await _domains.SeedAsync(domainA);
        await _domains.SeedAsync(domainB);

        var initialView = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "visibility: Open\ndomain: sales-domain\n");
        var initialProc = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + $"visibility: Open\ndomain: {domainA.Id:D}\n");

        await _sync.ApplyAsync(Request("abcdef1", initialView, initialProc));
        var viewProd = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        var procProd = (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!;
        viewProd.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        procProd.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _domains.GetContainerForTableAsync(TenantA, viewProd.Id)).Container.Id.ShouldBe(domainA.Id);
        (await _domains.GetContainerForTableAsync(TenantA, procProd.Id)).Container.Id.ShouldBe(domainA.Id);

        // Same files plan Unchanged.
        (await _sync.PlanAsync(Request("abcdef2", initialView, initialProc))).Items.ShouldAllBe(i => i.Action == ProductSyncAction.Unchanged);

        // Simulate manual drift on visibility and domain in the store while Git files stay unchanged.
        await _products.ReplaceProductAsync(viewProd with { Visibility = CatalogVisibilityMode.OnRequest }, viewProd.Version, null);
        await _products.ReplaceProductAsync(procProd with { Visibility = CatalogVisibilityMode.OnRequest }, procProd.Version, null);
        await _domains.AssignTablesAsync(TenantA, domainB.Id, [viewProd.Id, procProd.Id], DomainOwner);

        // Plan must report Change (never Unchanged or silent overwrite on Apply).
        var driftBackPlan = await _sync.PlanAsync(Request("abcdef3", initialView, initialProc));
        driftBackPlan.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Change);

        var restored = await _sync.ApplyAsync(Request("abcdef3", initialView, initialProc));
        restored.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Change);
        (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        (await _domains.GetContainerForTableAsync(TenantA, viewProd.Id)).Container.Id.ShouldBe(domainA.Id);
        (await _domains.GetContainerForTableAsync(TenantA, procProd.Id)).Container.Id.ShouldBe(domainA.Id);

        // Domain-only manual change (visibility still matches): Plan reports Change, Apply restores domain without bumping definition version.
        var versionBefore = (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Version;
        await _domains.AssignTablesAsync(TenantA, domainB.Id, [procProd.Id], DomainOwner);
        var domainOnlyPlan = await _sync.PlanAsync(Request("abcdef4", initialView, initialProc));
        domainOnlyPlan.Items.Single(i => i.Name == "orders_proc").Action.ShouldBe(ProductSyncAction.Change);
        domainOnlyPlan.Items.Single(i => i.Name == "orders_view").Action.ShouldBe(ProductSyncAction.Unchanged);

        await _sync.ApplyAsync(Request("abcdef4", initialView, initialProc));
        (await _domains.GetContainerForTableAsync(TenantA, procProd.Id)).Container.Id.ShouldBe(domainA.Id);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.Version.ShouldBe(versionBefore);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe("abcdef4");
    }

    [Fact]
    public async Task SEC_DomainOnlyChangeUnderNewCommit_AdvancesHeadWithoutProductWriteAndRollbackRestoresState()
    {
        var domainA = MakeDomain(TenantA, "sales-domain", CatalogVisibilityMode.OnRequest);
        var domainB = MakeDomain(TenantA, "finance-domain", CatalogVisibilityMode.Open);
        await _domains.SeedAsync(domainA);
        await _domains.SeedAsync(domainB);
        var view = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "visibility: Open\ndomain: sales-domain\n");

        await _sync.ApplyAsync(Request("abcdef1", view));
        var created = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        var revisions = (await _products.GetProductVersionsAsync(TenantA, created.Id)).Count;
        await _domains.AssignTablesAsync(TenantA, domainB.Id, [created.Id], DomainOwner);

        // A failure after the work rolls back both the domain assignment and the head advance.
        _audit.FailOnEventType = AuditEventTypes.ProductSyncApplied;
        await Should.ThrowAsync<InvalidOperationException>(() => _sync.ApplyAsync(Request("abcdef2", view)));
        _audit.FailOnEventType = null;
        var rolledBack = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        rolledBack.Version.ShouldBe(created.Version);
        rolledBack.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe("abcdef1");
        (await _domains.GetContainerForTableAsync(TenantA, created.Id)).Container.Id.ShouldBe(domainB.Id);

        // The successful apply is a single meta-only write: no product version bump, no revision row.
        await _sync.ApplyAsync(Request("abcdef2", view));
        var applied = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        applied.Version.ShouldBe(created.Version);
        applied.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe("abcdef2");
        (await _products.GetProductVersionsAsync(TenantA, created.Id)).Count.ShouldBe(revisions);
        (await _domains.GetContainerForTableAsync(TenantA, created.Id)).Container.Id.ShouldBe(domainA.Id);
    }

    [Fact]
    public async Task Drift_product_with_visibility_and_domain_is_never_overwritten()
    {
        var domain = MakeDomain(TenantA, "sales-domain", CatalogVisibilityMode.Open);
        await _domains.SeedAsync(domain);

        // Create a non-Git product with a different owner / non-Git managed_by.
        var manual = await _productService.PutAsync(new ProductPutRequest(
            new ProductCaller(ProductOwner, TenantA, IsDataProductAdmin: true, CanReadAll: true),
            "sales",
            "orders_view",
            DataProductKind.View,
            "SELECT o.id FROM crm.public.orders o",
            OtherOwner));

        var file = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "visibility: Open\ndomain: sales-domain\n");
        var plan = await _sync.PlanAsync(Request("abcdef1", file));
        plan.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Drift);

        var applied = await _sync.ApplyAsync(Request("abcdef1", file));
        applied.Items.ShouldHaveSingleItem().Action.ShouldBe(ProductSyncAction.Drift);

        var stored = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        stored.Visibility.ShouldBe(CatalogVisibilityMode.OnRequest);
        stored.OwnerGroupSid.ShouldBe(OtherOwner);
        (await _domains.GetContainerForTableAsync(TenantA, manual.Id)).Container.Id.ShouldBe(Guid.Empty);
    }

    [Fact]
    public async Task Failed_commit_rolls_back_domain_assignment_atomically()
    {
        var domainA = MakeDomain(TenantA, "domain-a", CatalogVisibilityMode.OnRequest);
        var domainB = MakeDomain(TenantA, "domain-b", CatalogVisibilityMode.Open);
        await _domains.SeedAsync(domainA);
        await _domains.SeedAsync(domainB);
        await _domains.EnsureUnassignedAsync(TenantA);

        var firstFile = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: domain-a\n");
        await _sync.ApplyAsync(Request("abcdef1", firstFile));
        var viewProd = (await _products.GetProductAsync(TenantA, "sales", "orders_view"))!;
        (await _domains.GetContainerForTableAsync(TenantA, viewProd.Id)).Container.Id.ShouldBe(domainA.Id);

        // Second commit updates firstFile's domain to domain-b, then fails on secondFile's procedure repository upsert.
        var updatedFirst = new ProductSyncFile("sales/orders_view.product.yaml", BaseViewYaml + "domain: domain-b\n");
        var failingProc = new ProductSyncFile("sales/orders_proc.proc.yaml", BaseProcYaml + "domain: domain-b\n");
        _procRepo.FailOnUpsert = true;

        await Should.ThrowAsync<InvalidOperationException>(() => _sync.ApplyAsync(Request("abcdef2", updatedFirst, failingProc)));

        (await _domains.GetContainerForTableAsync(TenantA, viewProd.Id)).Container.Id.ShouldBe(domainA.Id);
        (await _products.GetProductAsync(TenantA, "sales", "orders_proc")).ShouldBeNull();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Synced_procedure_with_open_visibility_or_open_domain_is_discoverable_and_requestable_by_ungranted_caller(
        bool viaOpenProductVisibility)
    {
        var domain = MakeDomain(
            TenantA,
            "open-sales-domain",
            visibility: viaOpenProductVisibility ? CatalogVisibilityMode.OnRequest : CatalogVisibilityMode.Open);
        await _domains.SeedAsync(domain);

        var yaml = viaOpenProductVisibility
            ? BaseProcYaml + "visibility: Open\n"
            : BaseProcYaml + "domain: open-sales-domain\n";
        var closedYaml = BaseProcYaml
            .Replace("name: orders_proc", "name: closed_proc", StringComparison.Ordinal)
            .Replace("procedure: api.usp_get_orders", "procedure: api.usp_get_closed", StringComparison.Ordinal);
        var file = new ProductSyncFile("sales/orders_proc.proc.yaml", yaml);
        var closedFile = new ProductSyncFile("sales/closed_proc.proc.yaml", closedYaml);
        var applied = await _sync.ApplyAsync(Request("abcdef1", file, closedFile));
        applied.Items.Count.ShouldBe(2);
        applied.Items.ShouldAllBe(static i => i.Action == ProductSyncAction.Create);

        var procProd = (await _products.GetProductAsync(TenantA, "sales", "orders_proc"))!;
        var objectId = ProductSource.ObjectOf(TenantA, "sales", "orders_proc");
        var closedObjectId = ProductSource.ObjectOf(TenantA, "sales", "closed_proc");

        using var epochProvider = new GovernanceEpochProvider(_domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        using var protectionProvider = new ProtectionSnapshotProvider(
            _tables, _domains, epochProvider, new StaticCatalogVersionProvider(), productRepository: _products);

        var capabilities = new StubCapabilities();
        using var containerVisibility = new ContainerVisibilitySnapshotProvider(
            _domains, new EmptyVisibilityGrantRepo(), new FakeDiscoveryConsentRepository(), capabilities, epochProvider, products: _products);

        var ownership = new FakeDiscoveryOwnershipRepository();
        ownership.Owners[objectId] =
        [
            new ContainerOwnerEntry { AdSid = ProductOwner, DisplayName = "Orders Product Group", Email = "orders@example.com", IsActive = true }
        ];

        var discovery = new DiscoveryService(
            _tables, FakeAccessDecisionPoint.DenyAll(), new FakeDiscoveryConsentRepository(), new FakeDiscoveryApprovalRepository(),
            ownership, new FakeDiscoveryArtifactStore(), _audit, _gatewayOptions, Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protectionProvider, containerVisibility: containerVisibility, procedureRegistry: _registry);

        var reader = new ExternalCatalogReader(
            _tables, discovery, new FakeDiscoveryConsentRepository(), ownership, new NoopWorkflowConfigRepo(), new NoopCatalogChangeStore(),
            _gatewayOptions, protectionProvider: protectionProvider, containerVisibility: containerVisibility, procedureRegistry: _registry,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var userPrincipal = MakeUserPrincipal(RegularUser);

        var list = await reader.ListObjectsAsync(userPrincipal, TenantA, new ExternalCatalogListQuery(Kind: "procedure"));
        list.IsSuccess.ShouldBeTrue();
        var item = list.Value!.Items.ShouldHaveSingleItem();
        item.ObjectId.ShouldBe(objectId.ToString());
        item.Kind.ShouldBe("procedure");
        item.SamplesAvailable.ShouldBeFalse();
        item.Columns.ShouldBeEmpty();
        item.CallerState.ShouldNotBeNull();
        item.CallerState!.Access.ShouldBe("none");
        item.Parameters!.Select(static p => (p.Name, p.Type, p.Required)).ShouldBe([("customer_id", "int", true)]);
        item.Outputs!.Select(static o => (o.Name, o.Type)).ShouldBe([("order_id", "int"), ("total", "decimal(10,2)")]);

        var detail = await reader.GetObjectAsync(userPrincipal, TenantA, objectId.ToString());
        detail.IsSuccess.ShouldBeTrue();
        detail.Value!.Kind.ShouldBe("procedure");
        detail.Value.Columns.ShouldBeEmpty();
        detail.Value.CallerState!.Access.ShouldBe("none");

        // Default OnRequest procedure without an Open domain remains 404 OBJECT_NOT_FOUND to ungranted callers.
        var closedDetail = await reader.GetObjectAsync(userPrincipal, TenantA, closedObjectId.ToString());
        closedDetail.IsSuccess.ShouldBeFalse();
        closedDetail.Error.ShouldNotBeNull();
        closedDetail.Error!.StatusCode.ShouldBe(404);
        closedDetail.Error.Code.ShouldBe("OBJECT_NOT_FOUND");

        // Regular user without grant can request access to the open procedure; approval routes to the product owner group.
        var capturingConsent = new CapturingConsentRequestService();
        var accessRequests = new DiscoveryAccessRequestService(
            discovery, capturingConsent, _gatewayOptions, new FakeDiscoveryApprovalRepository(), Options.Create(new CatalogDiscoveryOptions()));

        var userCaller = DiscoveryTestBuilder.Caller(userPrincipal);
        var reqResult = await accessRequests.RequestAsync(
            new DiscoveryAccessRequest(objectId.Domain, objectId.Schema, objectId.TableName, "Need orders report", 14, null, null, null),
            userCaller);
        reqResult.Status.ShouldBe("PENDING");
        capturingConsent.Submissions.ShouldHaveSingleItem().TableName.ShouldBe(objectId.TableName);

        var closedReqEx = await Should.ThrowAsync<ConsentRequestException>(() => accessRequests.RequestAsync(
            new DiscoveryAccessRequest(closedObjectId.Domain, closedObjectId.Schema, closedObjectId.TableName, "Need closed", 14, null, null, null),
            userCaller));
        closedReqEx.Code.ShouldBe(DiscoveryAccessRequestService.NotFoundCode);

        var approverResolver = new ApproverResolver(
            protectionSnapshotProvider: protectionProvider, domainRepository: _domains, productRepository: _products, metadataRepository: _tables);
        var route = await approverResolver.ResolveAsync(
            TenantA, ConsentRequestKind.Data, new PermissionTarget(Table: objectId), requester: RegularUser, granteeRef: RegularUser.Value);
        route.Container.ShouldBe(new ContainerRef(ContainerKind.DataProduct, procProd.Id));
        route.OwnerGroupSid.ShouldBe(ProductOwner);
    }

    private static ClaimsPrincipal MakeUserPrincipal(Sid sid)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid.Value),
            new Claim("tenant_id", TenantA.Value)
        ], "Bearer"));
        principal.AddIdentity(new ClaimsIdentity(
            [GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)],
            "Bearer"));
        return principal;
    }

    private sealed class InMemoryDomainRepo : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<(TenantId, Guid), GovernanceDomain> _domains = [];
        private readonly Dictionary<(TenantId, Guid), Guid> _tableToDomain = [];

        public Task SeedAsync(GovernanceDomain domain)
        {
            _domains[(domain.Tenant, domain.Id)] = domain;
            return Task.CompletedTask;
        }

        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(2L);

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Where(d => d.Tenant == tenant).Skip(offset).Take(limit).ToList());

        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.GetValueOrDefault((tenant, domainId)));

        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
        {
            var stored = domain with { Version = expectedVersion + 1 };
            _domains[(domain.Tenant, domain.Id)] = stored;
            return Task.FromResult(new GovernanceDomainUpsertResult(expectedVersion == 0 ? GovernanceDomainWriteStatus.Created : GovernanceDomainWriteStatus.Updated, stored));
        }

        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            Task.FromResult(_domains.Remove((tenant, domainId)));

        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default)
        {
            if (!_domains.TryGetValue((tenant, Guid.Empty), out var d))
            {
                d = new GovernanceDomain(Guid.Empty, tenant, "Unassigned", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, true, 1, Now, Now);
                _domains[(tenant, Guid.Empty)] = d;
            }

            return Task.FromResult(d);
        }

        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var tableId in tableIds)
            {
                _tableToDomain[(tenant, tableId)] = domainId;
            }

            return Task.CompletedTask;
        }

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((null, new Dictionary<string, ObjectProtection>()));

        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => Task.CompletedTask;

        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            if (_tableToDomain.TryGetValue((tenant, tableId), out var domainId) &&
                _domains.TryGetValue((tenant, domainId), out var dom))
            {
                return Task.FromResult(new ContainerDefaults(
                    new ContainerRef(ContainerKind.Domain, dom.Id),
                    dom.OwnerGroupSid,
                    dom.DefaultClass,
                    dom.Visibility,
                    IsValid: !dom.IsSystemUnassigned));
            }

            return Task.FromResult(ContainerDefaults.Unassigned);
        }
    }

    private sealed class InMemoryTableRepo : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = [];

        public void Add(TableIdentifier id, IReadOnlyList<string> columns)
        {
            _tables[id] = new TableMetadata
            {
                Identifier = id,
                OwnerTenantId = TenantA.Value,
                Table = new Table { Id = Guid.NewGuid(), SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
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
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier identifier, IReadOnlyList<string> primaryKeyColumns, IReadOnlyList<TableIndexDefinition> indexes, IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken cancellationToken = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class RecordingTableWriter(InMemoryTableRepo repo) : IProductCatalogObjectWriter
    {
        public Task<TableMetadata> UpsertAsync(TenantId tenant, TableMetadata metadata, CancellationToken ct = default)
        {
            ProductSource.EnsureProductObject(tenant, metadata);
            return repo.UpsertTableMetadataAsync(metadata, ct);
        }
    }

    private sealed class InMemoryProcDefRepo : IProcedureDefinitionRepository
    {
        private readonly Dictionary<(string Tenant, string Name), SyncedProcedureDefinition> _rows = [];
        public bool FailOnUpsert { get; set; }

        public Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default) =>
            Task.FromResult(_rows.GetValueOrDefault((tenantId.Value, name.Trim().ToLowerInvariant())));
        public Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<SyncedProcedureDefinition>>(_rows.Values.Where(r => r.State == SyncedProcedureStates.Active).ToList());
        public Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default)
        {
            if (FailOnUpsert) throw new InvalidOperationException("procedure repository down");
            _rows[(definition.TenantId.Value, definition.Name.Trim().ToLowerInvariant())] = definition;
            return Task.CompletedTask;
        }
        public Task DeactivateByProductAsync(TenantId tenantId, string productSchema, string productName, string commitSha, DateTimeOffset updatedAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteAsync(TenantId tenantId, string name, CancellationToken ct = default)
        {
            _rows.Remove((tenantId.Value, name.Trim().ToLowerInvariant()));
            return Task.CompletedTask;
        }
    }

    private sealed class StubVirtualFilters : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(new VirtualFilterSnapshot(0, [], []));
        public void Invalidate() { }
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

    private sealed class NoopClassificationRepo : IClassificationRepository
    {
        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DataClassification>>([]);
        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<DataClassification?>(null);
        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, CancellationToken ct = default) => Task.FromResult(classification);
        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);
        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<ClassificationMaskRule?>(null);
        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, CancellationToken ct = default) => Task.FromResult(rule);
        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ColumnClassification>>([]);
        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([]);
        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) => Task.FromResult(maskOverride);
        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult(false);
    }

    private sealed class StaticCatalogVersionProvider : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(new CatalogVersion(1, 1));
        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult("1:1");
    }

    private sealed class EmptyVisibilityGrantRepo : ICatalogVisibilityGrantRepository
    {
        public Task<CatalogVisibilityGrant> CreateAsync(CatalogVisibilityGrant grant, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(grant);
        public Task<CatalogVisibilityGrant?> GetByIdAsync(TenantId tenantId, Guid grantId, CancellationToken ct = default) => Task.FromResult<CatalogVisibilityGrant?>(null);
        public Task<bool> RevokeAsync(TenantId tenantId, Guid grantId, Sid revokedBySid, string reason, DateTimeOffset revokedAt, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(false);
        public Task<int> RevokeAllForSubjectAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, Sid revokedBySid, string reason, DateTimeOffset revokedAt, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListActiveForSubjectsAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CatalogVisibilityGrant>>([]);
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListByContainerAsync(TenantId tenantId, ContainerKind containerKind, Guid containerId, bool includeInactive = false, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CatalogVisibilityGrant>>([]);
    }

    private sealed class StubCapabilities : IGovernanceCapabilities
    {
        public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) => false;
        public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => false;
        public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext caller, ContainerRef container, CancellationToken ct = default) => ValueTask.FromResult(false);
        public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext caller, ContainerRef container, TenantId tenant, CancellationToken ct = default) => ValueTask.FromResult(false);
        public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId objectTenant) => false;
    }

    private sealed class NoopWorkflowConfigRepo : IConsentWorkflowConfigRepository
    {
        public Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<ConsentWorkflowRoute?>(null);
        public Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(TenantId tenantId, Guid systemId, CancellationToken ct = default) =>
            Task.FromResult<ExternalWorkflowSystem?>(null);
    }

    private sealed class NoopCatalogChangeStore : ICatalogChangeStore
    {
        public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(TenantId tenantId, CancellationToken ct = default) => Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(new Dictionary<string, CatalogObjectVersionRow>());
        public Task<long> ApplyVersionChangesAsync(TenantId tenantId, IReadOnlyList<CatalogVersionUpsert> upserts, DateTimeOffset changedAt, CancellationToken ct = default) => Task.FromResult(0L);
        public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(TenantId tenantId, long sinceSeq, int limit, CancellationToken ct = default) => Task.FromResult(new CatalogChangesFeedResult([], 0));
        public Task<IReadOnlyList<TenantId>> ListKnownTenantIdsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TenantId>>([]);
    }

    private sealed class CapturingConsentRequestService : IConsentRequestService
    {
        public List<ConsentRequestSubmission> Submissions { get; } = [];
        public Task<SubmitConsentRequestResult> SubmitAsync(ConsentRequestSubmission submission, CancellationToken ct = default)
        {
            Submissions.Add(submission);
            return Task.FromResult(new SubmitConsentRequestResult { RequestId = Guid.NewGuid(), Status = "PENDING", Message = "ok" });
        }
        public Task<bool> WithdrawAsync(Guid requestId, ClaimsPrincipal principal, CancellationToken ct = default) => Task.FromResult(false);
    }
}
