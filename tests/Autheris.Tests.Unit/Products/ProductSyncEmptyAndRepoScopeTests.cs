using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

[Trait("Category", "Security")]
public sealed class ProductSyncEmptyAndRepoScopeTests
{
    private const string Commit1 = "0123456789abcdef";
    private const string Commit2 = "fedcba9876543210";

    private const string OrdersViewYaml =
        "schema: sales\nname: orders_view\nkind: view\nproduct_owner: S-1-5-21-1001\nlimits:\n  max_rows: 1000\ndefinition: |\n  SELECT o.id, o.total FROM crm.public.orders o\n";

    private const string CustomersViewYaml =
        "schema: sales\nname: customers_view\nkind: view\nproduct_owner: S-1-5-21-1001\nlimits:\n  max_rows: 1000\ndefinition: |\n  SELECT c.id, c.segment FROM crm.public.customers c\n";

    private const string BillingViewYaml =
        "schema: finance\nname: billing_view\nkind: view\nproduct_owner: S-1-5-21-1002\nlimits:\n  max_rows: 1000\ndefinition: |\n  SELECT c.id, c.segment FROM crm.public.customers c\n";

    private readonly ProductHarness _h = new();
    private readonly ProductSyncService _sync;

    public ProductSyncEmptyAndRepoScopeTests()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];
        _h.Owned[ProductHarness.Bob.Value] = [ProductHarness.Customers];
        _sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
    }

    private ProductSyncRequest Request(
        string commit,
        ProductSyncFile[] files,
        bool allowEmpty = false,
        string? repository = null,
        IReadOnlyList<string>? retire = null,
        string? planHash = null,
        bool removeAll = false,
        bool requirePlanHash = false) =>
        new(_h.Caller(ProductHarness.SyncIdentity, viaSync: true), commit, files, allowEmpty, repository, retire, planHash, removeAll, requirePlanHash);

    [Fact]
    public async Task SEC_EmptyCommit_PlanAndApply_RejectedUnlessAllowEmptyOrRetire()
    {
        await _sync.ApplyAsync(Request(Commit1, [new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml)], repository: "org/sales-repo"));

        var planEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request(Commit2, [])));
        planEx.Reason.ShouldBe(ProductSyncReasons.EmptyCommit);

        var applyEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.ApplyAsync(Request(Commit2, [])));
        applyEx.Reason.ShouldBe(ProductSyncReasons.EmptyCommit);

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Status.ShouldBe(DataProductStatus.Active);
        _h.Audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.ProductSyncRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains(ProductSyncReasons.EmptyCommit, StringComparison.Ordinal));

        // Explicit allowEmpty: true succeeds as a no-op and preserves active products
        var allowPlan = await _sync.PlanAsync(Request(Commit2, [], allowEmpty: true));
        allowPlan.Items.ShouldBeEmpty();
        allowPlan.PlanHash.ShouldNotBeNullOrWhiteSpace();

        var allowApply = await _sync.ApplyAsync(Request(Commit2, [], allowEmpty: true, planHash: allowPlan.PlanHash));
        allowApply.Applied.ShouldBeTrue();
        allowApply.Items.ShouldBeEmpty();
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Status.ShouldBe(DataProductStatus.Active);

        // removeAll without repository is rejected with REPOSITORY_REQUIRED
        var noRepoEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request(Commit2, [], removeAll: true)));
        noRepoEx.Reason.ShouldBe(ProductSyncReasons.RepositoryRequired);
    }

    [Fact]
    public async Task SEC_RepositoryScoping_NeverRetiresOtherRepositoryOrLegacyProducts()
    {
        // Repo A declares two sales views; Repo B declares finance.billing_view
        await _sync.ApplyAsync(Request(
            Commit1,
            [
                new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml),
                new ProductSyncFile("sales/customers.product.yaml", CustomersViewYaml)
            ],
            repository: "org/sales-repo"));
        await _sync.ApplyAsync(Request(
            Commit1,
            [new ProductSyncFile("finance/billing.product.yaml", BillingViewYaml)],
            repository: "org/finance-repo"));

        // Verify git_repository and git_commit persisted in Product.SourceMeta and projected Table.SourceMeta
        var salesOrders = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!;
        salesOrders.SourceMeta![ProductSyncService.GitRepositoryMetaKey].ShouldBe("org/sales-repo");
        salesOrders.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe(Commit1);
        _h.CatalogObjects.Objects[ProductSource.ObjectOf(ProductHarness.Tenant, "sales", "orders_view")]
            .Table.SourceMeta![ProductSyncService.GitRepositoryMetaKey].ShouldBe("org/sales-repo");

        // Legacy Git-managed product without git_repository metadata
        await _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.SyncIdentity, viaSync: true),
            "legacy",
            "legacy_view",
            DataProductKind.View,
            "SELECT o.id FROM crm.public.orders o",
            ProductHarness.Alice));

        // Repo A commit drops customers_view -> retires ONLY sales.customers_view, leaving finance and legacy untouched
        var dropPlan = await _sync.PlanAsync(Request(
            Commit2,
            [new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml)],
            repository: "org/sales-repo"));
        dropPlan.Items.Where(static i => i.Action == ProductSyncAction.Retire)
            .Select(static i => $"{i.Schema}.{i.Name}")
            .ShouldBe(["sales.customers_view"]);

        await _sync.ApplyAsync(Request(
            Commit2,
            [new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml)],
            repository: "org/sales-repo",
            planHash: dropPlan.PlanHash));

        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "customers_view"))!.Status.ShouldBe(DataProductStatus.Retired);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Status.ShouldBe(DataProductStatus.Active);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "finance", "billing_view"))!.Status.ShouldBe(DataProductStatus.Active);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "legacy", "legacy_view"))!.Status.ShouldBe(DataProductStatus.Active);

        // Declaring finance.billing_view from org/sales-repo reports Drift REPOSITORY_DIFFERS and never overwrites it
        var driftPlan = await _sync.PlanAsync(Request(
            Commit2,
            [
                new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml),
                new ProductSyncFile("finance/billing.product.yaml", BillingViewYaml)
            ],
            repository: "org/sales-repo"));
        var driftItem = driftPlan.Items.Single(static i => i.Schema == "finance" && i.Name == "billing_view");
        driftItem.Action.ShouldBe(ProductSyncAction.Drift);
        driftItem.Reason.ShouldBe(ProductSyncService.RepositoryDiffersDriftReason);
        driftPlan.Items.ShouldNotContain(static i => i.Action == ProductSyncAction.Retire);
    }

    [Fact]
    public async Task SEC_ExplicitRetireAndRemoveAll_AppearInPlan_AndRequireMatchingPlanHash()
    {
        await _sync.ApplyAsync(Request(
            Commit1,
            [
                new ProductSyncFile("sales/orders.product.yaml", OrdersViewYaml),
                new ProductSyncFile("sales/customers.product.yaml", CustomersViewYaml)
            ],
            repository: "org/sales-repo"));
        await _sync.ApplyAsync(Request(
            Commit1,
            [new ProductSyncFile("finance/billing.product.yaml", BillingViewYaml)],
            repository: "org/finance-repo"));

        // Retiring finance.billing_view from org/sales-repo rejects with REPOSITORY_MISMATCH
        var crossRepoRetireEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.PlanAsync(Request(Commit2, [], repository: "org/sales-repo", retire: ["finance.billing_view"])));
        crossRepoRetireEx.Reason.ShouldBe(ProductSyncReasons.RepositoryMismatch);

        // Explicit retire of org/sales-repo lists both products in plan and computes planHash
        var retirePlan = await _sync.PlanAsync(Request(Commit2, [], repository: "org/sales-repo", retire: ["org/sales-repo"]));
        retirePlan.Applied.ShouldBeFalse();
        retirePlan.PlanHash.ShouldNotBeNullOrWhiteSpace();
        retirePlan.Count(ProductSyncAction.Retire).ShouldBe(2);

        // Missing planHash rejected with PLAN_HASH_REQUIRED
        var missingHashEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.ApplyAsync(Request(Commit2, [], repository: "org/sales-repo", retire: ["org/sales-repo"])));
        missingHashEx.Reason.ShouldBe(ProductSyncReasons.PlanHashRequired);

        // Mismatched planHash rejected with PLAN_HASH_MISMATCH and writes nothing
        var wrongHashEx = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            _sync.ApplyAsync(Request(Commit2, [], repository: "org/sales-repo", retire: ["org/sales-repo"], planHash: new string('b', 64))));
        wrongHashEx.Reason.ShouldBe(ProductSyncReasons.PlanHashMismatch);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Status.ShouldBe(DataProductStatus.Active);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "customers_view"))!.Status.ShouldBe(DataProductStatus.Active);

        // Matching planHash retires only org/sales-repo products; org/finance-repo remains Active
        var applied = await _sync.ApplyAsync(Request(Commit2, [], repository: "org/sales-repo", retire: ["org/sales-repo"], planHash: retirePlan.PlanHash));
        applied.Applied.ShouldBeTrue();
        applied.Count(ProductSyncAction.Retire).ShouldBe(2);
        applied.PlanHash.ShouldBe(retirePlan.PlanHash);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!.Status.ShouldBe(DataProductStatus.Retired);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "customers_view"))!.Status.ShouldBe(DataProductStatus.Retired);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "finance", "billing_view"))!.Status.ShouldBe(DataProductStatus.Active);

        // Explicit removeAll for org/finance-repo with planHash retires finance.billing_view cleanly
        var removeAllPlan = await _sync.PlanAsync(Request(Commit2, [], repository: "org/finance-repo", removeAll: true));
        removeAllPlan.Count(ProductSyncAction.Retire).ShouldBe(1);
        await _sync.ApplyAsync(Request(Commit2, [], repository: "org/finance-repo", removeAll: true, planHash: removeAllPlan.PlanHash));
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "finance", "billing_view"))!.Status.ShouldBe(DataProductStatus.Retired);
    }

    [Fact]
    public async Task SEC_EndpointMixedCommit_RequiresExactCombinedPlanHash_BeforeMutatingEitherSide()
    {
        var tableRepo = new FakeHttpApiTableRepository();
        var httpApiSync = new HttpApiSyncService(tableRepo, _h.Audit, Options.Create(new GatewayOptions()));

        var openApiSpec = """
            {
              "openapi": "3.0.3",
              "info": { "title": "CRM API", "version": "1.0.0" },
              "paths": { "/v1/customers": { "get": { "summary": "List customers" } } },
              "components": { "schemas": { "Customer": { "properties": { "id": { "type": "string" } } } } }
            }
            """;
        var apiYaml = """
            sourceName: crm
            baseUrl: https://crm.example.com
            auth:
              type: apiKey
              headerName: X-Api-Key
              secretRef: datasource:tenant-a:_gitsync:crm:api_key
            """;

        var files = new[]
        {
            new { path = "sales/orders.product.yaml", content = OrdersViewYaml },
            new { path = "apis/crm.api.yaml", content = apiYaml },
            new { path = "apis/crm.openapi.json", content = openApiSpec }
        };

        var planBody = JsonSerializer.Serialize(new { commit = Commit1, repository = "org/mixed", files });
        var planResult = await ProductEndpoints.SyncAsync(CreateEndpointContext(planBody, dryRun: true), _sync, httpApiSync: httpApiSync);
        StatusOf(planResult).ShouldBe(StatusCodes.Status200OK);
        var planJson = JsonSerializer.SerializeToElement(((IValueHttpResult)planResult).Value!);
        var combinedPlanHash = planJson.GetProperty("planHash").GetString();
        combinedPlanHash.ShouldNotBeNullOrWhiteSpace();
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        tableRepo.Tables.ShouldBeEmpty();

        // Apply without planHash -> 422 and neither side is mutated
        var missingHashApply = await ProductEndpoints.SyncAsync(CreateEndpointContext(planBody), _sync, httpApiSync: httpApiSync);
        StatusOf(missingHashApply).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        tableRepo.Tables.ShouldBeEmpty();

        // Apply with wrong planHash -> 422 and neither side is mutated
        var wrongBody = JsonSerializer.Serialize(new { commit = Commit1, repository = "org/mixed", planHash = new string('c', 64), files });
        var wrongApply = await ProductEndpoints.SyncAsync(CreateEndpointContext(wrongBody), _sync, httpApiSync: httpApiSync);
        StatusOf(wrongApply).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        tableRepo.Tables.ShouldBeEmpty();

        // Apply with exact combined planHash -> 200 and both sides applied
        var exactBody = JsonSerializer.Serialize(new { commit = Commit1, repository = "org/mixed", planHash = combinedPlanHash, files });
        var okApply = await ProductEndpoints.SyncAsync(CreateEndpointContext(exactBody), _sync, httpApiSync: httpApiSync);
        StatusOf(okApply).ShouldBe(StatusCodes.Status200OK);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldNotBeNull();
        tableRepo.Tables.ShouldContainKey(new TableIdentifier("tenant-a", "crm", "customer"));

        // Empty commit on mixed endpoint without allowEmpty -> 422
        var emptyBody = JsonSerializer.Serialize(new { commit = Commit2, files = Array.Empty<object>() });
        var emptyRejected = await ProductEndpoints.SyncAsync(CreateEndpointContext(emptyBody, dryRun: true), _sync, httpApiSync: httpApiSync);
        StatusOf(emptyRejected).ShouldBe(StatusCodes.Status422UnprocessableEntity);
    }

    private static DefaultHttpContext CreateEndpointContext(string body, bool dryRun = false)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, ProductHarness.SyncIdentity.Value)], "test");
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = ProductHarness.SyncIdentity,
            TenantId = ProductHarness.Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(["DataProductSync"]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        if (dryRun)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        return context;
    }

    private static int StatusOf(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? 0;

    private sealed class FakeHttpApiTableRepository : ITableMetadataRepository
    {
        public Dictionary<TableIdentifier, TableMetadata> Tables { get; } = [];

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(Tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            Tables[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);

        public Task FlushCatalogVersionAsync(CancellationToken ct = default) => Task.CompletedTask;
    }
}
