namespace Autheris.Tests.Unit.Products;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

public sealed class ProductSyncAtomicityAndCommitOrderTests
{
    private const string Commit1 = "1111111111111111111111111111111111111111";
    private const string Commit2 = "2222222222222222222222222222222222222222";
    private const string Commit3 = "3333333333333333333333333333333333333333";

    private const string ProductOrdersYaml = """
        schema: sales
        name: orders_view
        kind: view
        product_owner: S-1-5-21-1001
        definition: |
          SELECT o.id, o.total FROM crm.public.orders o
        """;

    private const string ProductExistingYaml = """
        schema: sales
        name: existing_view
        kind: view
        product_owner: S-1-5-21-1001
        definition: |
          SELECT c.id FROM crm.public.customers c
        """;

    private const string ApiMetadataYaml = """
        sourceName: crm
        baseUrl: https://crm.example.com
        auth:
          type: none
        """;

    private const string ApiOpenApiJson = """
        {
          "openapi": "3.0.3",
          "info": { "title": "CRM API", "version": "1.0.0" },
          "paths": {
            "/v1/customers": { "get": { "summary": "List customers" } },
            "/v1/orders": { "get": { "summary": "List orders" } }
          },
          "components": {
            "schemas": {
              "Customer": { "properties": { "id": { "type": "string" } } },
              "Order": { "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

    private readonly ProductHarness _h = new();

    private static HttpContext CreateEndpointContext(string body, bool dryRun = false)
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

    private static string ExtractPlanHash(IResult result)
    {
        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status200OK);
        var json = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);
        return json.GetProperty("planHash").GetString()!;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_MixedApply_FailingHttpApiApply_NeverTouchesProductsOrRetirements()
    {
        var productSync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var tableRepo = new FakeMixedTableRepository();
        var httpApiSync = new HttpApiSyncService(tableRepo, _h.Audit);

        // Seed an existing Git-managed product so we verify retirements and updates are untouched.
        await productSync.ApplyAsync(new ProductSyncRequest(
            _h.Caller(ProductHarness.SyncIdentity, viaSync: true),
            Commit1,
            [new ProductSyncFile("sales/existing.product.yaml", ProductExistingYaml)],
            Repository: "org/mixed"));

        var files = new[]
        {
            new { path = "sales/orders.product.yaml", content = ProductOrdersYaml },
            new { path = "apis/crm.api.yaml", content = ApiMetadataYaml },
            new { path = "apis/crm.openapi.json", content = ApiOpenApiJson }
        };

        // Fail HTTP API batch write on apply before products are mutated.
        var planNoCasBody = JsonSerializer.Serialize(new { commit = Commit2, repository = "org/mixed", files });
        var planResult = await ProductEndpoints.SyncAsync(CreateEndpointContext(planNoCasBody, dryRun: true), productSync, httpApiSync: httpApiSync);
        var combinedHash = ExtractPlanHash(planResult);

        tableRepo.FailOnBatchUpsert = true;
        var applyBody = JsonSerializer.Serialize(new { commit = Commit2, repository = "org/mixed", planHash = combinedHash, files });

        await Should.ThrowAsync<InvalidOperationException>(() =>
            ProductEndpoints.SyncAsync(CreateEndpointContext(applyBody), productSync, httpApiSync: httpApiSync));

        // Product creation and retirement must remain untouched.
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        var existing = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "existing_view"))!;
        existing.Status.ShouldBe(DataProductStatus.Active);
        existing.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe(Commit1);
        tableRepo.Tables.ShouldBeEmpty();
        _h.Audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.HttpApiSyncRejected && e.Decision == "ERROR");
        _h.Audit.Entries.Count(e => e.EventType == AuditEventTypes.ProductSyncApplied).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_MixedApply_FailingProductApplyAfterHttpApiCommit_CompensatesHttpApiTablesAndCommitState()
    {
        var productSync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var tableRepo = new FakeMixedTableRepository();
        var httpApiSync = new HttpApiSyncService(tableRepo, _h.Audit);

        var files = new[]
        {
            new { path = "sales/orders.product.yaml", content = ProductOrdersYaml },
            new { path = "apis/crm.api.yaml", content = ApiMetadataYaml },
            new { path = "apis/crm.openapi.json", content = ApiOpenApiJson }
        };

        var planBody = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            repository = "org/mixed",
            expectedPreviousCommit = string.Empty,
            files
        });
        var planResult = await ProductEndpoints.SyncAsync(CreateEndpointContext(planBody, dryRun: true), productSync, httpApiSync: httpApiSync);
        var combinedHash = ExtractPlanHash(planResult);

        // Simulate product catalog persistence outage AFTER HTTP API apply commits.
        _h.CatalogObjects.Fail = true;
        var applyBody = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            repository = "org/mixed",
            expectedPreviousCommit = string.Empty,
            planHash = combinedHash,
            files
        });

        var failResult = await ProductEndpoints.SyncAsync(CreateEndpointContext(applyBody), productSync, httpApiSync: httpApiSync);
        ((IStatusCodeHttpResult)failResult).StatusCode.ShouldBe(StatusCodes.Status409Conflict);

        // Both sides must be rolled back cleanly.
        tableRepo.Tables.ShouldBeEmpty();
        tableRepo.DeleteCalls.ShouldBe(2);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();
        _h.Audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.ProductSyncRejected && e.Decision == "ERROR");
        _h.Audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.HttpApiSyncRejected && e.Decision == "ERROR");

        // HTTP API commit state was restored on compensation, so retrying Commit1 with expectedPreviousCommit="" succeeds.
        _h.CatalogObjects.Fail = false;
        var retryResult = await ProductEndpoints.SyncAsync(CreateEndpointContext(applyBody), productSync, httpApiSync: httpApiSync);
        ((IStatusCodeHttpResult)retryResult).StatusCode.ShouldBe(StatusCodes.Status200OK);
        tableRepo.Tables.Count.ShouldBe(2);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_MixedApply_PartialCompensationFailure_ReturnsStructuredPartialApplyResponseAndAudit()
    {
        var productSync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var tableRepo = new FakeMixedTableRepository
        {
            FailDeleteForTableName = "order"
        };
        var httpApiSync = new HttpApiSyncService(tableRepo, _h.Audit);

        var files = new[]
        {
            new { path = "sales/orders.product.yaml", content = ProductOrdersYaml },
            new { path = "apis/crm.api.yaml", content = ApiMetadataYaml },
            new { path = "apis/crm.openapi.json", content = ApiOpenApiJson }
        };

        var planBody = JsonSerializer.Serialize(new { commit = Commit1, repository = "org/mixed", files });
        var combinedHash = ExtractPlanHash(
            await ProductEndpoints.SyncAsync(CreateEndpointContext(planBody, dryRun: true), productSync, httpApiSync: httpApiSync));

        _h.CatalogObjects.Fail = true;
        var applyBody = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            repository = "org/mixed",
            planHash = combinedHash,
            files
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(applyBody), productSync, httpApiSync: httpApiSync);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status500InternalServerError);
        var json = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);
        json.GetProperty("code").GetString().ShouldBe("MIXED_SYNC_PARTIAL_APPLY");
        json.GetProperty("partialApply").GetBoolean().ShouldBeTrue();
        json.GetProperty("applied").GetBoolean().ShouldBeFalse();
        json.GetProperty("products").GetProperty("applied").GetBoolean().ShouldBeFalse();
        json.GetProperty("products").GetProperty("rolledBack").GetBoolean().ShouldBeTrue();

        var httpApis = json.GetProperty("httpApis");
        httpApis.GetProperty("compensationFailedCount").GetInt32().ShouldBe(1);
        var committedNames = httpApis.GetProperty("committed").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToList();
        var rolledBackNames = httpApis.GetProperty("rolledBack").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToList();
        committedNames.ShouldBe(["order"]);
        rolledBackNames.ShouldBe(["customer"]);

        _h.Audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.DetailsJson.Contains("\"partial_apply\":true", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_UnchangedApplyAdvancesCommitHead_NextExpectedPreviousAcceptedAndStaleStillRejected()
    {
        var sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var caller = _h.Caller(ProductHarness.SyncIdentity, viaSync: true);
        var file = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml);
        ProductSyncRequest Req(string commit, string? expected) =>
            new(caller, commit, [file], Repository: "org/main-repo", ExpectedPreviousCommit: expected);

        await sync.ApplyAsync(Req(Commit1, string.Empty));
        var unchanged = await sync.ApplyAsync(Req(Commit2, Commit1));
        unchanged.Items.ShouldAllBe(i => i.Action == ProductSyncAction.Unchanged);

        var third = await sync.ApplyAsync(Req(Commit3, Commit2));
        third.Applied.ShouldBeTrue();

        var stale = await Should.ThrowAsync<ProductSyncRejectedException>(() => sync.ApplyAsync(Req(Commit1, null)));
        stale.Reason.ShouldBe(ProductSyncReasons.StaleCommit);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_UnchangedApply_AdvancesHeadWithoutVersionBumpOrRevisionRow()
    {
        var sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var caller = _h.Caller(ProductHarness.SyncIdentity, viaSync: true);
        var file = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml);
        ProductSyncRequest Req(string commit, string? expected) =>
            new(caller, commit, [file], Repository: "org/main-repo", ExpectedPreviousCommit: expected);

        await sync.ApplyAsync(Req(Commit1, string.Empty));
        var before = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!;
        var revisionsBefore = (await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id)).Count;

        await sync.ApplyAsync(Req(Commit2, Commit1));

        var after = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!;
        after.Version.ShouldBe(before.Version);
        (await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id)).Count.ShouldBe(revisionsBefore);
        after.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe(Commit2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_UnchangedApplyFollowedByAuditFailure_RestoresProductVersionRevisionsAndHead()
    {
        var sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var caller = _h.Caller(ProductHarness.SyncIdentity, viaSync: true);
        var file = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml);
        ProductSyncRequest Req(string commit, string? expected) =>
            new(caller, commit, [file], Repository: "org/main-repo", ExpectedPreviousCommit: expected);

        await sync.ApplyAsync(Req(Commit1, string.Empty));
        var before = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!;
        var revisionsBefore = (await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id)).Count;

        _h.Audit.FailOnEventType = AuditEventTypes.ProductSyncApplied;
        await Should.ThrowAsync<InvalidOperationException>(() => sync.ApplyAsync(Req(Commit2, Commit1)));
        _h.Audit.FailOnEventType = null;

        var after = (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view"))!;
        after.Version.ShouldBe(before.Version);
        (await _h.Store.GetProductVersionsAsync(ProductHarness.Tenant, before.Id)).Count.ShouldBe(revisionsBefore);
        after.SourceMeta![ProductSyncService.GitCommitMetaKey].ShouldBe(Commit1);

        (await sync.ApplyAsync(Req(Commit2, Commit1))).Applied.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_CommitOrderingAndCas_RejectsMismatchedExpectedPreviousAndStaleCommitsAcrossRestarts()
    {
        var sync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);
        var caller = _h.Caller(ProductHarness.SyncIdentity, viaSync: true);
        var file1 = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml);
        var file2 = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml.Replace("o.total", "o.customer_id", StringComparison.Ordinal));

        // Initial apply with non-empty expectedPreviousCommit must fail closed.
        var initialMismatch = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            sync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit1,
                [file1],
                Repository: "org/main-repo",
                ExpectedPreviousCommit: "abcdef1")));
        initialMismatch.Reason.ShouldBe(ProductSyncReasons.ExpectedPreviousCommitMismatch);
        (await _h.Store.GetProductAsync(ProductHarness.Tenant, "sales", "orders_view")).ShouldBeNull();

        // Commit 1 succeeds.
        var t1 = new DateTimeOffset(2026, 10, 1, 9, 0, 0, TimeSpan.Zero);
        await sync.ApplyAsync(new ProductSyncRequest(
            caller,
            Commit1,
            [file1],
            Repository: "org/main-repo",
            ExpectedPreviousCommit: string.Empty,
            CommitTimestamp: t1));

        // Failed apply on Commit3 does not advance commit state.
        await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            sync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit3,
                [new ProductSyncFile("sales/bad.product.yaml", "invalid: [yaml")],
                Repository: "org/main-repo",
                ExpectedPreviousCommit: Commit1)));

        // Commit 2 referencing Commit1 still succeeds.
        var t2 = t1.AddMinutes(10);
        await sync.ApplyAsync(new ProductSyncRequest(
            caller,
            Commit2,
            [file2],
            Repository: "org/main-repo",
            ExpectedPreviousCommit: Commit1,
            CommitTimestamp: t2,
            ParentCommits: [Commit1]));

        // Fresh ProductSyncService instance uses persisted SourceMeta commit history.
        var freshSync = new ProductSyncService(_h.Service, _h.Store, _h.Audit);

        var staleCommit = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            freshSync.ApplyAsync(new ProductSyncRequest(caller, Commit1, [file1], Repository: "org/main-repo")));
        staleCommit.Reason.ShouldBe(ProductSyncReasons.StaleCommit);

        var casMismatch = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            freshSync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit3,
                [file1],
                Repository: "org/main-repo",
                ExpectedPreviousCommit: Commit1)));
        casMismatch.Reason.ShouldBe(ProductSyncReasons.ExpectedPreviousCommitMismatch);

        var staleTimestamp = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            freshSync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit3,
                [file1],
                Repository: "org/main-repo",
                ExpectedPreviousCommit: Commit2,
                CommitTimestamp: t1)));
        staleTimestamp.Reason.ShouldBe(ProductSyncReasons.StaleCommit);

        var nonDescendant = await Should.ThrowAsync<ProductSyncRejectedException>(() =>
            freshSync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit3,
                [file1],
                Repository: "org/main-repo",
                ParentCommits: [Commit1])));
        nonDescendant.Reason.ShouldBe(ProductSyncReasons.StaleCommit);

        // Separate source repository tracks its own independent commit sequence.
        var otherRepo = await freshSync.ApplyAsync(new ProductSyncRequest(
            caller,
            Commit1,
            [new ProductSyncFile("sales/existing.product.yaml", ProductExistingYaml)],
            Repository: "org/other-repo",
            ExpectedPreviousCommit: string.Empty));
        otherRepo.Applied.ShouldBeTrue();

        _h.Audit.Entries.Count(e => e.EventType == AuditEventTypes.ProductSyncRejected && e.Decision == "DENY").ShouldBe(6);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ConcurrentAppliesForSameTenant_SerializeWithoutInterleaving()
    {
        var appliedAuditEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstAudit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gatingRepo = new CountingProductRepository(_h.Store);
        var gatingAudit = new GatingAuditWriter(_h.Audit, appliedAuditEntered, releaseFirstAudit);
        var sync = new ProductSyncService(_h.Service, gatingRepo, gatingAudit);
        var caller = _h.Caller(ProductHarness.SyncIdentity, viaSync: true);
        var file = new ProductSyncFile("sales/orders.product.yaml", ProductOrdersYaml);

        var apply1 = sync.ApplyAsync(new ProductSyncRequest(
            caller,
            Commit1,
            [file],
            Repository: "org/concurrent-repo",
            ExpectedPreviousCommit: string.Empty));

        try
        {
            await appliedAuditEntered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            var listCallsAfterFirstBuild = gatingRepo.ListCalls;

            // Concurrent second apply expects Commit1, which only becomes visible once apply1 completes and releases lock.
            var apply2 = sync.ApplyAsync(new ProductSyncRequest(
                caller,
                Commit2,
                [file],
                Repository: "org/concurrent-repo",
                ExpectedPreviousCommit: Commit1));

            for (var i = 0; i < 20; i++)
            {
                await Task.Yield();
            }

            apply2.IsCompleted.ShouldBeFalse();
            gatingRepo.ListCalls.ShouldBe(listCallsAfterFirstBuild);

            releaseFirstAudit.TrySetResult();
            var results = await Task.WhenAll(apply1, apply2);

            results[0].Applied.ShouldBeTrue();
            results[0].Count(ProductSyncAction.Create).ShouldBe(1);
            results[1].Applied.ShouldBeTrue();
            results[1].Count(ProductSyncAction.Unchanged).ShouldBe(1);
            gatingRepo.ListCalls.ShouldBe(listCallsAfterFirstBuild + 1);
        }
        finally
        {
            releaseFirstAudit.TrySetResult();
        }
    }

    private sealed class FakeMixedTableRepository : ITableMetadataRepository
    {
        private readonly object _gate = new();
        public Dictionary<TableIdentifier, TableMetadata> Tables { get; } = new();
        public bool FailOnBatchUpsert { get; set; }
        public string? FailDeleteForTableName { get; set; }
        public int DeleteCalls { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
        {
            lock (_gate)
            {
                return Task.FromResult(Tables.TryGetValue(table, out var meta) ? meta : null);
            }
        }

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
        {
            lock (_gate)
            {
                return Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());
            }
        }

        public Task<IReadOnlyList<CatalogTableUpsertResult>> UpsertTableMetadataBatchAsync(
            IReadOnlyList<TableMetadata> batch,
            CancellationToken ct = default)
        {
            if (FailOnBatchUpsert)
            {
                throw new InvalidOperationException("Simulated HTTP API batch upsert failure.");
            }

            var results = new List<CatalogTableUpsertResult>(batch.Count);
            lock (_gate)
            {
                foreach (var item in batch)
                {
                    var existed = Tables.ContainsKey(item.Identifier);
                    Tables[item.Identifier] = item;
                    results.Add(new CatalogTableUpsertResult(
                        item,
                        existed ? CatalogUpsertKind.Updated : CatalogUpsertKind.Created,
                        CatalogWriteClassification.Additive));
                }
            }

            return Task.FromResult<IReadOnlyList<CatalogTableUpsertResult>>(results);
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            lock (_gate)
            {
                Tables[metadata.Identifier] = metadata;
                return Task.FromResult(metadata);
            }
        }

        public Task<bool> DeleteTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
        {
            if (!string.IsNullOrEmpty(FailDeleteForTableName) &&
                string.Equals(table.TableName, FailDeleteForTableName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Simulated HTTP API rollback delete failure.");
            }

            lock (_gate)
            {
                DeleteCalls++;
                return Task.FromResult(Tables.Remove(table));
            }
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

    private sealed class CountingProductRepository(IDataProductRepository inner) : IDataProductRepository
    {
        private int _listCalls;
        public int ListCalls => Volatile.Read(ref _listCalls);

        public Task<DataProduct?> GetProductAsync(TenantId tenant, string schema, string name, CancellationToken ct = default) =>
            inner.GetProductAsync(tenant, schema, name, ct);

        public Task<DataProduct?> GetProductByIdAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            inner.GetProductByIdAsync(tenant, productId, ct);

        public Task<IReadOnlyList<DataProduct>> ListProductsAsync(TenantId tenant, string? afterKey, int limit, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _listCalls);
            return inner.ListProductsAsync(tenant, afterKey, limit, ct);
        }

        public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default) =>
            inner.ListScheduledProductsAsync(after, limit, ct);

        public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default) =>
            inner.CreateProductAsync(product, firstRevision, ct);

        public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default) =>
            inner.ReplaceProductAsync(product, expectedVersion, definitionRevision, ct);

        public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            inner.GetProductVersionsAsync(tenant, productId, ct);

        public Task<bool> DeleteCreatedProductAsync(TenantId tenant, Guid productId, int expectedVersion, CancellationToken ct = default) =>
            inner.DeleteCreatedProductAsync(tenant, productId, expectedVersion, ct);

        public Task<bool> RevertReplacedProductAsync(TenantId tenant, DataProduct previous, int expectedVersion, int? removeVersion = null, CancellationToken ct = default) =>
            inner.RevertReplacedProductAsync(tenant, previous, expectedVersion, removeVersion, ct);
    }

    private sealed class GatingAuditWriter(
        IAuditWriter inner,
        TaskCompletionSource appliedEntered,
        TaskCompletionSource releaseFirst) : IAuditWriter
    {
        private int _appliedCount;

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => inner.RecordAsync(entry, ct);

        public async Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (entry.EventType == AuditEventTypes.ProductSyncApplied && Interlocked.Increment(ref _appliedCount) == 1)
            {
                appliedEntered.TrySetResult();
                await releaseFirst.Task.ConfigureAwait(false);
            }

            await inner.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => inner.RecordBestEffortAsync(entry, ct);
    }
}
