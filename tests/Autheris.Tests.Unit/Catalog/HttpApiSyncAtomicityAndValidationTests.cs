namespace Autheris.Tests.Unit.Catalog;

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
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Shouldly;
using Xunit;

public sealed class HttpApiSyncAtomicityAndValidationTests
{
    private const string Commit1 = "1111111111abcdef111111111111111111111111";
    private const string Commit2 = "2222222222abcdef222222222222222222222222";
    private const string Commit3 = "3333333333abcdef333333333333333333333333";
    private static readonly TenantId TenantA = new("acme");
    private static readonly Sid SyncSid = new("S-1-5-21-1000-SYNC");

    private const string MultiEndpointApiYaml = """
        sourceName: billing
        baseUrl: https://billing.example.com
        auth:
          type: none
        """;

    private const string ThreeTableOpenApiJson = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Billing API", "version": "1.0.0" },
          "paths": {
            "/v1/customers": { "get": { "summary": "List customers" } },
            "/v1/invoices": { "get": { "summary": "List invoices" } },
            "/v1/payments": { "get": { "summary": "List payments" } }
          },
          "components": {
            "schemas": {
              "Customer": { "properties": { "id": { "type": "string" } } },
              "Invoice": { "properties": { "id": { "type": "string" } } },
              "Payment": { "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

    private static HttpApiSyncCaller DefaultCaller(TenantId? tenant = null) =>
        new(SyncSid, tenant ?? TenantA, IsClusterAdmin: false, ViaSyncPath: true);

    private static HttpApiSyncFile[] ThreeTableFiles(string openApiJson = ThreeTableOpenApiJson) =>
    [
        new HttpApiSyncFile("apis/billing.api.yaml", MultiEndpointApiYaml),
        new HttpApiSyncFile("apis/billing.openapi.json", openApiJson)
    ];

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_FallbackPerItemUpsertFailureMidRun_RollsBackInTransactionAndWritesRejectionAudit()
    {
        var repo = new FakeSyncTableMetadataRepository
        {
            SimulateEmptyBatchResult = true,
            UseTransaction = true,
            FailOnUpsertCallNumber = 2
        };
        var audit = new FakeAuditWriter();
        var service = new HttpApiSyncService(repo, audit);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, ThreeTableFiles(), Repository: "org/billing")));

        repo.Tables.ShouldBeEmpty();
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.Decision == "ERROR" &&
            e.DetailsJson.Contains("APPLY_FAILED", StringComparison.Ordinal));
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.HttpApiSyncApplied);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_FallbackPerItemUpsertFailureWithoutTransaction_CompensatesCreatedAndUpdatedTablesAndAudits()
    {
        var repo = new FakeSyncTableMetadataRepository
        {
            UseTransaction = false
        };
        var audit = new FakeAuditWriter();
        var service = new HttpApiSyncService(repo, audit);

        // Seed 3 active HTTP API tables in commit 1.
        await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, ThreeTableFiles(), Repository: "org/billing"));
        repo.Tables.Count.ShouldBe(3);

        // Update all 3 tables via fallback path and fail on item 2 of 3.
        repo.SimulateEmptyBatchResult = true;
        repo.FailOnUpsertCallNumber = 2;
        var updatedSpec = ThreeTableOpenApiJson.Replace(
            "\"id\": { \"type\": \"string\" }",
            "\"id\": { \"type\": \"string\" }, \"notes\": { \"type\": \"string\" }",
            StringComparison.Ordinal);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit2,
                ThreeTableFiles(updatedSpec),
                Repository: "org/billing",
                ExpectedPreviousCommit: Commit1)));

        // Item 1 must be restored to Commit1 rather than left partially mutated at Commit2.
        repo.Tables.Count.ShouldBe(3);
        foreach (var stored in repo.Tables.Values)
        {
            stored.Table.SourceMeta![HttpApiSyncService.GitCommitMetaKey].ShouldBe(Commit1);
        }

        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.Decision == "ERROR");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_NonTransactionalFallbackCreateFailure_CompensatesCreatedItemAndPreservesCleanState()
    {
        var repo = new FakeSyncTableMetadataRepository
        {
            SimulateEmptyBatchResult = true,
            UseTransaction = false,
            FailOnUpsertCallNumber = 2
        };
        var audit = new FakeAuditWriter();
        var service = new HttpApiSyncService(repo, audit);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, ThreeTableFiles())));

        repo.Tables.ShouldBeEmpty();
        repo.DeleteCalls.ShouldBe(1);
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.Decision == "ERROR");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Ns.Customer")]
    [InlineData("Bad Name")]
    [InlineData("Bad'Name")]
    [InlineData("Bad\"Name")]
    [InlineData("123invalid")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task SEC_OpenApiSchemaKeyWithInvalidTableName_RejectedWithNamedReasonAndAudit(string schemaKey)
    {
        var (service, repo, audit) = CreateHarness();
        var invalidSpec = BuildSingleEndpointSpec(schemaKey);
        var files = new[]
        {
            new HttpApiSyncFile("apis/billing.api.yaml", MultiEndpointApiYaml),
            new HttpApiSyncFile("apis/billing.openapi.json", invalidSpec)
        };

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, files)));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.TableNameInvalid);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, files)));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.TableNameInvalid);

        repo.Tables.ShouldBeEmpty();
        audit.Entries.Count(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson.Contains(HttpApiSyncReasons.TableNameInvalid, StringComparison.Ordinal)).ShouldBe(2);
    }

    [Fact]
    public async Task Endpoint_http_api_apply_rejection_carries_stable_code_and_reason()
    {
        var (service, repo, _) = CreateHarness();
        var body = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            planHash = new string('c', 64),
            files = new[]
            {
                new { path = "apis/billing.api.yaml", content = MultiEndpointApiYaml },
                new { path = "apis/billing.openapi.json", content = ThreeTableOpenApiJson }
            }
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body), null, apply: true, httpApiSync: service);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        var json = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);
        json.GetProperty("code").GetString().ShouldBe("HTTP_API_SYNC_REJECTED");
        json.GetProperty("reason").GetString().ShouldBe(HttpApiSyncReasons.PlanHashMismatch);
        json.TryGetProperty("fileIndex", out _).ShouldBeFalse();
        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_EndpointOpenApiInvalidSchemaKey_Returns422WithNamedReasonNotGeneric400()
    {
        var (service, _, audit) = CreateHarness();
        var body = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            files = new[]
            {
                new { path = "apis/billing.api.yaml", content = MultiEndpointApiYaml },
                new { path = "apis/billing.openapi.json", content = BuildSingleEndpointSpec("Acme.Order") }
            }
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body, dryRun: true), null, httpApiSync: service);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        var json = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!);
        json.GetProperty("code").GetString().ShouldBe("HTTP_API_SYNC_REJECTED");
        json.GetProperty("reason").GetString().ShouldBe(HttpApiSyncReasons.TableNameInvalid);
        json.GetProperty("fileIndex").GetInt32().ShouldBe(1);
        json.GetProperty("detail").GetString()!.ShouldContain(HttpApiSyncReasons.TableNameInvalid);
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.DetailsJson.Contains(HttpApiSyncReasons.TableNameInvalid, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_CommitOrderingAndCompareAndSet_RejectsStaleAndMismatchedCommitsWithAudit()
    {
        var (service, repo, audit) = CreateHarness();
        var specV1 = ThreeTableOpenApiJson;
        var specV2 = ThreeTableOpenApiJson.Replace(
            "\"id\": { \"type\": \"string\" }",
            "\"id\": { \"type\": \"string\" }, \"notes\": { \"type\": \"string\" }",
            StringComparison.Ordinal);

        // Initial apply with wrong non-empty expectedPreviousCommit is rejected.
        var initialMismatch = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit1,
                ThreeTableFiles(specV1),
                Repository: "org/billing",
                ExpectedPreviousCommit: "abcdef1")));
        initialMismatch.Reason.ShouldBe(HttpApiSyncReasons.ExpectedPreviousCommitMismatch);
        repo.Tables.ShouldBeEmpty();

        // Commit 1 succeeds.
        var t1 = new DateTimeOffset(2026, 10, 1, 10, 0, 0, TimeSpan.Zero);
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            Commit1,
            ThreeTableFiles(specV1),
            Repository: "org/billing",
            ExpectedPreviousCommit: string.Empty,
            CommitTimestamp: t1));

        // Commit 2 with matching expectedPreviousCommit succeeds.
        var t2 = t1.AddMinutes(5);
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            Commit2,
            ThreeTableFiles(specV2),
            Repository: "org/billing",
            ExpectedPreviousCommit: Commit1,
            CommitTimestamp: t2,
            ParentCommits: [Commit1]));

        // Superseded Commit 1 rejected across a fresh service instance using persisted SourceMeta.
        var freshService = new HttpApiSyncService(repo, audit);
        var staleEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            freshService.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit1,
                ThreeTableFiles(specV1),
                Repository: "org/billing")));
        staleEx.Reason.ShouldBe(HttpApiSyncReasons.StaleCommit);

        // Stale expectedPreviousCommit (Commit1 when HEAD is Commit2) rejected.
        var casMismatch = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            freshService.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit3,
                ThreeTableFiles(specV1),
                Repository: "org/billing",
                ExpectedPreviousCommit: Commit1)));
        casMismatch.Reason.ShouldBe(HttpApiSyncReasons.ExpectedPreviousCommitMismatch);

        // Older CommitTimestamp rejected.
        var olderTs = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            freshService.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit3,
                ThreeTableFiles(specV1),
                Repository: "org/billing",
                ExpectedPreviousCommit: Commit2,
                CommitTimestamp: t1)));
        olderTs.Reason.ShouldBe(HttpApiSyncReasons.StaleCommit);

        // Non-descendant ParentCommits rejected.
        var nonDescendant = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            freshService.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit3,
                ThreeTableFiles(specV1),
                Repository: "org/billing",
                ParentCommits: [Commit1])));
        nonDescendant.Reason.ShouldBe(HttpApiSyncReasons.StaleCommit);

        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncRejected && e.Decision == "DENY").ShouldBe(5);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_AuditFailureAfterWrite_RollsBackHttpApiTablesAndRestoresCommitState()
    {
        var repo = new FakeSyncTableMetadataRepository();
        var audit = new FakeAuditWriter { FailOnNextAppliedAudit = true };
        var service = new HttpApiSyncService(repo, audit);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit1,
                ThreeTableFiles(),
                Repository: "org/billing",
                ExpectedPreviousCommit: string.Empty)));

        repo.Tables.ShouldBeEmpty();
        repo.DeleteCalls.ShouldBe(3);

        // Commit state must remain rolled back so retrying Commit1 with expectedPreviousCommit="" succeeds.
        audit.FailOnNextAppliedAudit = false;
        var retry = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            Commit1,
            ThreeTableFiles(),
            Repository: "org/billing",
            ExpectedPreviousCommit: string.Empty));
        retry.Applied.ShouldBeTrue();
        repo.Tables.Count.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ConcurrentAppliesForSameTenant_SerializeWithoutInterleaving()
    {
        var gateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var repo = new FakeSyncTableMetadataRepository
        {
            SimulateEmptyBatchResult = false,
            OnBatchUpsert = (callIndex, _, _) =>
            {
                if (callIndex == 1)
                {
                    gateEntered.TrySetResult();
                    return releaseGate.Task;
                }

                return Task.CompletedTask;
            }
        };
        var audit = new FakeAuditWriter();
        var service = new HttpApiSyncService(repo, audit);

        var apply1 = service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            Commit1,
            ThreeTableFiles(),
            Repository: "org/billing"));

        try
        {
            await gateEntered.Task.WaitAsync(TimeSpan.FromSeconds(30));

            // Second apply for the same tenant starts while first is inside batch upsert.
            var apply2 = service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                Commit2,
                ThreeTableFiles(),
                Repository: "org/billing",
                ExpectedPreviousCommit: Commit1));

            // Yield control so Task 2 reaches the per-tenant lock; it must not enter batch upsert until Task 1 completes.
            for (var i = 0; i < 20; i++)
            {
                await Task.Yield();
            }

            apply2.IsCompleted.ShouldBeFalse();
            repo.MaxConcurrentBatchUpserts.ShouldBe(1);
            repo.BatchUpsertCallCount.ShouldBe(1);

            releaseGate.TrySetResult();
            var results = await Task.WhenAll(apply1, apply2);

            results[0].Applied.ShouldBeTrue();
            results[1].Applied.ShouldBeTrue();
            results[1].Count(HttpApiSyncAction.Unchanged).ShouldBe(3);
            repo.MaxConcurrentBatchUpserts.ShouldBe(1);
        }
        finally
        {
            releaseGate.TrySetResult();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_UnchangedApplyAdvancesCommitHead_NextExpectedPreviousAcceptedAndStaleStillRejected()
    {
        var (service, _, _) = CreateHarness();
        HttpApiSyncRequest Req(string commit, string? expected) =>
            new(DefaultCaller(), commit, ThreeTableFiles(), Repository: "org/billing", ExpectedPreviousCommit: expected);

        await service.ApplyAsync(Req(Commit1, string.Empty));
        var unchanged = await service.ApplyAsync(Req(Commit2, Commit1));
        unchanged.Items.ShouldAllBe(i => i.Action == HttpApiSyncAction.Unchanged);

        var third = await service.ApplyAsync(Req(Commit3, Commit2));
        third.Applied.ShouldBeTrue();

        var stale = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(Req(Commit1, null)));
        stale.Reason.ShouldBe(HttpApiSyncReasons.StaleCommit);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_UnchangedApplyFollowedByAuditFailure_RestoresPreviousCommitHead()
    {
        var repo = new FakeSyncTableMetadataRepository();
        var audit = new FakeAuditWriter();
        var service = new HttpApiSyncService(repo, audit);
        HttpApiSyncRequest Req(string commit, string? expected) =>
            new(DefaultCaller(), commit, ThreeTableFiles(), Repository: "org/billing", ExpectedPreviousCommit: expected);

        await service.ApplyAsync(Req(Commit1, string.Empty));

        audit.FailOnNextAppliedAudit = true;
        await Should.ThrowAsync<InvalidOperationException>(() => service.ApplyAsync(Req(Commit2, Commit1)));
        audit.FailOnNextAppliedAudit = false;

        repo.Tables.Values.ShouldAllBe(t => t.Table.SourceMeta![HttpApiSyncService.GitCommitMetaKey] == Commit1);
        (await service.ApplyAsync(Req(Commit2, Commit1))).Applied.ShouldBeTrue();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Bad\"Name' <x>")]
    [InlineData("Bad Name")]
    public async Task SEC_TableNameInvalid_ExceptionMessageAndDetailDoNotContainRawKey(string schemaKey)
    {
        var (service, _, _) = CreateHarness();
        var files = new[]
        {
            new HttpApiSyncFile("apis/billing.api.yaml", MultiEndpointApiYaml),
            new HttpApiSyncFile("apis/billing.openapi.json", BuildSingleEndpointSpec(schemaKey + new string('z', 400)))
        };

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, files)));
        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, files)));

        foreach (var ex in new[] { planEx, applyEx })
        {
            ex.Detail.ShouldNotBeNull();
            ex.Detail.ShouldNotContain(schemaKey);
            ex.Message.ShouldNotContain(schemaKey);
            ex.Detail.ShouldNotContain(new string('z', 100));
            ex.Detail.ShouldContain("?");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SEC_SanitizeSchemaKeyForDetail_ReplacesUnsafeCharsBoundsLengthAndKeepsAllowlist()
    {
        HttpApiSyncFileParser.SanitizeSchemaKeyForDetail("Ab_9.x-Z").ShouldBe("Ab_9.x-Z");
        HttpApiSyncFileParser.SanitizeSchemaKeyForDetail("a b'c\"d\u0001e\r\nf").ShouldBe("a?b?c?d?e??f");
        HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(new string('a', 48)).ShouldBe(new string('a', 48));
        HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(new string('a', 49)).ShouldBe(new string('a', 48) + "...");
        HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(new string('\'', 500)).ShouldBe(new string('?', 48) + "...");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_FallbackWriteThrowsAfterPartialWrite_ItemIsStillCompensated()
    {
        var repo = new FakeSyncTableMetadataRepository
        {
            SimulateEmptyBatchResult = true,
            UseTransaction = false,
            ThrowAfterWriteOnUpsertCallNumber = 1
        };
        var service = new HttpApiSyncService(repo, new FakeAuditWriter());

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), Commit1, ThreeTableFiles(), Repository: "org/billing")));

        repo.Tables.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Bad\"Name' <x>")]
    [InlineData("Bad\u0001Name\r\nInjected")]
    [InlineData("Bad Name")]
    public async Task SEC_TableNameInvalid_DoesNotEchoRawSchemaKeyInResponseOrAudit(string schemaKey)
    {
        var longKey = schemaKey + new string('z', 400);
        var (service, _, audit) = CreateHarness();
        var body = JsonSerializer.Serialize(new
        {
            commit = Commit1,
            files = new[]
            {
                new { path = "apis/billing.api.yaml", content = MultiEndpointApiYaml },
                new { path = "apis/billing.openapi.json", content = BuildSingleEndpointSpec(longKey) }
            }
        });

        var result = await ProductEndpoints.SyncAsync(CreateEndpointContext(body), null, httpApiSync: service);

        var detail = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value!).GetProperty("detail").GetString()!;
        detail.ShouldNotContain(schemaKey);
        detail.ShouldNotContain(new string('z', 100));
        detail.ShouldNotContain("\u0001");
        audit.Entries.ShouldAllBe(e => !e.DetailsJson.Contains(new string('z', 100), StringComparison.Ordinal));
    }

    private static (HttpApiSyncService Service, FakeSyncTableMetadataRepository Repo, FakeAuditWriter Audit) CreateHarness()
    {
        var repo = new FakeSyncTableMetadataRepository();
        var audit = new FakeAuditWriter();
        return (new HttpApiSyncService(repo, audit), repo, audit);
    }

    private static string BuildSingleEndpointSpec(string schemaKey)
    {
        var encodedKey = JsonEncodedText.Encode(schemaKey).Value;
        return $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Billing API", "version": "1.0.0" },
          "paths": {
            "/v1/items": {
              "get": {
                "summary": "List items",
                "responses": {
                  "200": {
                    "description": "OK",
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/{{encodedKey}}" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "{{encodedKey}}": {
                "properties": {
                  "id": { "type": "string" }
                }
              }
            }
          }
        }
        """;
    }

    private static DefaultHttpContext CreateEndpointContext(string body, bool dryRun = false)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, SyncSid.Value)], "test");
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = SyncSid,
            TenantId = TenantA,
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

    private sealed class FakeSyncTableMetadataRepository : ITableMetadataRepository
    {
        private readonly object _gate = new();
        private int _upsertCalls;
        private int _activeBatchUpserts;

        public Dictionary<TableIdentifier, TableMetadata> Tables { get; } = new();
        public bool SimulateEmptyBatchResult { get; set; }
        public bool UseTransaction { get; set; }
        public int? FailOnUpsertCallNumber { get; set; }
        public int? ThrowAfterWriteOnUpsertCallNumber { get; set; }
        public int DeleteCalls { get; private set; }
        public int BatchUpsertCallCount { get; private set; }
        public int MaxConcurrentBatchUpserts { get; private set; }
        public Func<int, IReadOnlyList<TableMetadata>, CancellationToken, Task>? OnBatchUpsert { get; set; }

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

        public async Task<IReadOnlyList<CatalogTableUpsertResult>> UpsertTableMetadataBatchAsync(
            IReadOnlyList<TableMetadata> batch,
            CancellationToken ct = default)
        {
            var current = Interlocked.Increment(ref _activeBatchUpserts);
            int callNo;
            lock (_gate)
            {
                if (current > MaxConcurrentBatchUpserts)
                {
                    MaxConcurrentBatchUpserts = current;
                }

                BatchUpsertCallCount++;
                callNo = BatchUpsertCallCount;
            }

            try
            {
                if (OnBatchUpsert is not null)
                {
                    await OnBatchUpsert(callNo, batch, ct).ConfigureAwait(false);
                }

                if (SimulateEmptyBatchResult)
                {
                    return Array.Empty<CatalogTableUpsertResult>();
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

                return results;
            }
            finally
            {
                Interlocked.Decrement(ref _activeBatchUpserts);
            }
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            lock (_gate)
            {
                _upsertCalls++;
                if (FailOnUpsertCallNumber.HasValue && _upsertCalls == FailOnUpsertCallNumber.Value)
                {
                    throw new InvalidOperationException("Simulated per-item metadata upsert failure.");
                }

                Tables[metadata.Identifier] = metadata;
                if (ThrowAfterWriteOnUpsertCallNumber.HasValue && _upsertCalls == ThrowAfterWriteOnUpsertCallNumber.Value)
                {
                    throw new InvalidOperationException("Simulated failure after a partial write.");
                }

                return Task.FromResult(metadata);
            }
        }

        public Task<bool> DeleteTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
        {
            lock (_gate)
            {
                DeleteCalls++;
                return Task.FromResult(Tables.Remove(table));
            }
        }

        public async Task ExecuteInTransactionAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
        {
            if (!UseTransaction)
            {
                await operation(ct).ConfigureAwait(false);
                return;
            }

            Dictionary<TableIdentifier, TableMetadata> snapshot;
            lock (_gate)
            {
                snapshot = new Dictionary<TableIdentifier, TableMetadata>(Tables);
            }

            try
            {
                await operation(ct).ConfigureAwait(false);
            }
            catch
            {
                lock (_gate)
                {
                    Tables.Clear();
                    foreach (var (k, v) in snapshot)
                    {
                        Tables[k] = v;
                    }
                }

                throw;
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

    private sealed class FakeAuditWriter : IAuditWriter
    {
        private readonly object _gate = new();
        public List<AuditLogEntry> Entries { get; } = [];
        public bool FailOnNextAppliedAudit { get; set; }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (FailOnNextAppliedAudit && entry.EventType == AuditEventTypes.HttpApiSyncApplied)
            {
                throw new InvalidOperationException("Simulated WORM audit outage.");
            }

            lock (_gate)
            {
                Entries.Add(entry);
            }

            return Task.CompletedTask;
        }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordAsync(entry, ct);
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordAsync(entry, ct);
    }
}
