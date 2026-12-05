namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Products;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class DbtIngestionHardeningReviewTests
{
    private static readonly TenantId TenantA = new("warehouse");

    [Fact]
    [Trait("Category", "Security")]
    public async Task UniqueIdRebind_WritesAuditBeforeFlush_EvenWhenClassificationSyncFails()
    {
        var eventOrder = new List<string>();
        var tableId = new TableIdentifier("warehouse", "erp", "tcpvmi001108");
        var seeded = new TableMetadata
        {
            Identifier = tableId,
            OwnerTenantId = "warehouse",
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "warehouse",
                SchemaName = "erp",
                TableName = "tcpvmi001108",
                DisplayName = "tcpvmi001108",
                DocumentationSource = "dbt",
                DbtUniqueId = "source.pkg.erp.cpvmi001",
                IsActive = true
            },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "email", DataType = "varchar" }]
        };

        var tableRepo = new OrderingTableRepo([seeded], eventOrder);
        var auditWriter = new OrderingAuditWriter(eventOrder, throwOnWrite: false);
        var failingClassRepo = new ThrowingClassificationRepo();

        var service = new DbtMetadataIngestionService(
            new InMemoryProposalRepo(),
            tableRepo,
            new InMemoryLineageStore(),
            epochRepository: null,
            gatewayOptions: null,
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            logger: NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog: NullAuditLogRepository.Instance,
            auditWriter: auditWriter,
            classificationRepository: failingClassRepo);

        var manifestPayload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?>(),
            sources = new Dictionary<string, object?>
            {
                ["source.pkg.erp.tcpvmi001108"] = new
                {
                    name = "tcpvmi001108",
                    database = "warehouse",
                    schema = "erp",
                    description = "rebound table",
                    tags = Array.Empty<string>(),
                    meta = new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } },
                    columns = new Dictionary<string, object>
                    {
                        ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { classification = "PII" } }
                    }
                }
            }
        });

        using var stream = new MemoryStream(manifestPayload);
        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false),
            TenantA,
            IsClusterAdmin: true);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.IngestManifestStreamAsync(stream, caller, dryRun: false));

        auditWriter.Entries.ShouldContain(e => e.EventType == AuditEventTypes.DbtUniqueIdRebound);
        var auditIdx = eventOrder.FindIndex(x => x == $"audit:{AuditEventTypes.DbtUniqueIdRebound}");
        var flushIdx = eventOrder.FindIndex(x => x == "table:upsert");
        auditIdx.ShouldBeGreaterThanOrEqualTo(0);
        if (flushIdx >= 0)
        {
            auditIdx.ShouldBeLessThan(flushIdx);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UniqueIdRebind_WhenAuditWriterUnavailable_FailsClosedBeforePersistingRebind()
    {
        var eventOrder = new List<string>();
        var tableId = new TableIdentifier("warehouse", "erp", "tcpvmi001108");
        var seeded = new TableMetadata
        {
            Identifier = tableId,
            OwnerTenantId = "warehouse",
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "warehouse",
                SchemaName = "erp",
                TableName = "tcpvmi001108",
                DisplayName = "tcpvmi001108",
                DocumentationSource = "dbt",
                DbtUniqueId = "source.pkg.erp.cpvmi001",
                IsActive = true
            },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "email", DataType = "varchar" }]
        };

        var tableRepo = new OrderingTableRepo([seeded], eventOrder);
        var failingAudit = new OrderingAuditWriter(eventOrder, throwOnWrite: true);

        var service = new DbtMetadataIngestionService(
            new InMemoryProposalRepo(),
            tableRepo,
            new InMemoryLineageStore(),
            failingAudit,
            NullLogger<DbtMetadataIngestionService>.Instance);

        var manifestPayload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?>(),
            sources = new Dictionary<string, object?>
            {
                ["source.pkg.erp.tcpvmi001108"] = new
                {
                    name = "tcpvmi001108",
                    database = "warehouse",
                    schema = "erp",
                    description = "rebound",
                    tags = Array.Empty<string>(),
                    meta = new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } },
                    columns = new Dictionary<string, object>
                    {
                        ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
                    }
                }
            }
        });

        using var stream = new MemoryStream(manifestPayload);
        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false),
            TenantA,
            IsClusterAdmin: false);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.IngestManifestStreamAsync(stream, caller, dryRun: false));

        eventOrder.ShouldNotContain("table:upsert");
        (await tableRepo.GetTableMetadataAsync(tableId))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    public async Task MetricViewConsistency_PagesBeyondPageOne_AndCapsDiagnosticsAndWarnings()
    {
        // Page 1 has unrelated tables; page 2 has metric views; >200 divergent models trigger truncation diagnostic.
        var pagedTables = new List<TableMetadata>();
        for (var i = 0; i < 3; i++)
        {
            pagedTables.Add(new TableMetadata
            {
                Identifier = new TableIdentifier("analytics", "public", $"base_tbl_{i}"),
                OwnerTenantId = "tenant-a",
                Table = new Table { Id = Guid.NewGuid(), SchemaName = "public", TableName = $"base_tbl_{i}", IsActive = true },
                Columns = [new TableColumn { ColumnName = "id", DataType = "bigint" }]
            });
        }

        // Divergent metric view located on page 2
        pagedTables.Add(new TableMetadata
        {
            Identifier = new TableIdentifier("analytics", "public", "mv_page2"),
            OwnerTenantId = "tenant-a",
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SchemaName = "public",
                TableName = "mv_page2",
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.MetricView,
                SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["semantic_model"] = "orders_sm_0" }
            },
            Columns = [new TableColumn { ColumnName = "wrong_dim", DataType = "varchar", Role = MetricViewColumnRole.Dimension, Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["dimension"] = "ghost_dim" } }]
        });

        var baseOrders = new TableMetadata
        {
            Identifier = new TableIdentifier("analytics", "public", "orders"),
            OwnerTenantId = "tenant-a",
            Table = new Table { Id = Guid.NewGuid(), SchemaName = "public", TableName = "orders", IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "bigint" }]
        };
        pagedTables.Add(baseOrders);

        var pagedRepo = new PagedTableRepo(pagedTables, pageSize: 2);
        var opts = Microsoft.Extensions.Options.Options.Create(new GatewayOptions { Tenancy = TenancyShape.Single.Options() });
        var owner = Autheris.Application.Catalog.Semantic.SemanticTenancy.FromOptions(opts).CatalogOwner ?? new TenantId("tenant-a");
        var catalog = new InMemorySemanticCatalog(opts);
        var ingestion = new DbtSemanticManifestIngestionService(
            catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, pagedRepo, gatewayOptions: opts);

        var semanticModels = new List<object>();
        for (var i = 0; i < 210; i++)
        {
            semanticModels.Add(new
            {
                name = $"orders_sm_{i}",
                node_relation = new { relation_name = "analytics.public.orders" },
                meta = new Dictionary<string, string> { ["metric_view"] = $"analytics.public.missing_mv_{i}" },
                entities = new[] { new { name = "id", type = "primary" } },
                measures = Array.Empty<object>(),
                dimensions = Array.Empty<object>()
            });
        }

        var manifestJson = JsonSerializer.Serialize(new
        {
            version = "1.12",
            semantic_models = semanticModels,
            metrics = Array.Empty<object>()
        });

        var result = await ingestion.ParseAndIngestAsync(
            manifestJson,
            owner,
            new ProductCaller(new Sid("S-1-5-21-1-2-3-999"), owner, IsDataProductAdmin: true));

        pagedRepo.QueryCalls.ShouldBeGreaterThan(1);
        result.MetricViewDiagnostics.ShouldNotBeNull();
        result.MetricViewDiagnostics!.ShouldContain(d => d.Code == "METRIC_VIEW_DIAGNOSTICS_TRUNCATED");
        result.MetricViewDiagnostics!.Count.ShouldBeLessThanOrEqualTo(201);
        result.MetricViewDiagnostics!.ShouldContain(d => d.TableIdentifier == "analytics.public.mv_page2");
    }

    [Fact]
    public async Task MetricViewSync_LoadsSemanticCatalogOncePerSync_AndCapsDivergenceWarnings()
    {
        var opts = Microsoft.Extensions.Options.Options.Create(new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options()
        });

        var seededTables = new List<TableMetadata>();
        var nodes = new Dictionary<string, object?>();
        for (var i = 0; i < 110; i++)
        {
            var tblName = $"mv_{i}";
            var id = new TableIdentifier("analytics", "public", tblName);
            seededTables.Add(new TableMetadata
            {
                Identifier = id,
                OwnerTenantId = "warehouse",
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = "analytics",
                    SchemaName = "public",
                    TableName = tblName,
                    IsActive = true,
                    ObjectKind = DiscoveryObjectKind.MetricView,
                    DbtUniqueId = $"model.pkg.{tblName}"
                },
                Columns = [new TableColumn { ColumnName = "wrong_col", DataType = "varchar" }]
            });
            nodes[$"model.pkg.{tblName}"] = new
            {
                name = tblName,
                database = "analytics",
                schema = "public",
                config = new { materialized = "metric_view", meta = new { autheris = new { object_kind = "metric_view", semantic_model = "shared_sm" } } },
                tags = Array.Empty<string>(),
                meta = new { autheris = new { object_kind = "metric_view", semantic_model = "shared_sm", metrics = "ghost_metric" } },
                columns = new Dictionary<string, object>
                {
                    ["wrong_col"] = new { name = "wrong_col", data_type = "varchar", tags = Array.Empty<string>(), meta = new { role = "dimension" } }
                },
                depends_on = new { nodes = Array.Empty<string>() }
            };
        }

        var spyCatalog = new CountingSemanticCatalog(
            [new DbtSemanticModel("shared_sm", "d", "analytics.public.orders", [new DbtEntity("id", "primary")], [new DbtMeasure("rev", "sum", "amt", null)], [new DbtDimension("country", "categorical", null)])],
            [new DbtMetric("rev_m", "simple", "d", "Rev", null, null, ["country"], ["rev"], new Dictionary<string, string> { ["model"] = "shared_sm" })]);

        var service = new DbtMetadataIngestionService(
            new InMemoryProposalRepo(),
            new PagedTableRepo(seededTables, pageSize: 50),
            new InMemoryLineageStore(),
            epochRepository: null,
            gatewayOptions: opts,
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            logger: NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog: NullAuditLogRepository.Instance,
            semanticCatalog: spyCatalog);

        using var stream = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes,
            sources = new Dictionary<string, object?>()
        }));

        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false),
            TenantA,
            IsClusterAdmin: true);

        var syncResult = await service.IngestManifestStreamAsync(stream, caller, dryRun: true);

        spyCatalog.ListModelsCalls.ShouldBe(1);
        spyCatalog.ListMetricsCalls.ShouldBe(1);
        syncResult.Warnings.ShouldContain(w => w.Contains("capped at 100 entries", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HandleImportSemanticManifest_MapsInvalidTo400_InfraFailureTo503_AndRethrowsCancellation()
    {
        var tenancy = new SemanticTenancy(TenancyShape.Multi.Owner());
        var reqCtx = new ModuleRequestContext();
        var user = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, "gov"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-100-200-300-1"),
            new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));

        // 1. Infrastructure exception -> 503 ServiceUnavailable (never 400 DBT_MANIFEST_INVALID)
        var infraCtx = CreateHttpContext(user, "{}");
        var infraSvc = new StubSemanticIngestionService { NextException = new InvalidOperationException("db down") };
        var infraRes = await DbtEndpoints.HandleImportSemanticManifestAsync(infraCtx, reqCtx, infraSvc, tenancy);
        await infraRes.ExecuteAsync(infraCtx);
        infraCtx.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        infraCtx.Response.Body.Position = 0;
        var infraBody = await new StreamReader(infraCtx.Response.Body).ReadToEndAsync();
        infraBody.ShouldNotContain("DBT_MANIFEST_INVALID");

        // 2. SemanticManifestInvalidException -> 400 DBT_MANIFEST_INVALID
        var invalidCtx = CreateHttpContext(user, "{}");
        var invalidSvc = new StubSemanticIngestionService { NextException = new SemanticManifestInvalidException(["BAD"]) };
        var invalidRes = await DbtEndpoints.HandleImportSemanticManifestAsync(invalidCtx, reqCtx, invalidSvc, tenancy);
        await invalidRes.ExecuteAsync(invalidCtx);
        invalidCtx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // 3. OperationCanceledException when RequestAborted canceled -> rethrown
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelCtx = CreateHttpContext(user, "{}");
        cancelCtx.RequestAborted = cts.Token;
        var cancelSvc = new StubSemanticIngestionService { NextException = new OperationCanceledException(cts.Token) };
        await Should.ThrowAsync<OperationCanceledException>(() =>
            DbtEndpoints.HandleImportSemanticManifestAsync(cancelCtx, reqCtx, cancelSvc, tenancy));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtManifestStreamReader_RejectsOversizedSubtreeBeforeCloning_AndIngestionReturnsReasonCode()
    {
        var oversizedValue = new string('a', 1_200_000);
        var manifestJson = $$"""
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.pkg.big": {
              "name": "big",
              "database": "warehouse",
              "schema": "erp",
              "config": { "materialized": "table", "meta": { "blob": "{{oversizedValue}}" } },
              "tags": [],
              "columns": {}
            }
          },
          "sources": {}
        }
        """;

        using var directStream = new MemoryStream(Encoding.UTF8.GetBytes(manifestJson));
        using var reader = new DbtManifestStreamReader(directStream, maxSubtreeBytes: 1024);
        while (await reader.ReadAsync(CancellationToken.None))
        {
            if (reader.TokenType == JsonTokenType.PropertyName && reader.ValueTextEquals("meta"u8))
            {
                await reader.ReadAsync(CancellationToken.None);
                var ex = await Should.ThrowAsync<DbtManifestSubtreeTooLargeException>(() =>
                    reader.ReadSubtreeDocumentAsync(CancellationToken.None).AsTask());
                ex.ReasonCode.ShouldBe(DbtSyncReasonCodes.SubtreeSizeExceeded);
                break;
            }
        }

        // End-to-end ingestion rejection over 1 MiB default cap without crashing
        var service = new DbtMetadataIngestionService(
            new InMemoryProposalRepo(),
            new PagedTableRepo([], 100),
            new InMemoryLineageStore(),
            NullLogger<DbtMetadataIngestionService>.Instance);

        using var syncStream = new MemoryStream(Encoding.UTF8.GetBytes(manifestJson));
        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false),
            TenantA,
            IsClusterAdmin: true);
        var res = await service.IngestManifestStreamAsync(syncStream, caller, dryRun: true);
        res.Success.ShouldBeFalse();
        res.ErrorMessage.ShouldBe(DbtSyncReasonCodes.SubtreeSizeExceeded);
        res.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.SubtreeSizeExceeded, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtEndpoints_RunBoundedIngestion_CapsConcurrencyAndReturns429WhenSaturated()
    {
        using var gate = new SemaphoreSlim(DbtEndpoints.MaxConcurrentIngestions, DbtEndpoints.MaxConcurrentIngestions);
        var entered = 0;
        var releaseAll = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reqCtx = new ModuleRequestContext();

        var inFlight = new List<Task<IResult>>();
        for (var i = 0; i < DbtEndpoints.MaxConcurrentIngestions; i++)
        {
            var ctx = new DefaultHttpContext();
            inFlight.Add(DbtEndpoints.RunBoundedIngestionAsync(
                ctx,
                reqCtx,
                async () =>
                {
                    if (Interlocked.Increment(ref entered) == DbtEndpoints.MaxConcurrentIngestions)
                    {
                        allEntered.SetResult();
                    }

                    await releaseAll.Task;
                    return Results.Ok();
                },
                gate,
                TimeSpan.FromMilliseconds(20)));
        }

        await allEntered.Task.WaitAsync(TimeSpan.FromSeconds(30));

        var overflowCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        overflowCtx.Response.Body = new MemoryStream();
        var rejectedResult = await DbtEndpoints.RunBoundedIngestionAsync(
            overflowCtx,
            reqCtx,
            () => Task.FromResult(Results.Ok()),
            gate,
            TimeSpan.FromMilliseconds(20));
        await rejectedResult.ExecuteAsync(overflowCtx);

        overflowCtx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);

        releaseAll.SetResult();
        await Task.WhenAll(inFlight);
    }

    private static DefaultHttpContext CreateHttpContext(ClaimsPrincipal user, string body)
    {
        var ctx = new DefaultHttpContext { User = user };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Request.ContentLength = Encoding.UTF8.GetByteCount(body);
        return ctx;
    }

    private sealed class StubSemanticIngestionService : IDbtSemanticManifestIngestionService
    {
        public Exception? NextException { get; init; }
        public Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default) =>
            throw NextException ?? new InvalidOperationException("unexpected");
        public Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, ProductCaller caller, CancellationToken cancellationToken = default) =>
            throw NextException ?? new InvalidOperationException("unexpected");
    }

    private sealed class OrderingAuditWriter(List<string> events, bool throwOnWrite) : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            events.Add($"audit:{entry.EventType}");
            if (throwOnWrite)
            {
                throw new InvalidOperationException("Audit store unavailable");
            }
            Entries.Add(entry);
            return Task.CompletedTask;
        }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private sealed class OrderingTableRepo(IEnumerable<TableMetadata> seed, List<string> events) : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = seed.ToDictionary(t => t.Identifier);
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_tables.GetValueOrDefault(table));
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.ToList());
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            events.Add("table:upsert");
            _tables[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class ThrowingClassificationRepo : IClassificationRepository
    {
        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataClassification>>(
            [
                new DataClassification
                {
                    Scope = ClassificationScopes.Global,
                    Code = "PII",
                    DisplayName = "PII",
                    RestrictionRank = 10,
                    IsActive = true,
                    UpdatedAt = DateTimeOffset.UtcNow,
                    UpdatedBy = "sys"
                }
            ]);
        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<DataClassification?>(null);
        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);
        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult<ClassificationMaskRule?>(null);
        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ColumnClassification>>([]);
        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated classification sync failure");
        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([]);
        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) => Task.FromResult(false);
    }

    private sealed class PagedTableRepo(IReadOnlyList<TableMetadata> allTables, int pageSize) : ITableMetadataRepository
    {
        private readonly List<TableMetadata> _ordered = allTables
            .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        private readonly Dictionary<TableIdentifier, TableMetadata> _map = allTables.ToDictionary(t => t.Identifier);
        public int QueryCalls { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_map.GetValueOrDefault(table));
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_ordered);
        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            QueryCalls++;
            query.EnsureValid(out _, out _, out _, out var after);
            var matched = _ordered
                .Where(t => after is null || CatalogTableCursor.Compare(t.Identifier, after.Value) > 0)
                .Take(pageSize + 1)
                .ToList();
            var hasMore = matched.Count > pageSize;
            var items = hasMore ? matched.Take(pageSize).ToList() : matched;
            var nextAfter = hasMore ? CatalogTableCursor.Encode(items[^1].Identifier) : null;
            return Task.FromResult(new CatalogTablePage(items, nextAfter));
        }
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            _map[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class CountingSemanticCatalog(
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyList<DbtMetric> metrics) : ISemanticCatalogService
    {
        public int ListModelsCalls { get; private set; }
        public int ListMetricsCalls { get; private set; }

        public Task RegisterManifestAsync(DbtSemanticManifest manifest, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<IReadOnlyList<DbtMetric>> ListMetricsAsync(string? modelOrDataset, TenantId tenantId, CancellationToken cancellationToken = default)
        {
            ListMetricsCalls++;
            return Task.FromResult(metrics);
        }
        public Task<DbtMetric?> GetMetricAsync(string metricName, TenantId tenantId, CancellationToken cancellationToken = default) => Task.FromResult<DbtMetric?>(null);
        public Task<IReadOnlyList<DbtSemanticModel>> ListSemanticModelsAsync(TenantId tenantId, CancellationToken cancellationToken = default)
        {
            ListModelsCalls++;
            return Task.FromResult(models);
        }
        public Task<DbtSemanticModel?> GetSemanticModelAsync(string modelName, TenantId tenantId, CancellationToken cancellationToken = default) => Task.FromResult<DbtSemanticModel?>(null);
        public Task<string> GetManifestVersionAsync(TenantId tenantId, CancellationToken cancellationToken = default) => Task.FromResult("1.0");
    }

    private sealed class InMemoryProposalRepo : IDbtProposalRepository
    {
        public Task<DbtMetadataProposal> AddProposalAsync(DbtMetadataProposal proposal, CancellationToken ct = default) => Task.FromResult(proposal);
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DbtMetadataProposal>>([]);
        public Task<DbtMetadataProposal?> GetProposalByIdAsync(Guid proposalId, CancellationToken ct = default) => Task.FromResult<DbtMetadataProposal?>(null);
        public Task<DbtMetadataProposal> UpdateProposalStatusAsync(Guid proposalId, DbtProposalStatus status, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class InMemoryLineageStore : ILineageGraphStore
    {
        private readonly Dictionary<string, LineageNode> _nodes = [];
        public LineageNode? GetNode(string nodeId) => _nodes.GetValueOrDefault(nodeId);
        public bool ContainsNode(string nodeId) => _nodes.ContainsKey(nodeId);
        public void UpdateGraph(IEnumerable<LineageNode> nodes) { foreach (var n in nodes) _nodes[n.Id] = n; }
        public IReadOnlyCollection<LineageNode> GetAllNodes() => _nodes.Values;
        public int Count => _nodes.Count;
    }
}
