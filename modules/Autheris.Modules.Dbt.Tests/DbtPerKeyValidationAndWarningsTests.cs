namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtPerKeyValidationAndWarningsTests
{
    private static readonly TableIdentifier OrdersId = new("warehouse", "dbo", "orders");

    private static DbtMetadataIngestionService CreateService(
        InMemoryTableMetadataRepository metaRepo,
        GatewayOptions? options = null) =>
        new(
            new InMemoryDbtProposalRepository(),
            metaRepo,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            gatewayOptions: options is null ? null : Options.Create(options),
            sqlEndpointLoader: null,
            relationRepository: new InMemoryTableRelationRepository(),
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            logger: NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog: new InMemoryAuditLogRepository(),
            columnProbe: FakeSourceColumnProbe.Unavailable);

    private static TableMetadata SeedTable(TableIdentifier id, params string[] columns) => new()
    {
        Identifier = id,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = id.Domain,
            SchemaName = id.Schema,
            TableName = id.TableName,
            SourceType = "PostgreSQL",
            IsActive = true
        },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "integer" }).ToList()
    };

    private static MemoryStream ManifestStream(Dictionary<string, object> nodes) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object> { ["nodes"] = nodes }));

    private static Dictionary<string, object> ModelNode(
        string name,
        string[] columns,
        object[]? constraints = null)
    {
        var cols = columns.ToDictionary(
            c => c,
            c => (object)new Dictionary<string, object> { ["name"] = c, ["data_type"] = "integer" });
        var node = new Dictionary<string, object>
        {
            ["name"] = name,
            ["database"] = "warehouse",
            ["schema"] = "dbo",
            ["config"] = new Dictionary<string, object> { ["materialized"] = "table" },
            ["columns"] = cols
        };
        if (constraints is not null)
        {
            node["constraints"] = constraints;
        }

        return node;
    }

    private static Dictionary<string, object> UniqueTest(string attachedModelId, string? columnName, bool includeColumnKey = true)
    {
        var kwargs = new Dictionary<string, object>();
        if (includeColumnKey && columnName is not null)
        {
            kwargs["column_name"] = columnName;
        }

        return new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["attached_node"] = attachedModelId,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = new[] { attachedModelId } },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "unique",
                ["kwargs"] = kwargs
            }
        };
    }

    private static Dictionary<string, object> UniqueComboTest(string attachedModelId, object? combinationOfColumns, bool includeProperty = true)
    {
        var kwargs = new Dictionary<string, object>();
        if (includeProperty && combinationOfColumns is not null)
        {
            kwargs["combination_of_columns"] = combinationOfColumns;
        }

        return new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["attached_node"] = attachedModelId,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = new[] { attachedModelId } },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "unique_combination_of_columns",
                ["kwargs"] = kwargs
            }
        };
    }

    [Fact]
    public async Task PrimaryKeyAndValidUnique_Stay_WhenUniqueCombinationMissingColumns()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "email", "order_no"));
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["test.proj.uc_missing"] = UniqueComboTest("model.proj.orders", null, includeProperty: false),
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["id", "email", "order_no"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "id" } }
                ]),
            ["test.proj.unique_orders_email"] = UniqueTest("model.proj.orders", "email")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_missing", StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored.ShouldNotBeNull();
        stored.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["id"]);
        stored.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["email"]);
    }

    [Theory]
    [InlineData("lower(email)")]
    [InlineData("coalesce(email, 'none')")]
    public async Task PrimaryKey_Stays_WhenUniqueCombinationUsesSqlExpression(string expression)
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "email", "code"));
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["id", "email", "code"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "id" } }
                ]),
            ["test.proj.uc_expr"] = UniqueComboTest("model.proj.orders", new[] { expression }),
            ["test.proj.unique_orders_code"] = UniqueTest("model.proj.orders", "code")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_expr", StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["id"]);
        stored.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["code"]);
    }

    [Fact]
    public async Task ValidUniqueTest_Stays_WhenSiblingUniqueTestHasMissingOrExpressionColumnName()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "email"));
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "email"]),
            ["test.proj.unique_missing_col"] = UniqueTest("model.proj.orders", null, includeColumnKey: false),
            ["test.proj.unique_expr"] = UniqueTest("model.proj.orders", "lower(email)"),
            ["test.proj.unique_id"] = UniqueTest("model.proj.orders", "id")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.unique_missing_col", StringComparison.Ordinal));
        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.unique_expr", StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeTrue();
        stored.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task Reimport_OnlyMalformedUniqueCombination_FailsClosedAndKeepsStoredKeyWithWarning()
    {
        var seeded = SeedTable(OrdersId, "id", "email") with { PrimaryKeyColumns = ["id"] };
        var metaRepo = new InMemoryTableMetadataRepository(seeded);
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "email"]),
            ["test.proj.uc_bad"] = UniqueComboTest("model.proj.orders", null, includeProperty: false)
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_bad", StringComparison.Ordinal));
        result.Warnings.ShouldNotContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeFalse();
        stored.PrimaryKeyColumns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task UndocumentedKeyColumn_WhenPresentInPhysicalTableMetadata_AppliesCompositeKeyWithoutWarning()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "order_id", "line_no", "amount"));
        var service = CreateService(metaRepo);

        // Manifest documents only order_id; line_no exists physically in existing catalog metadata.
        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["order_id"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "order_id" } }
                ]),
            ["test.proj.uc_order_line"] = UniqueComboTest("model.proj.orders", new[] { "order_id", "line_no" })
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldNotContain(w => w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["order_id"]);
        stored.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["order_id", "line_no"]);
    }

    [Fact]
    public async Task UndocumentedKeyColumn_WhenMissingFromPhysicalAndManifest_SkipsOnlyAffectedTestWithWarning_AndKeepsPrimaryKey()
    {
        var options = new GatewayOptions
        {
            Dbt = new DbtOptions { CreateMissingTables = true },
            DataSources = new SqlDataSourceOptions
            {
                Connections = { ["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" } }
            }
        };
        var metaRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(metaRepo, options);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["order_id", "external_ref"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "order_id" } }
                ]),
            ["test.proj.uc_order_line"] = UniqueComboTest("model.proj.orders", new[] { "order_id", "line_no" }),
            ["test.proj.unique_external_ref"] = UniqueTest("model.proj.orders", "external_ref")
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_order_line", StringComparison.Ordinal) &&
            w.Contains("line_no", StringComparison.Ordinal));

        var stored = metaRepo.Peek(OrdersId);
        stored.ShouldNotBeNull();
        stored.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["order_id"]);
        stored.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["external_ref"]);
    }

    [Fact]
    public async Task Reimport_OnlyUnknownColumnUniqueTest_FailsClosedKeepsStoredKeys_AndEmitsKeyUnknownColumnWarning()
    {
        var seeded = SeedTable(OrdersId, "order_id") with { PrimaryKeyColumns = ["order_id"] };
        var metaRepo = new InMemoryTableMetadataRepository(seeded);
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["order_id"]),
            ["test.proj.uc_order_line"] = UniqueComboTest("model.proj.orders", new[] { "order_id", "line_no" })
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_order_line", StringComparison.Ordinal) &&
            w.Contains("line_no", StringComparison.Ordinal));
        result.Warnings.ShouldNotContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeFalse();
        stored.PrimaryKeyColumns.ShouldBe(["order_id"]);
    }

    [Fact]
    public async Task SyncEndpoint_PersistsKeyWarningsInResponseAndAuditLogDetailsJson()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "order_id", "email"));
        var service = CreateService(metaRepo);
        var auditWriter = new InMemoryAuditWriter();
        var auditContext = new AuditContext();

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-dbt"),
            new(ClaimTypes.Role, "ClusterAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-DBT"),
            new("tenant_id", "warehouse")
        };
        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["nodes"] = new Dictionary<string, object>
            {
                ["model.proj.orders"] = ModelNode(
                    "orders",
                    ["order_id", "email"],
                    constraints:
                    [
                        new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "order_id" } }
                    ]),
                ["test.proj.uc_bad_shape"] = UniqueComboTest("model.proj.orders", null, includeProperty: false),
                ["test.proj.uc_missing_col"] = UniqueComboTest("model.proj.orders", new[] { "order_id", "line_no" })
            }
        });

        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.Method = "POST";
        ctx.Request.Path = "/api/v1/integrations/dbt/sync";
        ctx.Request.Body = new MemoryStream(manifestBytes);
        ctx.Response.Body = new MemoryStream();
        ctx.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new AuditPolicy(AuditLevel.Full, AuditEventTypes.AuditConfigChanged)),
            "POST /api/v1/integrations/dbt/sync"));

        var middleware = new AccessAuditMiddleware(
            async httpCtx =>
            {
                var result = await DbtEndpoints.HandleSyncAsync(httpCtx, new ModuleRequestContext(), service);
                await result.ExecuteAsync(httpCtx);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(ctx, auditWriter, auditContext);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        ctx.Response.Body.Position = 0;
        using var responseDoc = await JsonDocument.ParseAsync(ctx.Response.Body);
        var responseWarnings = responseDoc.RootElement.GetProperty("warnings")
            .EnumerateArray()
            .Select(e => e.GetString()!)
            .ToList();
        responseWarnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) && w.Contains("test.proj.uc_bad_shape", StringComparison.Ordinal));
        responseWarnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) && w.Contains("test.proj.uc_missing_col", StringComparison.Ordinal) && w.Contains("line_no", StringComparison.Ordinal));

        var auditEntry = auditWriter.Entries.ShouldHaveSingleItem();
        auditEntry.DetailsJson.ShouldNotBeNullOrWhiteSpace();
        using var auditDoc = JsonDocument.Parse(auditEntry.DetailsJson!);
        var root = auditDoc.RootElement;
        root.GetProperty("warnings_count").GetInt32().ShouldBe(2);
        root.GetProperty("warnings_truncated").GetBoolean().ShouldBeFalse();
        var auditedWarnings = root.GetProperty("warnings")
            .EnumerateArray()
            .Select(e => e.GetString()!)
            .ToList();
        auditedWarnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) && w.Contains("test.proj.uc_bad_shape", StringComparison.Ordinal));
        auditedWarnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) && w.Contains("test.proj.uc_missing_col", StringComparison.Ordinal) && w.Contains("line_no", StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["order_id"]);
    }

    [Fact]
    public async Task KeyWarnings_SanitizeControlCharsAndBoundLongIdentifiers_InResultAndAudit()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "order_id"));
        var service = CreateService(metaRepo);
        var auditWriter = new InMemoryAuditWriter();
        var auditContext = new AuditContext();
        var longTestId = "test.proj." + new string('t', 300) + "\r\nforged";
        var longCol = "col_" + new string('x', 180);

        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["nodes"] = new Dictionary<string, object>
            {
                ["model.proj.orders"] = ModelNode(
                    "orders",
                    ["order_id"],
                    constraints:
                    [
                        new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "order_id" } }
                    ]),
                [longTestId] = UniqueComboTest("model.proj.orders", new[] { "order_id", longCol })
            }
        });

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-dbt"),
            new(ClaimTypes.Role, "ClusterAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-DBT"),
            new("tenant_id", "warehouse")
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.Method = "POST";
        ctx.Request.Path = "/api/v1/integrations/dbt/sync";
        ctx.Request.Body = new MemoryStream(manifestBytes);
        ctx.Response.Body = new MemoryStream();
        ctx.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new AuditPolicy(AuditLevel.Full, AuditEventTypes.AuditConfigChanged)),
            "POST /api/v1/integrations/dbt/sync"));

        var middleware = new AccessAuditMiddleware(
            async httpCtx =>
            {
                var result = await DbtEndpoints.HandleSyncAsync(httpCtx, new ModuleRequestContext(), service);
                await result.ExecuteAsync(httpCtx);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(ctx, auditWriter, auditContext);

        var auditEntry = auditWriter.Entries.ShouldHaveSingleItem();
        using var auditDoc = JsonDocument.Parse(auditEntry.DetailsJson!);
        var auditedWarnings = auditDoc.RootElement.GetProperty("warnings")
            .EnumerateArray()
            .Select(e => e.GetString()!)
            .ToList();
        auditedWarnings.ShouldHaveSingleItem();
        auditedWarnings.ShouldAllBe(w =>
            w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) &&
            !w.Any(char.IsControl) &&
            !w.Contains(new string('t', 150), StringComparison.Ordinal) &&
            !w.Contains(new string('x', 150), StringComparison.Ordinal));
    }

    [Fact]
    public async Task ModelLevelMalformedUniqueConstraint_SkipsOnlyConstraint_AndKeepsPrimaryKey()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "email"));
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["id", "email"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "id" } },
                    new Dictionary<string, object> { ["type"] = "unique", ["columns"] = new[] { "lower(email)" } }
                ])
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("model.proj.orders", StringComparison.Ordinal));

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.ReplaceKeyDefinition.ShouldBeTrue();
        stored.PrimaryKeyColumns.ShouldBe(["id"]);
        stored.Indexes.ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_EmitsKeyInvalidColumnsAndKeyUnknownColumn_WithoutMutatingStoredKeys()
    {
        var seeded = SeedTable(OrdersId, "order_id") with { PrimaryKeyColumns = ["order_id"] };
        var metaRepo = new InMemoryTableMetadataRepository(seeded);
        var service = CreateService(metaRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["order_id"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "order_id" } }
                ]),
            ["test.proj.uc_bad"] = UniqueComboTest("model.proj.orders", null, includeProperty: false),
            ["test.proj.uc_unknown"] = UniqueComboTest("model.proj.orders", new[] { "order_id", "line_no" })
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: true);

        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyInvalidColumns, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_bad", StringComparison.Ordinal));
        result.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyUnknownColumn, StringComparison.Ordinal) &&
            w.Contains("test.proj.uc_unknown", StringComparison.Ordinal) &&
            w.Contains("line_no", StringComparison.Ordinal));
        metaRepo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    public void WriteSyncAudit_BoundsMoreThan50Warnings_AndSetsTruncatedFlag()
    {
        var warnings = Enumerable.Range(0, 55)
            .Select(i => $"Key test 'test.proj.uc_{i}' skipped: {DbtSyncReasonCodes.KeyInvalidColumns}")
            .ToArray();
        var syncResult = new DbtSyncResult(true, 1, 0, 0, warnings);
        var ctx = new DefaultHttpContext();
        ctx.Features.Set(new AuditContext());

        DbtEndpoints.WriteSyncAudit(ctx, syncResult, dryRun: false);

        var details = ctx.Features.Get<AuditContext>()!.AdditionalDetails;
        details["warnings_count"].ShouldBe(55);
        details["warnings_truncated"].ShouldBe(true);
        ((string[])details["warnings"]!).Length.ShouldBe(50);
    }
}
