namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtKeyClearAndTestConfigTests
{
    private static readonly TableIdentifier CustomersId = new("db", "s", "customers");
    private static readonly TableIdentifier OrdersId = new("db", "s", "orders");
    private static readonly TableIdentifier InvoicesId = new("db", "s", "invoices");

    private static Dictionary<string, object> ModelNode(
        string name,
        string[] columns,
        object[]? constraints = null,
        Dictionary<string, object>? meta = null)
    {
        var cols = columns.ToDictionary(
            c => c,
            c => (object)new Dictionary<string, object> { ["name"] = c, ["data_type"] = "integer" });
        var node = new Dictionary<string, object>
        {
            ["name"] = name,
            ["database"] = "db",
            ["schema"] = "s",
            ["config"] = new Dictionary<string, object> { ["materialized"] = "table" },
            ["columns"] = cols
        };
        if (constraints is not null)
        {
            node["constraints"] = constraints;
        }

        if (meta is not null)
        {
            node["meta"] = meta;
        }

        return node;
    }

    private static Dictionary<string, object> UniqueTestNode(
        string attachedModelId,
        string columnName,
        Dictionary<string, object>? config = null,
        Dictionary<string, object>? extraKwargs = null,
        Dictionary<string, object>? rootFields = null,
        bool omitKwargs = false)
    {
        var kwargs = new Dictionary<string, object> { ["column_name"] = columnName };
        if (extraKwargs is not null)
        {
            foreach (var (k, v) in extraKwargs)
            {
                kwargs[k] = v;
            }
        }

        var testMetadata = new Dictionary<string, object> { ["name"] = "unique" };
        if (!omitKwargs)
        {
            testMetadata["kwargs"] = kwargs;
        }

        var node = new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["attached_node"] = attachedModelId,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = new[] { attachedModelId } },
            ["test_metadata"] = testMetadata
        };

        if (config is not null)
        {
            node["config"] = config;
        }

        if (rootFields is not null)
        {
            foreach (var (k, v) in rootFields)
            {
                node[k] = v;
            }
        }

        return node;
    }

    private static Dictionary<string, object> UniqueComboTestNode(
        string attachedModelId,
        string[] columns,
        Dictionary<string, object>? config = null)
    {
        var node = new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["attached_node"] = attachedModelId,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = new[] { attachedModelId } },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "unique_combination_of_columns",
                ["kwargs"] = new Dictionary<string, object> { ["combination_of_columns"] = columns }
            }
        };

        if (config is not null)
        {
            node["config"] = config;
        }

        return node;
    }

    private static Dictionary<string, object> RelationshipTestNode(
        string childModelId,
        string childCol,
        string parentRefName,
        string parentField,
        string parentModelId,
        Dictionary<string, object>? config = null)
    {
        var node = new Dictionary<string, object>
        {
            ["resource_type"] = "test",
            ["attached_node"] = childModelId,
            ["depends_on"] = new Dictionary<string, object> { ["nodes"] = new[] { childModelId, parentModelId } },
            ["test_metadata"] = new Dictionary<string, object>
            {
                ["name"] = "relationships",
                ["kwargs"] = new Dictionary<string, object>
                {
                    ["column_name"] = childCol,
                    ["to"] = $"ref('{parentRefName}')",
                    ["field"] = parentField
                }
            }
        };

        if (config is not null)
        {
            node["config"] = config;
        }

        return node;
    }

    private static MemoryStream ManifestStream(Dictionary<string, object> nodes) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object> { ["nodes"] = nodes }));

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

    private static DbtMetadataIngestionService CreateService(
        InMemoryTableMetadataRepository metadata,
        InMemoryTableRelationRepository relations,
        int? maxRelationsPerManifest = null) =>
        new(
            new InMemoryDbtProposalRepository(),
            metadata,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            gatewayOptions: null,
            sqlEndpointLoader: null,
            relationRepository: relations,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            logger: NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog: new InMemoryAuditLogRepository(),
            columnProbe: FakeSourceColumnProbe.Unavailable,
            dbtOptions: maxRelationsPerManifest.HasValue
                ? Options.Create(new DbtModuleOptions { MaxRelationsPerManifest = maxRelationsPerManifest.Value })
                : null);

    // ---------------------------------------------------------------- 1. Removed key declarations clear stored keys

    [Fact]
    public async Task Reimport_RemovedUniqueTest_ClearsStoredPrimaryKeyAndUniqueIndexes_AndEmitsWarning()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "tenant_id", "code"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "tenant_id", "code"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode("model.proj.orders", "id"),
            ["test.proj.unique_orders_combo"] = UniqueComboTestNode("model.proj.orders", ["tenant_id", "code"])
        }))
        {
            var r1 = await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false);
            r1.Success.ShouldBeTrue();
        }

        var storedAfterRun1 = await metaRepo.GetTableMetadataAsync(OrdersId);
        storedAfterRun1!.PrimaryKeyColumns.ShouldBeEmpty();
        storedAfterRun1.Indexes.Count.ShouldBe(2);
        storedAfterRun1.Indexes.ShouldAllBe(i => i.IsUnique);

        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "tenant_id", "code"])
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.Success.ShouldBeTrue();
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));
        }

        var storedAfterRun2 = await metaRepo.GetTableMetadataAsync(OrdersId);
        storedAfterRun2!.ReplaceKeyDefinition.ShouldBeTrue();
        storedAfterRun2.PrimaryKeyColumns.ShouldBeEmpty();
        storedAfterRun2.PrimaryKeyDirections.ShouldBeEmpty();
        storedAfterRun2.Indexes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reimport_RemovedConstraintsAndMetaIndexes_ClearsStoredDefinition()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "tenant_id", "id", "email"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["tenant_id", "id", "email"],
                meta: new Dictionary<string, object>
                {
                    ["indexes"] = new object[]
                    {
                        new Dictionary<string, object> { ["columns"] = new[] { "tenant_id", "id" }, ["primary_key"] = true },
                        new Dictionary<string, object> { ["columns"] = new[] { "email" }, ["unique"] = true }
                    }
                })
        }))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false);
        }

        var afterRun1 = await metaRepo.GetTableMetadataAsync(OrdersId);
        afterRun1!.PrimaryKeyColumns.ShouldBe(["tenant_id", "id"]);
        afterRun1.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["email"]);

        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["tenant_id", "id", "email"])
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));
        }

        var afterRun2 = await metaRepo.GetTableMetadataAsync(OrdersId);
        afterRun2!.ReplaceKeyDefinition.ShouldBeTrue();
        afterRun2.PrimaryKeyColumns.ShouldBeEmpty();
        afterRun2.Indexes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reimport_InvalidDeclaration_FailsClosedAndKeepsStoredKey()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id", "email"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "email"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode("model.proj.orders", "id")
        }))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false);
        }

        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode(
                "orders",
                ["id", "email"],
                constraints:
                [
                    new Dictionary<string, object> { ["type"] = "primary_key", ["columns"] = new[] { "nonexistent_col" } }
                ])
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.Warnings.ShouldNotContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));
        }

        var stored = await metaRepo.GetTableMetadataAsync(OrdersId);
        stored!.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task DryRun_RemovedKeyTest_ReportsClearedWarningWithoutMutatingStoredKey()
    {
        var seeded = SeedTable(OrdersId, "id") with
        {
            PrimaryKeyColumns = ["id"]
        };
        var metaRepo = new InMemoryTableMetadataRepository(seeded);
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using var run = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"])
        });
        var result = await service.IngestManifestStreamAsClusterAdminAsync(run, dryRun: true);

        result.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));
        metaRepo.UpsertCalls.ShouldBe(0);
        (await metaRepo.GetTableMetadataAsync(OrdersId))!.PrimaryKeyColumns.ShouldBe(["id"]);
    }

    // ---------------------------------------------------------------- 2. Vanished dbt-owned relation cleanup

    [Fact]
    public async Task Reimport_RemovedRelationshipTest_RemovesDbtRelation_AndPreservesManualRelation()
    {
        var manualRel = new TableRelation
        {
            Id = Guid.NewGuid(),
            ParentTableIdentifier = CustomersId,
            ChildTableIdentifier = OrdersId,
            RelationName = "manual_orders_customers",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"],
            Source = RelationSource.Manual
        };

        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id"),
            SeedTable(OrdersId, "id", "customer_id"));
        var relRepo = new InMemoryTableRelationRepository(manualRel);
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.unique_customers_id"] = UniqueTestNode("model.proj.customers", "id"),
            ["test.proj.rel_orders_customers"] = RelationshipTestNode(
                "model.proj.orders", "customer_id", "customers", "id", "model.proj.customers")
        }))
        {
            var r1 = await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false);
            r1.ImportedRelationsCount.ShouldBe(1);
            r1.RemovedRelationsCount.ShouldBe(0);
        }

        var allAfterRun1 = await relRepo.GetAllRelationsAsync();
        allAfterRun1.Count.ShouldBe(2);
        var dbtRel = allAfterRun1.Single(r => r.Source == RelationSource.Dbt);
        dbtRel.RelationName.ShouldBe("customers");

        // Run 2 removes all relationship tests from the manifest
        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.unique_customers_id"] = UniqueTestNode("model.proj.customers", "id")
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.ImportedRelationsCount.ShouldBe(0);
            r2.RemovedRelationsCount.ShouldBe(1);
            r2.Warnings.ShouldContain(w =>
                w.Contains(DbtSyncReasonCodes.RelationVanishedFromManifest, StringComparison.Ordinal) &&
                w.Contains("customers", StringComparison.Ordinal));
        }

        relRepo.DeleteCalls.ShouldBe([dbtRel.Id]);
        var remaining = await relRepo.GetAllRelationsAsync();
        remaining.ShouldHaveSingleItem().Id.ShouldBe(manualRel.Id);
    }

    [Fact]
    public async Task Reimport_PartialManifest_DoesNotRemoveDbtRelationsOfAbsentChildModels()
    {
        var unrelatedDbtRel = new TableRelation
        {
            Id = Guid.NewGuid(),
            ParentTableIdentifier = CustomersId,
            ChildTableIdentifier = InvoicesId,
            RelationName = "customers",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"],
            Source = RelationSource.Dbt
        };

        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(CustomersId, "id"));
        var relRepo = new InMemoryTableRelationRepository(unrelatedDbtRel);
        var service = CreateService(metaRepo, relRepo);

        using var run = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"])
        });
        var result = await service.IngestManifestStreamAsClusterAdminAsync(run, dryRun: false);

        result.RemovedRelationsCount.ShouldBe(0);
        relRepo.DeleteCalls.ShouldBeEmpty();
        (await relRepo.GetAllRelationsAsync()).ShouldHaveSingleItem().Id.ShouldBe(unrelatedDbtRel.Id);
    }

    [Fact]
    public async Task Reimport_DryRun_VanishedDbtRelation_ReportsCountAndWarningWithoutDeleting()
    {
        var dbtRel = new TableRelation
        {
            Id = Guid.NewGuid(),
            ParentTableIdentifier = CustomersId,
            ChildTableIdentifier = OrdersId,
            RelationName = "customers",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"],
            Source = RelationSource.Dbt
        };

        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id"),
            SeedTable(OrdersId, "id", "customer_id"));
        var relRepo = new InMemoryTableRelationRepository(dbtRel);
        var service = CreateService(metaRepo, relRepo);

        using var run = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"])
        });
        var dryResult = await service.IngestManifestStreamAsClusterAdminAsync(run, dryRun: true);

        dryResult.RemovedRelationsCount.ShouldBe(1);
        dryResult.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.RelationVanishedFromManifest, StringComparison.Ordinal));
        relRepo.DeleteCalls.ShouldBeEmpty();
        (await relRepo.GetAllRelationsAsync()).ShouldHaveSingleItem().Id.ShouldBe(dbtRel.Id);
    }

    [Fact]
    public async Task Reimport_DisabledRelationshipTest_SkipsAndRemovesExistingDbtRelation()
    {
        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id"),
            SeedTable(OrdersId, "id", "customer_id"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.unique_customers_id"] = UniqueTestNode("model.proj.customers", "id"),
            ["test.proj.rel_orders_customers"] = RelationshipTestNode(
                "model.proj.orders", "customer_id", "customers", "id", "model.proj.customers")
        }))
        {
            (await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false)).ImportedRelationsCount.ShouldBe(1);
        }

        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.unique_customers_id"] = UniqueTestNode("model.proj.customers", "id"),
            ["test.proj.rel_orders_customers"] = RelationshipTestNode(
                "model.proj.orders",
                "customer_id",
                "customers",
                "id",
                "model.proj.customers",
                config: new Dictionary<string, object> { ["enabled"] = false })
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.ImportedRelationsCount.ShouldBe(0);
            r2.RemovedRelationsCount.ShouldBe(1);
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.RelationTestDisabled, StringComparison.Ordinal));
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.RelationVanishedFromManifest, StringComparison.Ordinal));
        }

        (await relRepo.GetAllRelationsAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task Reimport_ManifestExceedsRelationLimit_SkipsVanishedRelationCleanup()
    {
        var keptDbtRel = new TableRelation
        {
            Id = Guid.NewGuid(),
            ParentTableIdentifier = CustomersId,
            ChildTableIdentifier = OrdersId,
            RelationName = "customers",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"],
            Source = RelationSource.Dbt
        };

        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id"),
            SeedTable(OrdersId, "id", "customer_id"));
        var relRepo = new InMemoryTableRelationRepository(keptDbtRel);
        var service = CreateService(metaRepo, relRepo, maxRelationsPerManifest: 1);

        using var run = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.rel_a"] = RelationshipTestNode(
                "model.proj.orders", "customer_id", "customers", "id", "model.proj.customers"),
            ["test.proj.rel_b"] = RelationshipTestNode(
                "model.proj.orders", "id", "customers", "id", "model.proj.customers")
        });
        var result = await service.IngestManifestStreamAsClusterAdminAsync(run, dryRun: false);

        result.SkippedRelationsTotal.ShouldBeGreaterThan(0);
        result.RemovedRelationsCount.ShouldBe(0);
        relRepo.DeleteCalls.ShouldBeEmpty();
    }

    // ---------------------------------------------------------------- 3. Test config.where, severity, enabled, store_failures

    [Fact]
    public async Task Parse_UniqueAndComboTestsWithConfigWhere_SkipKeyAndEmitReasonCodeWithoutSqlLeak()
    {
        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id", "tenant_id", "code", "email"]),
            ["test.proj.unique_orders_id_where"] = UniqueTestNode(
                "model.proj.orders",
                "id",
                config: new Dictionary<string, object> { ["where"] = "deleted_at IS NULL AND secret_filter_col = 42" }),
            ["test.proj.unique_orders_combo_where"] = UniqueComboTestNode(
                "model.proj.orders",
                ["tenant_id", "code"],
                config: new Dictionary<string, object> { ["where"] = "is_archived = false" }),
            ["test.proj.unique_orders_email_kwargs_where"] = UniqueTestNode(
                "model.proj.orders",
                "email",
                extraKwargs: new Dictionary<string, object> { ["where"] = "email IS NOT NULL" })
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);
        var model = parsed.Models.ShouldHaveSingleItem();

        model.DeclaredKeys.ShouldBeNull();
        parsed.Warnings.Count(w => w.Contains(DbtSyncReasonCodes.KeyTestConditionalWhere, StringComparison.Ordinal)).ShouldBe(3);
        parsed.Warnings.ShouldAllBe(w =>
            !w.Contains("deleted_at", StringComparison.OrdinalIgnoreCase) &&
            !w.Contains("secret_filter_col", StringComparison.OrdinalIgnoreCase) &&
            !w.Contains("is_archived", StringComparison.OrdinalIgnoreCase) &&
            !w.Contains("email IS NOT NULL", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("warn")]
    [InlineData("WARN")]
    [InlineData("Warn")]
    public async Task Parse_UniqueTestWithSeverityWarn_SkipsKeyAndEmitsReasonCode(string severity)
    {
        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode(
                "model.proj.orders",
                "id",
                config: new Dictionary<string, object> { ["severity"] = severity, ["store_failures"] = true })
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);
        parsed.Models.ShouldHaveSingleItem().DeclaredKeys.ShouldBeNull();
        parsed.Warnings.ShouldContain(w =>
            w.Contains(DbtSyncReasonCodes.KeyTestSeverityWarn, StringComparison.Ordinal) &&
            w.Contains("test.proj.unique_orders_id", StringComparison.Ordinal) &&
            w.Contains("model.proj.orders", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Parse_UniqueTestWithConfigDisabled_SkipsKeyEvenWithoutKwargs(bool omitKwargs)
    {
        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"]),
            ["test.proj.unique_orders_id_disabled"] = UniqueTestNode(
                "model.proj.orders",
                "id",
                config: new Dictionary<string, object>
                {
                    ["enabled"] = false,
                    ["where"] = "deleted_at IS NULL",
                    ["severity"] = "warn"
                },
                omitKwargs: omitKwargs)
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);
        parsed.Models.ShouldHaveSingleItem().DeclaredKeys.ShouldBeNull();
        parsed.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyTestDisabled, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Parse_UniqueTestWithStoreFailuresAndErrorSeverity_StillCreatesKey()
    {
        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode(
                "model.proj.orders",
                "id",
                config: new Dictionary<string, object>
                {
                    ["enabled"] = true,
                    ["severity"] = "ERROR",
                    ["where"] = "   ",
                    ["store_failures"] = true
                })
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);
        var keys = parsed.Models.ShouldHaveSingleItem().DeclaredKeys;
        keys.ShouldNotBeNull();
        keys.Invalid.ShouldBeFalse();
        keys.PrimaryKey.ShouldBeNull();
        keys.UniqueConstraints.ShouldHaveSingleItem().ShouldBe(["id"]);
    }

    // ---------------------------------------------------------------- 4. Coexistence, overrides & transitions

    [Fact]
    public async Task Ingest_TestConvertedToConditionalWhere_ClearsPreviousStoredKey_AndWarns()
    {
        var metaRepo = new InMemoryTableMetadataRepository(SeedTable(OrdersId, "id"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using (var run1 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode("model.proj.orders", "id")
        }))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(run1, dryRun: false);
        }

        (await metaRepo.GetTableMetadataAsync(OrdersId))!.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["id"]);

        using (var run2 = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.orders"] = ModelNode("orders", ["id"]),
            ["test.proj.unique_orders_id"] = UniqueTestNode(
                "model.proj.orders",
                "id",
                config: new Dictionary<string, object> { ["where"] = "is_active = true" })
        }))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(run2, dryRun: false);
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyTestConditionalWhere, StringComparison.Ordinal));
            r2.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyDefinitionCleared, StringComparison.Ordinal));
        }

        var afterRun2 = await metaRepo.GetTableMetadataAsync(OrdersId);
        afterRun2!.PrimaryKeyColumns.ShouldBeEmpty();
        afterRun2.Indexes.ShouldBeEmpty();
        afterRun2.ReplaceKeyDefinition.ShouldBeTrue();
    }

    [Fact]
    public async Task Ingest_MetaIndexesAndValidUniqueTests_SurviveAlongsideSkippedConditionalAndWarnTests()
    {
        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id", "email"),
            SeedTable(OrdersId, "id", "code", "tenant_id"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        using var stream = ManifestStream(new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id", "email"]),
            ["test.proj.unique_customers_id"] = UniqueTestNode("model.proj.customers", "id"),
            ["test.proj.unique_customers_email_where"] = UniqueTestNode(
                "model.proj.customers",
                "email",
                config: new Dictionary<string, object> { ["where"] = "email IS NOT NULL" }),

            ["model.proj.orders"] = ModelNode(
                "orders",
                ["id", "code", "tenant_id"],
                meta: new Dictionary<string, object>
                {
                    ["indexes"] = new object[]
                    {
                        new Dictionary<string, object> { ["columns"] = new[] { "tenant_id", "id" }, ["primary_key"] = true }
                    }
                }),
            ["test.proj.unique_orders_code_warn"] = UniqueTestNode(
                "model.proj.orders",
                "code",
                config: new Dictionary<string, object> { ["severity"] = "warn" })
        });

        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyTestConditionalWhere, StringComparison.Ordinal));
        result.Warnings.ShouldContain(w => w.Contains(DbtSyncReasonCodes.KeyTestSeverityWarn, StringComparison.Ordinal));

        var customers = await metaRepo.GetTableMetadataAsync(CustomersId);
        customers!.PrimaryKeyColumns.ShouldBeEmpty();
        customers.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["id"]);

        var orders = await metaRepo.GetTableMetadataAsync(OrdersId);
        orders!.PrimaryKeyColumns.ShouldBe(["tenant_id", "id"]);
        orders.Indexes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reimport_ClearedParentKey_TriggersParentKeyNotUniqueWarningInDryRunAndLive()
    {
        var metaRepo = new InMemoryTableMetadataRepository(
            SeedTable(CustomersId, "id") with { PrimaryKeyColumns = ["id"] },
            SeedTable(OrdersId, "id", "customer_id"));
        var relRepo = new InMemoryTableRelationRepository();
        var service = CreateService(metaRepo, relRepo);

        var nodes = new Dictionary<string, object>
        {
            ["model.proj.customers"] = ModelNode("customers", ["id"]),
            ["model.proj.orders"] = ModelNode("orders", ["id", "customer_id"]),
            ["test.proj.unique_customers_id_warn"] = UniqueTestNode(
                "model.proj.customers",
                "id",
                config: new Dictionary<string, object> { ["severity"] = "warn" }),
            ["test.proj.rel_orders_customers"] = RelationshipTestNode(
                "model.proj.orders", "customer_id", "customers", "id", "model.proj.customers")
        };

        using (var dryStream = ManifestStream(nodes))
        {
            var dryResult = await service.IngestManifestStreamAsClusterAdminAsync(dryStream, dryRun: true);
            dryResult.Warnings.ShouldContain(w => w.Contains("PARENT_KEY_NOT_UNIQUE", StringComparison.Ordinal));
        }

        using (var liveStream = ManifestStream(nodes))
        {
            var liveResult = await service.IngestManifestStreamAsClusterAdminAsync(liveStream, dryRun: false);
            liveResult.Warnings.ShouldContain(w => w.Contains("PARENT_KEY_NOT_UNIQUE", StringComparison.Ordinal));
        }
    }
}
