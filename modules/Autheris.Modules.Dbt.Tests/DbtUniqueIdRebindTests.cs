namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtUniqueIdRebindTests
{
    private static TableIdentifier TableId(string table = "tcpvmi001108", string schema = "erp", string db = "warehouse") =>
        new(db, schema, table);

    private static GatewayOptions BuildOptions(bool createMissing = true, string? mappedTarget = null)
    {
        var sources = new SqlDataSourceOptions();
        sources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        if (!string.IsNullOrWhiteSpace(mappedTarget))
        {
            sources.Connections[mappedTarget] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        }

        var dbt = new DbtOptions { CreateMissingTables = createMissing };
        if (!string.IsNullOrWhiteSpace(mappedTarget))
        {
            dbt.DatabaseMappings["warehouse"] = mappedTarget;
        }

        return new GatewayOptions { Dbt = dbt, DataSources = sources };
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo, InMemoryAuditWriter AuditWriter)
        CreateHarness(GatewayOptions? options = null, params TableMetadata[] seeded)
    {
        var repo = new InMemoryTableMetadataRepository(seeded);
        var auditWriter = new InMemoryAuditWriter();
        var auditLog = new InMemoryAuditLogRepository();
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            null,
            Options.Create(options ?? BuildOptions()),
            null,
            null,
            null,
            null,
            null,
            null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog,
            auditWriter);
        return (service, repo, auditWriter);
    }

    private static TableMetadata SeedExistingEntry(
        Guid tableId,
        string tableName,
        string? dbtUniqueId,
        string? ownerTenantId = "warehouse",
        string sourceName = "warehouse",
        string schema = "erp")
    {
        var id = new TableIdentifier("warehouse", schema, tableName);
        var emailColId = Guid.NewGuid();
        var entry = new Table
        {
            Id = tableId,
            SourceType = "PostgreSql",
            SourceName = sourceName,
            SchemaName = schema,
            TableName = tableName,
            DisplayName = "cpvmi001",
            Description = "existing description",
            DbtUniqueId = dbtUniqueId,
            IsActive = true,
            MinGroupSize = 5,
            RequiredFilterColumns = ["company_id"]
        };

        return new TableMetadata
        {
            Identifier = id,
            Table = entry,
            OwnerTenantId = ownerTenantId,
            CatalogTags = ["erp-core", "finance"],
            Columns =
            [
                new TableColumn
                {
                    Id = emailColId,
                    TableId = tableId,
                    ColumnName = "email",
                    DataType = "varchar",
                    Description = "customer email"
                }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = new MaskingRule { RuleType = "MASK_EMAIL" }
            },
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] =
                [
                    new ColumnClassification
                    {
                        Scope = ClassificationScopes.Global,
                        TableColumnId = emailColId.ToString(),
                        Code = "PII",
                        Source = "MANUAL",
                        AssignedBy = "S-1-5-21-ADMIN",
                        AssignedAt = DateTimeOffset.UtcNow
                    }
                ]
            },
            ColumnMaskOverrides = new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] =
                [
                    new ColumnMaskOverride
                    {
                        Id = Guid.NewGuid(),
                        Scope = ClassificationScopes.Global,
                        TableColumnId = emailColId.ToString(),
                        MaskFunction = MaskFunction.Hash,
                        UpdatedBy = "S-1-5-21-ADMIN",
                        UpdatedAt = DateTimeOffset.UtcNow
                    }
                ]
            }
        };
    }

    private static DbtGovernanceImportCaller MakeCaller(
        bool isClusterAdmin = false,
        bool isGovernanceAdmin = false,
        bool rebindOrphaned = false,
        string tenant = "warehouse",
        string sid = "S-1-5-21-TEST") =>
        new(
            new VirtualFilterActor(new Sid(sid), IsSync: false),
            new TenantId(tenant),
            IsClusterAdmin: isClusterAdmin,
            IsGovernanceAdmin: isGovernanceAdmin,
            RebindOrphaned: rebindOrphaned);

    private static MemoryStream BuildManifest(
        Dictionary<string, object?>? nodes = null,
        Dictionary<string, object?>? sources = null)
    {
        var payload = new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = nodes ?? new Dictionary<string, object?>(),
            sources = sources ?? new Dictionary<string, object?>()
        };
        return new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(payload));
    }

    private static Dictionary<string, object?> SourceNode(
        string name,
        string schema = "erp",
        string database = "warehouse",
        string? identifier = null,
        object? meta = null,
        object? configMeta = null)
    {
        var node = new Dictionary<string, object?>
        {
            ["name"] = name,
            ["database"] = database,
            ["schema"] = schema,
            ["description"] = "updated from dbt",
            ["tags"] = Array.Empty<string>(),
            ["meta"] = meta ?? new { },
            ["columns"] = new Dictionary<string, object>
            {
                ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
            }
        };
        if (identifier is not null)
        {
            node["identifier"] = identifier;
        }

        if (configMeta is not null)
        {
            node["config"] = new { meta = configMeta };
        }

        return node;
    }

    private static Dictionary<string, object?> ModelNode(
        string name,
        string schema = "erp",
        string database = "warehouse",
        string? alias = null,
        object? meta = null,
        object? configMeta = null)
    {
        var node = new Dictionary<string, object?>
        {
            ["name"] = name,
            ["database"] = database,
            ["schema"] = schema,
            ["description"] = "updated model",
            ["config"] = configMeta is null
                ? (object)new { materialized = "table" }
                : new { materialized = "table", meta = configMeta },
            ["tags"] = Array.Empty<string>(),
            ["meta"] = meta ?? new { },
            ["columns"] = new Dictionary<string, object>
            {
                ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
            },
            ["depends_on"] = new { nodes = Array.Empty<string>() }
        };
        if (alias is not null)
        {
            node["alias"] = alias;
        }

        return node;
    }

    // ------------------------------------------------------------------ Proposal 1: Explicit rebind via previous_unique_ids

    [Fact]
    public async Task Source_Renamed_WithMetaAutherisPreviousUniqueIds_RebindsAndPreservesGovernance()
    {
        var existingId = Guid.NewGuid();
        var seeded = SeedExistingEntry(existingId, "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller(isClusterAdmin: false));

        result.Success.ShouldBeTrue();
        result.SkippedItems.ShouldBeEmpty();
        result.ReboundCount.ShouldBe(1);
        var rebound = result.Rebound.ShouldHaveSingleItem();
        rebound.ShouldBe(new DbtSyncReboundItem(
            "warehouse.erp.tcpvmi001108",
            "source.pkg.erp.cpvmi001",
            "source.pkg.erp.tcpvmi001108",
            DbtSyncRebindModes.Explicit));
        result.ReboundTruncated.ShouldBeFalse();

        var persisted = await repo.GetTableMetadataAsync(TableId());
        persisted.ShouldNotBeNull();
        persisted.Table.Id.ShouldBe(existingId);
        persisted.Table.DbtUniqueId.ShouldBe("source.pkg.erp.tcpvmi001108");
        persisted.Table.MinGroupSize.ShouldBe(5);
        persisted.Table.RequiredFilterColumns.ShouldBe(["company_id"]);
        persisted.OwnerTenantId.ShouldBe("warehouse");
        persisted.CatalogTags.ShouldBe(["erp-core", "finance"]);
        persisted.ColumnMaskingRules["email"].RuleType.ShouldBe("MASK_EMAIL");
        persisted.ColumnClassifications["email"].ShouldHaveSingleItem().Code.ShouldBe("PII");
        persisted.ColumnMaskOverrides["email"].ShouldHaveSingleItem().MaskFunction.ShouldBe(MaskFunction.Hash);

        var audit = auditWriter.Entries.ShouldHaveSingleItem();
        audit.EventType.ShouldBe(AuditEventTypes.DbtUniqueIdRebound);
        audit.TargetTable.ShouldBe("warehouse.erp.tcpvmi001108");
        audit.DetailsJson.ShouldContain("source.pkg.erp.cpvmi001");
        audit.DetailsJson.ShouldContain("source.pkg.erp.tcpvmi001108");
        audit.DetailsJson.ShouldContain(DbtSyncRebindModes.Explicit);
    }

    [Fact]
    public async Task Model_Renamed_WithConfigMetaAutherisPreviousUniqueIds_Rebinds_ConfigWinsOverMeta()
    {
        var existingId = Guid.NewGuid();
        var seeded = SeedExistingEntry(existingId, "orders_v2", "model.pkg.orders_v1");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(nodes: new Dictionary<string, object?>
        {
            ["model.pkg.orders_v2"] = ModelNode(
                "orders_v2",
                meta: new { autheris = new { previous_unique_ids = new[] { "model.pkg.wrong_old" } } },
                configMeta: new { autheris = new { previous_unique_ids = new[] { "model.pkg.orders_v1" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller());

        result.SkippedItems.ShouldBeEmpty();
        result.ReboundCount.ShouldBe(1);
        result.Rebound.ShouldHaveSingleItem().NewUniqueId.ShouldBe("model.pkg.orders_v2");
        (await repo.GetTableMetadataAsync(TableId("orders_v2")))!.Table.DbtUniqueId.ShouldBe("model.pkg.orders_v2");
    }

    [Fact]
    public async Task Source_ResyncAfterExplicitRebind_IsIdempotent_ZeroRebound()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.tcpvmi001108");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller());

        result.SkippedItems.ShouldBeEmpty();
        result.ReboundCount.ShouldBe(0);
        result.Rebound.ShouldBeEmpty();
        auditWriter.Entries.ShouldBeEmpty();
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.tcpvmi001108");
    }

    [Fact]
    public async Task ExplicitRebind_DryRun_ReportsReboundWithoutMutatingStoreOrAudit()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller(), dryRun: true);

        result.Success.ShouldBeTrue();
        result.ReboundCount.ShouldBe(1);
        result.Rebound.ShouldHaveSingleItem().Mode.ShouldBe(DbtSyncRebindModes.Explicit);
        repo.UpsertCalls.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
        auditWriter.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitRebind_WhenOldUniqueIdStillActiveInManifest_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.cpvmi001"] = SourceNode("cpvmi001_other"),
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller(isClusterAdmin: true));

        result.SkippedItems.ShouldContain(s => s.Name == "source.pkg.erp.tcpvmi001108" && s.Reason == DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
        auditWriter.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitRebind_WhenTwoNodesClaimSamePreviousUniqueId_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } }),
            ["source.pkg.erp.tcpvmi002"] = SourceNode(
                "tcpvmi002",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.SkippedItems.ShouldContain(s => s.Name == "source.pkg.erp.tcpvmi001108" && s.Reason == DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitRebind_CaseMismatchInPreviousUniqueIds_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.CPVMI001");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller());

        result.SkippedItems.ShouldHaveSingleItem().Reason.ShouldBe(DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.CPVMI001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitRebind_WrongTenantOwner_NonClusterAdmin_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001", ownerTenantId: "other-tenant");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode(
                "tcpvmi001108",
                meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.cpvmi001" } } })
        });

        var result = await service.IngestManifestStreamAsync(manifest, MakeCaller(isClusterAdmin: false));

        result.SkippedItems.ShouldHaveSingleItem().Reason.ShouldBe(DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PreviousUniqueIds_InvalidShapeTooManyAndControlChars_IgnoredFailClosedWithWarnings()
    {
        var tooMany = Enumerable.Range(0, DbtPreviousUniqueIdsReader.MaxPreviousUniqueIds + 1)
            .Select(i => $"source.pkg.erp.old_{i}")
            .ToArray();

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.bad_shape"] = SourceNode("bad_shape", meta: new { autheris = new { previous_unique_ids = "source.pkg.erp.x" } }),
            ["source.pkg.erp.too_many"] = SourceNode("too_many", meta: new { autheris = new { previous_unique_ids = tooMany } }),
            ["source.pkg.erp.bad_entry"] = SourceNode("bad_entry", meta: new { autheris = new { previous_unique_ids = new[] { "source.pkg.erp.bad\nline" } } })
        });

        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(manifest);

        parsed.Models.Count.ShouldBe(3);
        parsed.Models.ShouldAllBe(m => m.PreviousUniqueIds.Count == 0);
        parsed.Warnings.ShouldContain(w => w.Contains("PREVIOUS_UNIQUE_IDS_INVALID_SHAPE"));
        parsed.Warnings.ShouldContain(w => w.Contains("PREVIOUS_UNIQUE_IDS_TOO_MANY"));
        parsed.Warnings.ShouldContain(w => w.Contains("PREVIOUS_UNIQUE_IDS_INVALID_ENTRY") && !w.Contains('\n'));
    }

    // ------------------------------------------------------------------ Proposal 2: Orphaned entry takeover (?rebindOrphaned=true)

    [Fact]
    public async Task OrphanedTakeover_ClusterAdmin_RebindsOrphanedSourceAndPreservesGovernance()
    {
        var existingId = Guid.NewGuid();
        var seeded = SeedExistingEntry(existingId, "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode("tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.Success.ShouldBeTrue();
        result.SkippedItems.ShouldBeEmpty();
        result.ReboundCount.ShouldBe(1);
        result.Rebound.ShouldHaveSingleItem().ShouldBe(new DbtSyncReboundItem(
            "warehouse.erp.tcpvmi001108",
            "source.pkg.erp.cpvmi001",
            "source.pkg.erp.tcpvmi001108",
            DbtSyncRebindModes.Orphaned));

        var persisted = await repo.GetTableMetadataAsync(TableId());
        persisted.ShouldNotBeNull();
        persisted.Table.Id.ShouldBe(existingId);
        persisted.Table.DbtUniqueId.ShouldBe("source.pkg.erp.tcpvmi001108");
        persisted.CatalogTags.ShouldBe(["erp-core", "finance"]);
        persisted.ColumnMaskingRules["email"].RuleType.ShouldBe("MASK_EMAIL");
        persisted.ColumnClassifications["email"].ShouldHaveSingleItem().Code.ShouldBe("PII");

        auditWriter.Entries.ShouldContain(e => e.EventType == AuditEventTypes.AuditConfigChanged && e.DetailsJson!.Contains("dbt_rebind_orphaned_requested"));
        auditWriter.Entries.ShouldContain(e => e.EventType == AuditEventTypes.DbtUniqueIdRebound && e.DetailsJson!.Contains(DbtSyncRebindModes.Orphaned));
    }

    [Fact]
    public async Task OrphanedTakeover_DryRun_ReportsReboundWithoutMutatingStoreOrWritingReboundAudit()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, auditWriter) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode("tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true),
            dryRun: true);

        result.ReboundCount.ShouldBe(1);
        result.Rebound.ShouldHaveSingleItem().Mode.ShouldBe(DbtSyncRebindModes.Orphaned);
        repo.UpsertCalls.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
        auditWriter.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OrphanedTakeover_WhenOldUniqueIdStillPresentInManifest_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.cpvmi001"] = SourceNode("cpvmi001_other"),
            ["source.pkg.erp.tcpvmi001108"] = SourceNode("tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.SkippedItems.ShouldContain(s => s.Name == "source.pkg.erp.tcpvmi001108" && s.Reason == DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OrphanedTakeover_WhenMultipleNodesMapToSamePhysicalTable_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001");
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.a"] = SourceNode("a", identifier: "tcpvmi001108"),
            ["source.pkg.erp.b"] = SourceNode("b", identifier: "tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.SkippedItems.Count(s => s.Reason == DbtSyncSkipReasons.PhysicalNameCollision).ShouldBe(2);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OrphanedTakeover_WhenEntryHasNullUniqueIdAndNodeIsAliased_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", dbtUniqueId: null);
        var (service, repo, _) = CreateHarness(seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.aliased_src"] = SourceNode("aliased_src", identifier: "tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.SkippedItems.ShouldHaveSingleItem().Reason.ShouldBe(DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OrphanedTakeover_ConnectionMappingMismatch_FailsClosedWithCollision()
    {
        var seeded = SeedExistingEntry(Guid.NewGuid(), "tcpvmi001108", "source.pkg.erp.cpvmi001", sourceName: "other_conn");
        var (service, repo, _) = CreateHarness(BuildOptions(mappedTarget: "main_conn"), seeded: seeded);

        using var manifest = BuildManifest(sources: new Dictionary<string, object?>
        {
            ["source.pkg.erp.tcpvmi001108"] = SourceNode("tcpvmi001108")
        });

        var result = await service.IngestManifestStreamAsync(
            manifest,
            MakeCaller(isClusterAdmin: true, rebindOrphaned: true));

        result.SkippedItems.ShouldHaveSingleItem().Reason.ShouldBe(DbtSyncSkipReasons.PhysicalNameCollision);
        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(TableId()))!.Table.DbtUniqueId.ShouldBe("source.pkg.erp.cpvmi001");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Service_RebindOrphanedTrue_WithNonClusterAdminCaller_ThrowsGatewayForbidden()
    {
        var (service, _, _) = CreateHarness();
        using var manifest = BuildManifest();

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.IngestManifestStreamAsync(manifest, MakeCaller(isClusterAdmin: false, isGovernanceAdmin: true, rebindOrphaned: true)));
    }

    // ------------------------------------------------------------------ Endpoint authorization & audit

    private static DefaultHttpContext HttpCtx(string role, string query = "", string scheme = "TestAuth")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-" + role),
            new(ClaimTypes.Role, role),
            new(ClaimTypes.PrimarySid, "S-1-5-21-" + role),
            new("tenant_id", "warehouse")
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, scheme))
        };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Response.Body = new MemoryStream();
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("DbtAdmin", "TestAuth", true)]
    [InlineData("GovernanceAdmin", "TestAuth", true)]
    [InlineData("warehouse:ClusterAdmin", "TestAuth", false)]
    [InlineData("ClusterAdmin", ClusterAdminPolicy.ForwardAuthScheme, false)]
    public async Task Endpoint_RebindOrphaned_NonCanonicalClusterAdmin_Returns403AndServiceNotCalled(
        string role,
        string scheme,
        bool passesBaseSyncGate)
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx(role, "?rebindOrphaned=true", scheme);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        recording.Calls.ShouldBe(0);
        if (passesBaseSyncGate)
        {
            ctx.Features.Get<AuditContext>()!.AdditionalDetails["rebind_orphaned"].ShouldBe(true);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Endpoint_RebindOrphaned_DbtAdminWithForwardAuthClusterAdmin_Returns403AndServiceNotCalled()
    {
        var recording = new RecordingSyncService();
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-dbt"),
            new(ClaimTypes.Role, "DbtAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-DBT"),
            new("tenant_id", "warehouse")
        };
        var forwardAuthClaims = new List<Claim>
        {
            new(ClaimTypes.Role, "ClusterAdmin")
        };
        var principal = new ClaimsPrincipal(
        [
            new ClaimsIdentity(claims, "TestAuth"),
            new ClaimsIdentity(forwardAuthClaims, ClusterAdminPolicy.ForwardAuthScheme)
        ]);
        var ctx = new DefaultHttpContext { User = principal };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.QueryString = new QueryString("?rebindOrphaned=true");
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Response.Body = new MemoryStream();
        ctx.Features.Set(new AuditContext());

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        recording.Calls.ShouldBe(0);
        ctx.Features.Get<AuditContext>()!.AdditionalDetails["rebind_orphaned"].ShouldBe(true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Endpoint_RebindOrphaned_CanonicalClusterAdmin_SucceedsAndAuditsRebound()
    {
        var recording = new RecordingSyncService
        {
            NextResult = new DbtSyncResult(true, 1, 0, 0, [])
            {
                ReboundCount = 1,
                Rebound = [new DbtSyncReboundItem("warehouse.erp.tcpvmi001108", "source.pkg.erp.cpvmi001", "source.pkg.erp.tcpvmi001108", DbtSyncRebindModes.Orphaned)]
            }
        };
        var ctx = HttpCtx("ClusterAdmin", "?rebindOrphaned=true&dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        recording.Calls.ShouldBe(1);
        recording.LastCaller.ShouldNotBeNull();
        recording.LastCaller.IsClusterAdmin.ShouldBeTrue();
        recording.LastCaller.RebindOrphaned.ShouldBeTrue();
        recording.LastDryRun.ShouldBeTrue();

        var details = ctx.Features.Get<AuditContext>()!.AdditionalDetails;
        details["rebind_orphaned"].ShouldBe(true);
        details["dry_run"].ShouldBe(true);
        details["rebound_count"].ShouldBe(1);
        ((string[])details["rebound_tables"]!).ShouldBe(["warehouse.erp.tcpvmi001108"]);
        details["rebound_truncated"].ShouldBe(false);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?rebindOrphaned=maybe")]
    [InlineData("?rebindOrphaned=false&rebindOrphaned=true")]
    public async Task Endpoint_RebindOrphaned_InvalidBoolean_Returns400AndServiceNotCalled(string query)
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx("ClusterAdmin", query);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        recording.Calls.ShouldBe(0);
    }

    private sealed class RecordingSyncService : IDbtMetadataIngestionService
    {
        public int Calls { get; private set; }
        public DbtGovernanceImportCaller? LastCaller { get; private set; }
        public bool LastDryRun { get; private set; }
        public DbtSyncResult NextResult { get; init; } = new(true, 0, 0, 0, []);

        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            Calls++;
            LastCaller = caller;
            LastDryRun = dryRun;
            return Task.FromResult(NextResult);
        }

        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
