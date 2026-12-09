namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Issue #1707: the display name follows the manifest, and entries whose node left the manifest are reported.</summary>
public sealed class DbtSyncDisplayNameAndOrphanTests
{
    private static GatewayOptions BuildOptions()
    {
        var sources = new SqlDataSourceOptions();
        sources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        return new GatewayOptions { Dbt = new DbtOptions { CreateMissingTables = true }, DataSources = sources };
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo) CreateHarness(params TableMetadata[] seeded)
    {
        var repo = new InMemoryTableMetadataRepository(seeded);
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            null,
            Options.Create(BuildOptions()),
            null,
            null,
            null,
            null,
            null,
            null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            new InMemoryAuditLogRepository(),
            new InMemoryAuditWriter());
        return (service, repo);
    }

    private static TableMetadata Seed(
        string tableName,
        string? dbtUniqueId,
        string displayName,
        string domain = "warehouse",
        string? ownerTenantId = "warehouse",
        string? docSource = null,
        bool isActive = true)
    {
        var tableId = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, "erp", tableName),
            OwnerTenantId = ownerTenantId,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSql",
                SourceName = domain,
                SchemaName = "erp",
                TableName = tableName,
                DisplayName = displayName,
                Description = "existing",
                DbtUniqueId = dbtUniqueId,
                DocumentationSource = docSource,
                IsActive = isActive
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "email", DataType = "varchar" }
            ]
        };
    }

    private static DbtGovernanceImportCaller Caller(bool isClusterAdmin = false, string tenant = "warehouse") =>
        new(new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false), new TenantId(tenant), IsClusterAdmin: isClusterAdmin);

    private static MemoryStream Manifest(Dictionary<string, object?> sources) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?>(),
            sources
        }));

    private static Dictionary<string, object?> Source(string name, string? identifier = null, string[]? previousIds = null)
    {
        var node = new Dictionary<string, object?>
        {
            ["name"] = name,
            ["database"] = "warehouse",
            ["schema"] = "erp",
            ["description"] = "from dbt",
            ["tags"] = Array.Empty<string>(),
            ["meta"] = previousIds is null ? new { } : new { autheris = new { previous_unique_ids = previousIds } },
            ["columns"] = new Dictionary<string, object>
            {
                ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
            }
        };
        if (identifier is not null)
        {
            node["identifier"] = identifier;
        }

        return node;
    }

    private static TableIdentifier Id(string table, string domain = "warehouse") => new(domain, "erp", table);

    // ------------------------------------------------------------------ display name

    [Fact]
    public async Task DisplayName_SetByDbtFromRecordedId_FollowsRenamedNode()
    {
        // The node "abc100" (identifier tabc100108) became "tabc100108"; the entry was rebound and still shows the old node name.
        var seeded = Seed("tabc100108", "source.pkg.erp.abc100", "abc100");
        var (service, repo) = CreateHarness(seeded);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108", previousIds: ["source.pkg.erp.abc100"]) }),
            Caller());

        result.Success.ShouldBeTrue();
        result.ReboundCount.ShouldBe(1);
        (await repo.GetTableMetadataAsync(Id("tabc100108")))!.Table.DisplayName.ShouldBe("tabc100108");
        result.RenamedCount.ShouldBe(1);
        result.Renamed.ShouldHaveSingleItem().ShouldBe(new DbtSyncRenamedItem("warehouse.erp.tabc100108", "abc100", "tabc100108"));
        result.RenamedTruncated.ShouldBeFalse();
    }

    [Fact]
    public async Task DisplayName_AlreadyReboundEntry_FollowsNodeNamedInPreviousUniqueIds()
    {
        // Rebound by an earlier sync: the recorded id is already the new one, the old name is the node in previous_unique_ids.
        var seeded = Seed("tabc100108", "source.pkg.erp.tabc100108", "abc100");
        var (service, repo) = CreateHarness(seeded);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108", previousIds: ["source.pkg.erp.abc100"]) }),
            Caller());

        result.ReboundCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(Id("tabc100108")))!.Table.DisplayName.ShouldBe("tabc100108");
        result.Renamed.ShouldHaveSingleItem().PreviousDisplayName.ShouldBe("abc100");
    }

    [Fact]
    public async Task DisplayName_EntryWithoutRecordedId_NamedAfterTable_FollowsNode()
    {
        var seeded = Seed("orders", null, "orders");
        var (service, repo) = CreateHarness(seeded);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.orders"] = Source("orders") }),
            Caller());

        result.RenamedCount.ShouldBe(0);
        (await repo.GetTableMetadataAsync(Id("orders")))!.Table.DisplayName.ShouldBe("orders");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DisplayName_SetByHand_IsKept()
    {
        var seeded = Seed("tabc100108", "source.pkg.erp.abc100", "Company 108 orders");
        var (service, repo) = CreateHarness(seeded);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108", previousIds: ["source.pkg.erp.abc100"]) }),
            Caller());

        result.Success.ShouldBeTrue();
        (await repo.GetTableMetadataAsync(Id("tabc100108")))!.Table.DisplayName.ShouldBe("Company 108 orders");
        result.RenamedCount.ShouldBe(0);
        result.Renamed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DisplayName_DryRun_ReportsRenameWithoutWriting()
    {
        var seeded = Seed("tabc100108", "source.pkg.erp.abc100", "abc100");
        var (service, repo) = CreateHarness(seeded);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108", previousIds: ["source.pkg.erp.abc100"]) }),
            Caller(),
            dryRun: true);

        result.Renamed.ShouldHaveSingleItem().NewDisplayName.ShouldBe("tabc100108");
        repo.UpsertCalls.ShouldBe(0);
        (await repo.GetTableMetadataAsync(Id("tabc100108")))!.Table.DisplayName.ShouldBe("abc100");
    }

    [Fact]
    public async Task DisplayName_ModelRecordedId_FollowsRenamedModel()
    {
        var seeded = Seed("orders_v2", "model.pkg.orders_v1", "orders_v1");
        var (service, repo) = CreateHarness(seeded);
        var model = new Dictionary<string, object?>
        {
            ["name"] = "orders_v2",
            ["database"] = "warehouse",
            ["schema"] = "erp",
            ["description"] = "from dbt",
            ["config"] = new { materialized = "table", meta = new { autheris = new { previous_unique_ids = new[] { "model.pkg.orders_v1" } } } },
            ["tags"] = Array.Empty<string>(),
            ["meta"] = new { },
            ["columns"] = new Dictionary<string, object>
            {
                ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
            },
            ["depends_on"] = new { nodes = Array.Empty<string>() }
        };
        using var manifest = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?> { ["model.pkg.orders_v2"] = model },
            sources = new Dictionary<string, object?>()
        }));

        var result = await service.IngestManifestStreamAsync(manifest, Caller());

        (await repo.GetTableMetadataAsync(Id("orders_v2")))!.Table.DisplayName.ShouldBe("orders_v2");
        result.Renamed.ShouldHaveSingleItem().PreviousDisplayName.ShouldBe("orders_v1");
    }

    // ------------------------------------------------------------------ orphaned entries

    [Fact]
    [Trait("Category", "Security")]
    public async Task Orphaned_Entry_IsReportedAndLeftUnchanged()
    {
        var kept = Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108");
        var dropped = Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999");
        var (service, repo) = CreateHarness(kept, dropped);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller());

        result.Success.ShouldBeTrue();
        result.OrphanedCount.ShouldBe(1);
        result.Orphaned.ShouldHaveSingleItem().ShouldBe(new DbtSyncOrphanedItem("warehouse.erp.tabc100999", "source.pkg.erp.tabc100999"));
        result.OrphanedTruncated.ShouldBeFalse();
        var stored = (await repo.GetTableMetadataAsync(Id("tabc100999")))!;
        stored.Table.IsActive.ShouldBeTrue();
        stored.Table.DbtUniqueId.ShouldBe("source.pkg.erp.tabc100999");
        stored.Table.DisplayName.ShouldBe("tabc100999");
    }

    [Fact]
    public async Task Orphaned_DryRun_ReportsTheSameEntries()
    {
        var kept = Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108");
        var dropped = Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999");
        var (service, repo) = CreateHarness(kept, dropped);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller(),
            dryRun: true);

        result.Orphaned.ShouldHaveSingleItem().Table.ShouldBe("warehouse.erp.tabc100999");
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Orphaned_OnlyEntriesOfPackagesInTheArtifact_AreReported()
    {
        var kept = Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108");
        var otherPackage = Seed("legacy", "source.otherpkg.erp.legacy", "legacy");
        var inactive = Seed("gone", "source.pkg.erp.gone", "gone", isActive: false);
        var noDbt = Seed("manual", null, "manual");
        var (service, _) = CreateHarness(kept, otherPackage, inactive, noDbt);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller());

        result.OrphanedCount.ShouldBe(0);
        result.Orphaned.ShouldBeEmpty();
    }

    [Fact]
    public async Task Orphaned_ClearedIdWithPackageDocSource_IsReported_UnlessANodeOwnsIt()
    {
        var kept = Seed("tabc100108", null, "tabc100108", docSource: "pkg");
        var cleared = Seed("tabc100999", null, "abc100", docSource: "pkg");
        var (service, _) = CreateHarness(kept, cleared);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller());

        result.Orphaned.ShouldHaveSingleItem().ShouldBe(new DbtSyncOrphanedItem("warehouse.erp.tabc100999", null));
    }

    [Fact]
    public async Task Orphaned_ReboundEntry_IsNotReported()
    {
        var rebound = Seed("tabc100108", "source.pkg.erp.abc100", "abc100");
        var (service, _) = CreateHarness(rebound);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108", previousIds: ["source.pkg.erp.abc100"]) }),
            Caller(),
            dryRun: true);

        result.ReboundCount.ShouldBe(1);
        result.Orphaned.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Orphaned_EntryOfOtherTenant_IsNotReported()
    {
        var kept = Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108");
        var otherDomain = Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999", domain: "finance", ownerTenantId: "finance");
        var otherOwner = Seed("tabc100777", "source.pkg.erp.tabc100777", "tabc100777", ownerTenantId: "finance");
        var (service, _) = CreateHarness(kept, otherDomain, otherOwner);

        var result = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller());

        result.OrphanedCount.ShouldBe(0);
        result.Orphaned.ShouldBeEmpty();

        var adminResult = await service.IngestManifestStreamAsync(
            Manifest(new() { ["source.pkg.erp.tabc100108"] = Source("tabc100108") }),
            Caller(isClusterAdmin: true),
            dryRun: true);
        adminResult.Orphaned.Select(o => o.Table).Order().ShouldBe(["finance.erp.tabc100999", "warehouse.erp.tabc100777"]);
    }
}
