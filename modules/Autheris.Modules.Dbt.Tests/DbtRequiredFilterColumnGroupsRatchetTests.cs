namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DbtRequiredFilterColumnGroupsRatchetTests
{
    private static readonly TableIdentifier CustomersId = new("warehouse", "analytics", "customers");
    private static readonly DbtGovernanceImportCaller NonAdminCaller = new(
        new VirtualFilterActor(new Sid("S-1-5-21-DBT-SYNC"), IsSync: true),
        new TenantId("warehouse"),
        IsClusterAdmin: false);
    private static readonly DbtGovernanceImportCaller AdminGovernanceCaller = new(
        new VirtualFilterActor(new Sid("S-1-5-21-GOVADMIN"), IsSync: false),
        new TenantId("warehouse"),
        IsClusterAdmin: false);

    private static TableMetadata CreateStoredTable(params string[][] groups) => new()
    {
        Identifier = CustomersId,
        OwnerTenantId = "warehouse",
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = "warehouse",
            SchemaName = "analytics",
            TableName = "customers",
            SourceType = "PostgreSQL",
            IsActive = true,
            DataSourceType = DataSourceType.Sql,
            RequiredFilterColumnGroups = groups.Select(ImmutableArray.Create).ToImmutableArray()
        },
        Columns =
        [
            new TableColumn { ColumnName = "a", DataType = "varchar" },
            new TableColumn { ColumnName = "b", DataType = "varchar" },
            new TableColumn { ColumnName = "c", DataType = "varchar" },
            new TableColumn { ColumnName = "d", DataType = "varchar" }
        ]
    };

    private static DbtMetadataIngestionService CreateService(InMemoryTableMetadataRepository repo) =>
        new(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            Options.Create(new GatewayOptions { Dbt = new DbtOptions { ActivateNewTables = false } }),
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            NullLogger<DbtMetadataIngestionService>.Instance);

    private static MemoryStream BuildManifestStream(object? requiredFilterColumnGroups, string metaKey = "required_filter_column_groups")
    {
        var meta = new Dictionary<string, object?>();
        if (requiredFilterColumnGroups is not null)
        {
            meta[metaKey] = requiredFilterColumnGroups;
        }

        var manifest = JsonSerializer.Serialize(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object>
            {
                ["model.proj.customers"] = new
                {
                    name = "customers",
                    database = "warehouse",
                    schema = "analytics",
                    config = new { materialized = "table" },
                    tags = Array.Empty<string>(),
                    meta,
                    columns = new Dictionary<string, object>
                    {
                        ["a"] = new { name = "a", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } },
                        ["b"] = new { name = "b", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } },
                        ["c"] = new { name = "c", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } },
                        ["d"] = new { name = "d", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
                    }
                }
            }
        });

        return new MemoryStream(Encoding.UTF8.GetBytes(manifest));
    }

    [Theory]
    [InlineData("subset")]
    [InlineData("stored_plus_subset")]
    [InlineData("unanchored")]
    [InlineData("empty_array")]
    public async Task ManifestSync_NonClusterAdmin_SuppressesWeakerRequiredFilterColumnGroups_AndReportsRelaxation(string scenario)
    {
        var repo = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
        var service = CreateService(repo);

        object incomingGroups = scenario switch
        {
            "subset" => new[] { new[] { "a" } },
            "stored_plus_subset" => new[] { new[] { "a", "b" }, new[] { "a" } },
            "unanchored" => new[] { new[] { "c" } },
            "empty_array" => Array.Empty<string[]>(),
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };

        await using var stream = BuildManifestStream(incomingGroups);
        var result = await service.IngestManifestStreamAsync(stream, NonAdminCaller, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldContain(s =>
            s.Table == CustomersId &&
            s.Field == "required_filter_column_groups");

        var stored = await repo.GetTableMetadataAsync(CustomersId);
        stored.ShouldNotBeNull();
        stored.RequiredFilterColumnGroups.Length.ShouldBe(1);
        stored.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public async Task ManifestSync_NonClusterAdmin_AllowsStricterSupersetAndEqualGroups_WithoutSuppressedRelaxation()
    {
        var repoSuperset = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
        var serviceSuperset = CreateService(repoSuperset);

        await using (var s1 = BuildManifestStream(new[] { new[] { "a", "b", "c" } }))
        {
            var r1 = await serviceSuperset.IngestManifestStreamAsync(s1, NonAdminCaller, dryRun: false, CancellationToken.None);
            r1.Success.ShouldBeTrue();
            r1.SuppressedRelaxations.ShouldBeEmpty();
        }

        var updatedSuperset = await repoSuperset.GetTableMetadataAsync(CustomersId);
        updatedSuperset.ShouldNotBeNull();
        updatedSuperset.RequiredFilterColumnGroups.Length.ShouldBe(2);
        updatedSuperset.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
        updatedSuperset.RequiredFilterColumnGroups[1].ShouldBe(["a", "b", "c"]);

        var repoEqual = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
        var serviceEqual = CreateService(repoEqual);

        await using (var s2 = BuildManifestStream(new[] { new[] { "B", "A" } }))
        {
            var r2 = await serviceEqual.IngestManifestStreamAsync(s2, NonAdminCaller, dryRun: false, CancellationToken.None);
            r2.Success.ShouldBeTrue();
            r2.SuppressedRelaxations.ShouldBeEmpty();
        }

        var updatedEqual = await repoEqual.GetTableMetadataAsync(CustomersId);
        updatedEqual.ShouldNotBeNull();
        updatedEqual.RequiredFilterColumnGroups.Length.ShouldBe(1);
        updatedEqual.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public async Task ManifestSync_CamelCaseKey_AlsoEnforcesWeakerGroupRatchet()
    {
        var repo = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
        var service = CreateService(repo);

        await using var stream = BuildManifestStream(new[] { new[] { "a" } }, metaKey: "requiredFilterColumnGroups");
        var result = await service.IngestManifestStreamAsync(stream, NonAdminCaller, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldContain(s =>
            s.Table == CustomersId &&
            s.Field == "required_filter_column_groups");
        var stored = await repo.GetTableMetadataAsync(CustomersId);
        stored!.RequiredFilterColumnGroups.Length.ShouldBe(1);
        stored.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public async Task ManifestSync_OmittedProperty_PreservesStoredGroupsWithoutSuppressedRelaxation()
    {
        var repo = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
        var service = CreateService(repo);

        await using var stream = BuildManifestStream(requiredFilterColumnGroups: null);
        var result = await service.IngestManifestStreamAsync(stream, NonAdminCaller, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldBeEmpty();
        var stored = await repo.GetTableMetadataAsync(CustomersId);
        stored!.RequiredFilterColumnGroups.Length.ShouldBe(1);
        stored.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public async Task ManifestSync_EmptyStored_AdoptsIncomingGroupsWithoutSuppressedRelaxation()
    {
        var repo = new InMemoryTableMetadataRepository(CreateStoredTable());
        var service = CreateService(repo);

        await using var stream = BuildManifestStream(new[] { new[] { "a", "b" } });
        var result = await service.IngestManifestStreamAsync(stream, NonAdminCaller, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldBeEmpty();
        var stored = await repo.GetTableMetadataAsync(CustomersId);
        stored!.RequiredFilterColumnGroups.Length.ShouldBe(1);
        stored.RequiredFilterColumnGroups[0].ShouldBe(["a", "b"]);
    }

    [Fact]
    public async Task ManifestSync_AndGovernanceImport_RejectExactSameWeakerGroupCases()
    {
        var weakerPayloads = new[]
        {
            new[] { new[] { "a" } },
            new[] { new[] { "a", "b" }, new[] { "a" } },
            new[] { new[] { "c" } }
        };

        foreach (var groups in weakerPayloads)
        {
            var manifestRepo = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
            var manifestService = CreateService(manifestRepo);
            await using var manifestStream = BuildManifestStream(groups);
            var manifestResult = await manifestService.IngestManifestStreamAsync(manifestStream, NonAdminCaller, dryRun: false, CancellationToken.None);

            manifestResult.SuppressedRelaxations.ShouldContain(s => s.Field == "required_filter_column_groups");
            (await manifestRepo.GetTableMetadataAsync(CustomersId))!.RequiredFilterColumnGroups.Single().ShouldBe(["a", "b"]);

            var govRepo = new InMemoryTableMetadataRepository(CreateStoredTable(["a", "b"]));
            var govService = CreateService(govRepo);
            var govJson = JsonSerializer.Serialize(new
            {
                classifications = new[]
                {
                    new
                    {
                        database = "warehouse",
                        schema = "analytics",
                        table = "customers",
                        required_filter_column_groups = groups
                    }
                }
            });
            await using var govStream = new MemoryStream(Encoding.UTF8.GetBytes(govJson));
            var govResult = await govService.IngestGovernanceStreamAsync(govStream, AdminGovernanceCaller, dryRun: false, replace: false, CancellationToken.None);

            govResult.Success.ShouldBeFalse();
            govResult.ErrorMessage.ShouldNotBeNull();
            govResult.ErrorMessage.ShouldContain("weaker required filter column group");
            govRepo.UpsertCalls.ShouldBe(0);
        }
    }

    [Fact]
    public void MergeRequiredFilterColumnGroups_DetectsOmittedStoredGroupEvenWhenIncomingDuplicatesRemainingGroup()
    {
        var stored = ImmutableArray.Create(
            ImmutableArray.Create("a", "b"),
            ImmutableArray.Create("c", "d"));
        var incoming = ImmutableArray.Create(
            ImmutableArray.Create("a", "b"),
            ImmutableArray.Create("a", "b"));
        var suppressed = new List<DbtSuppressedRelaxation>();

        var merged = DbtManifestRatchet.MergeRequiredFilterColumnGroups(
            CustomersId,
            stored,
            incoming,
            incomingSpecified: true,
            suppressed,
            NullLogger.Instance);

        merged.Length.ShouldBe(2);
        suppressed.ShouldContain(s => s.Table == CustomersId && s.Field == "required_filter_column_groups");
    }
}
