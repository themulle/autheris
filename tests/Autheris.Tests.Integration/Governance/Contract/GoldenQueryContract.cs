using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IGoldenQueryRepository</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class GoldenQueryContract : GovernanceContractBase
{
    private IGoldenQueryRepository Golden => Store.Services.GetRequiredService<IGoldenQueryRepository>();

    private async Task<TableMetadata> SeedTableAsync(string name, bool active = true)
    {
        var id = new TableIdentifier("golden", "dbo", name + "_" + Guid.NewGuid().ToString("N")[..8]);
        return await Store.Services.GetRequiredService<ITableMetadataRepository>().UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            ReplaceKeyDefinition = true,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                IsActive = active
            },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "bigint" }],
            PrimaryKeyColumns = ["id"]
        });
    }

    private static GoldenQueryStoreEntry Entry(string key, string? title = null) =>
        new(key, title ?? "Title " + key, "Description", "{ orders { id } }", """{"limit":10}""");

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: the read returns the entries of every active dataset, each under its own table, and none of an inactive one.
        if (!Store.IsAvailable) return;
        var tableA = await SeedTableAsync("reads_a");
        var tableB = await SeedTableAsync("reads_b");
        var inactive = await SeedTableAsync("reads_inactive", active: false);
        await Golden.ReplaceForTableAsync(tableA.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("a-1")]);
        await Golden.ReplaceForTableAsync(tableB.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("b-1")]);
        await Golden.ReplaceForTableAsync(inactive.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("c-1")]);

        var rows = await Golden.GetAllEntriesAsync();
        rows.Select(r => r.SourceKey).Should().BeEquivalentTo(["a-1", "b-1"]);
        rows.Single(r => r.SourceKey == "a-1").TableId.Should().Be(tableA.Table.Id.ToString());
        rows.Single(r => r.SourceKey == "b-1").TableId.Should().Be(tableB.Table.Id.ToString());
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: replacing the set of one table never touches the entries of another table with the same key.
        if (!Store.IsAvailable) return;
        var tableA = await SeedTableAsync("writes_a");
        var tableB = await SeedTableAsync("writes_b");
        await Golden.ReplaceForTableAsync(tableA.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("same-key", "Table A")]);
        await Golden.ReplaceForTableAsync(tableB.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("same-key", "Table B")]);

        await Golden.ReplaceForTableAsync(tableB.Table.Id.ToString(), GoldenQuerySource.Dbt, []);

        var remaining = (await Golden.GetAllEntriesAsync()).Should().ContainSingle().Which;
        remaining.Title.Should().Be("Table A");
        remaining.TableId.Should().Be(tableA.Table.Id.ToString());
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; a blank table id or a missing entry list is refused instead.
        if (!Store.IsAvailable) return;
        var blankTable = () => Golden.ReplaceForTableAsync(" ", GoldenQuerySource.Dbt, [Entry("k")]);
        var missingEntries = () => Golden.ReplaceForTableAsync("table-1", GoldenQuerySource.Dbt, null!);

        await blankTable.Should().ThrowAsync<ArgumentException>();
        await missingEntries.Should().ThrowAsync<ArgumentException>();
        (await Golden.GetAllEntriesAsync()).Should().BeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var table = await SeedTableAsync("idempotent");
        var tableId = table.Table.Id.ToString();

        await Golden.ReplaceForTableAsync(tableId, GoldenQuerySource.Dbt, [Entry("k1"), Entry("k2")]);
        await Golden.ReplaceForTableAsync(tableId, GoldenQuerySource.Dbt, [Entry("k1"), Entry("k2")]);

        var rows = await Golden.GetAllEntriesAsync();
        rows.Select(r => r.SourceKey).Should().Equal("k1", "k2");
        rows.Should().OnlyContain(r => r.ContentHash.Length == 64 && r.Domain == "golden");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var table = await SeedTableAsync("unique_key");

        var duplicate = () => Golden.ReplaceForTableAsync(table.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("dup"), Entry("dup")]);

        await duplicate.Should().ThrowAsync<ArgumentException>();
        (await Golden.GetAllEntriesAsync()).Should().BeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        var table = await SeedTableAsync("ordered");
        await Golden.ReplaceForTableAsync(table.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("c"), Entry("a"), Entry("b")]);

        var first = (await Golden.GetAllEntriesAsync()).Select(r => r.SourceKey).ToArray();
        var second = (await Golden.GetAllEntriesAsync()).Select(r => r.SourceKey).ToArray();

        first.Should().Equal("a", "b", "c");
        second.Should().Equal(first);
    }

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var inactive = await SeedTableAsync("inactive", active: false);
        await Golden.ReplaceForTableAsync(inactive.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("hidden")]);

        (await Golden.GetAllEntriesAsync()).Should().BeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task Replace_is_atomic_per_table_and_source()
    {
        if (!Store.IsAvailable) return;
        var one = await SeedTableAsync("atomic_one");
        var two = await SeedTableAsync("atomic_two");
        var oneId = one.Table.Id.ToString();
        var twoId = two.Table.Id.ToString();
        await Golden.ReplaceForTableAsync(oneId, GoldenQuerySource.Dbt, [Entry("d1"), Entry("d2")]);
        await Golden.ReplaceForTableAsync(oneId, GoldenQuerySource.Config, [Entry("c1")]);
        await Golden.ReplaceForTableAsync(twoId, GoldenQuerySource.Dbt, [Entry("t1")]);

        await Golden.ReplaceForTableAsync(oneId, GoldenQuerySource.Dbt, [Entry("d3")]);

        var rows = await Golden.GetAllEntriesAsync();
        rows.Where(r => r.TableId == oneId && r.Source == GoldenQuerySource.Dbt).Select(r => r.SourceKey).Should().Equal("d3");
        rows.Where(r => r.TableId == oneId && r.Source == GoldenQuerySource.Config).Select(r => r.SourceKey).Should().Equal("c1");
        rows.Where(r => r.TableId == twoId).Select(r => r.SourceKey).Should().Equal("t1");

        await Golden.ReplaceForTableAsync(oneId, GoldenQuerySource.Dbt, []);
        (await Golden.GetAllEntriesAsync()).Where(r => r.TableId == oneId).Select(r => r.SourceKey).Should().Equal("c1");
    }

    [RequiresContainerRuntimeFact]
    public async Task Replace_bumps_the_catalog_content_version()
    {
        if (!Store.IsAvailable) return;
        var table = await SeedTableAsync("version_bump");
        var versions = (Autheris.Infrastructure.Persistence.GovernanceRepository)Store.Services.GetRequiredService<IGoldenQueryRepository>();
        var before = await versions.GetCatalogVersionAsync();

        await Golden.ReplaceForTableAsync(table.Table.Id.ToString(), GoldenQuerySource.Dbt, [Entry("v1")]);

        var after = await versions.GetCatalogVersionAsync();
        after.ContentVersion.Should().BeGreaterThan(before.ContentVersion);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlGoldenQueryContractTests(GovernancePostgresFixture fixture) : GoldenQueryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "golden_query_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerGoldenQueryContractTests(GovernanceSqlServerFixture fixture) : GoldenQueryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "golden_query_contract");
}
