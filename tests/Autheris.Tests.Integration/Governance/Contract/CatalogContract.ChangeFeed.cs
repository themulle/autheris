using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Issue #1786: catalog change sequence allocation is serialised per tenant.</summary>
public abstract partial class CatalogContract
{
    /// <summary>
    /// Issue #1786: concurrent indexer runs for one tenant serialise their sequence allocation, so no batch fails on a duplicate
    /// sequence and every change gets its own number.
    /// </summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task CatalogChangeStore_concurrent_appends_allocate_distinct_sequences()
    {
        if (!Store.IsAvailable) return;

        var changeStore = Store.CatalogChanges;
        var now = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
        const int writers = 8;
        const int perWriter = 5;
        var batches = Enumerable.Range(0, writers)
            .Select(w => (IReadOnlyList<Autheris.Application.Catalog.External.CatalogVersionUpsert>)Enumerable.Range(0, perWriter)
                .Select(i => new Autheris.Application.Catalog.External.CatalogVersionUpsert($"catalog.dbo.conc_{w}_{i}_{Guid.NewGuid():N}", new string('c', 64), Removed: false))
                .ToList())
            .ToList();

        await Task.WhenAll(batches.Select(b => Task.Run(() => changeStore.ApplyVersionChangesAsync(b, now))));

        var feed = await changeStore.ReadCatalogChangesAsync(0, 500);
        var seqs = feed.Changes.Where(c => c.ObjectId.StartsWith("catalog.dbo.conc_", StringComparison.Ordinal)).Select(c => c.Seq).ToList();
        seqs.Should().HaveCount(writers * perWriter);
        seqs.Distinct().Should().HaveCount(writers * perWriter);
    }

    private static readonly DateTimeOffset FeedTime = new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);

    private async Task<List<CatalogChangeRecord>> FeedOfAsync(string objectId) =>
        (await Store.CatalogChanges.ReadCatalogChangesAsync(0, 500)).Changes
            .Where(c => string.Equals(c.ObjectId, objectId, StringComparison.OrdinalIgnoreCase)).ToList();

    private async Task<long> VersionRowsOfAsync(string objectId)
    {
        await using var conn = Store.IsSqlServer
            ? (System.Data.Common.DbConnection)new Microsoft.Data.SqlClient.SqlConnection(Store.ConnectionString)
            : new NpgsqlConnection(Store.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT COUNT(*) FROM CATALOG_OBJECT_VERSIONS WHERE LOWER(object_id) = '{objectId.ToLowerInvariant()}'";
        var count = await cmd.ExecuteScalarAsync();
        return count is long large ? large : (int)count!;
    }

    /// <summary>An object whose stored name changes its spelling keeps one version row, and a state that is already recorded is no change.</summary>
    [RequiresContainerRuntimeFact]
    public async Task CatalogChangeStore_keeps_one_version_row_per_object_regardless_of_case()
    {
        if (!Store.IsAvailable) return;

        var lower = $"sales.dbo.respelled_{Guid.NewGuid():N}";
        var upper = lower.ToUpperInvariant();
        var (first, second) = (new string('a', 64), new string('b', 64));
        var store = Store.CatalogChanges;

        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(upper, first, Removed: false)], FeedTime);
        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(lower, second, Removed: false)], FeedTime);
        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(lower, second, Removed: false)], FeedTime);

        (await VersionRowsOfAsync(lower)).Should().Be(1);
        (await store.GetObjectVersionsAsync())[upper].ContentHash.Should().Be(second);
        (await FeedOfAsync(lower)).Select(c => c.Kind).Should().Equal("UPSERT", "UPSERT");

        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(upper, second, Removed: true)], FeedTime);
        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(lower, second, Removed: false)], FeedTime);

        (await VersionRowsOfAsync(lower)).Should().Be(1);
        (await FeedOfAsync(lower)).Select(c => c.Kind).Should().Equal("UPSERT", "UPSERT", "REMOVED", "UPSERT");
    }

    /// <summary>Replicas that sweep the same change at once record it once.</summary>
    [RequiresContainerRuntimeFact]
    public async Task CatalogChangeStore_records_the_same_sweep_of_several_replicas_once()
    {
        if (!Store.IsAvailable) return;

        var objectId = $"sales.dbo.replicas_{Guid.NewGuid():N}";
        IReadOnlyList<CatalogVersionUpsert> sweep = [new CatalogVersionUpsert(objectId, new string('d', 64), Removed: false)];

        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(() => Store.CatalogChanges.ApplyVersionChangesAsync(sweep, FeedTime))));

        (await FeedOfAsync(objectId)).Should().ContainSingle();
    }

    /// <summary>Rows left behind by an earlier change of spelling are merged into the newest one; the feed gets no entry for it.</summary>
    [RequiresContainerRuntimeTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CatalogChangeStore_merges_rows_that_differ_only_in_case(bool newestIsRemoved)
    {
        // A case-insensitive SQL Server collation cannot hold two such rows.
        if (!Store.IsAvailable || Store.IsSqlServer) return;

        var lower = $"sales.dbo.merged_{Guid.NewGuid():N}";
        var upper = lower.ToUpperInvariant();
        var store = Store.CatalogChanges;
        await store.ApplyVersionChangesAsync([new CatalogVersionUpsert(lower, new string('b', 64), newestIsRemoved)], FeedTime);
        await using (var conn = new NpgsqlConnection(Store.ConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(
                "INSERT INTO catalog_object_versions (object_id, content_hash, seq, removed) VALUES (@u, @h, 0, @r), (@m, @h, 0, @r)", conn);
            cmd.Parameters.AddWithValue("u", upper);
            cmd.Parameters.AddWithValue("m", "Sales" + lower[5..]);
            cmd.Parameters.AddWithValue("h", new string('a', 64));
            cmd.Parameters.AddWithValue("r", !newestIsRemoved);
            await cmd.ExecuteNonQueryAsync();
        }

        var before = (await store.GetObjectVersionsAsync())[lower];
        before.ContentHash.Should().Be(new string('b', 64), "the row with the highest sequence is the recorded state");
        before.Removed.Should().Be(newestIsRemoved);
        var head = (await FeedOfAsync(lower)).Single().Seq;

        await store.ApplyVersionChangesAsync([], FeedTime);

        (await VersionRowsOfAsync(lower)).Should().Be(1);
        (await FeedOfAsync(lower)).Single().Seq.Should().Be(head);
        var after = (await store.GetObjectVersionsAsync())[upper];
        (after.ContentHash, after.Seq, after.Removed).Should().Be((before.ContentHash, before.Seq, before.Removed));
    }

    /// <summary>The indexer over the real catalog: a changed spelling is reported once, then the sweeps are quiet and no duplicate row stays.</summary>
    [RequiresContainerRuntimeFact]
    public async Task CatalogChangeIndexer_is_quiet_after_a_change_of_spelling()
    {
        if (!Store.IsAvailable) return;

        var table = new TableIdentifier("SALES", "dbo", $"indexed_{Guid.NewGuid():N}");
        var id = Guid.NewGuid();
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = table,
            Table = new Table { Id = id, SourceName = table.Domain, SchemaName = table.Schema, TableName = table.TableName, IsActive = true },
            Columns = [new TableColumn { TableId = id, ColumnName = "id", DataType = "integer" }]
        });
        await Store.Consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = id,
            TableIdentifier = table,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-21-INDEXER"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        });
        using var indexer = new CatalogChangeIndexerHostedService(
            Store.TableMetadata, Store.Consents, Store.Services.GetRequiredService<IContainerOwnership>(), Store.CatalogChanges, Options.Create(new GatewayOptions()));
        await indexer.IndexOnceAsync();
        (await FeedOfAsync(table.ToString())).Should().ContainSingle();

        await using (var conn = Store.IsSqlServer
            ? (System.Data.Common.DbConnection)new Microsoft.Data.SqlClient.SqlConnection(Store.ConnectionString)
            : new NpgsqlConnection(Store.ConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"UPDATE TABLES SET source_name = 'sales' WHERE id = '{id}'";
            (await cmd.ExecuteNonQueryAsync()).Should().Be(1);
        }

        Store.InvalidateMetadataCache();
        await indexer.IndexOnceAsync();
        var entries = (await FeedOfAsync(table.ToString())).Count;
        await indexer.IndexOnceAsync();
        await indexer.IndexOnceAsync();

        (await FeedOfAsync(table.ToString())).Should().HaveCount(entries);
        entries.Should().BeLessThanOrEqualTo(2);
        (await VersionRowsOfAsync(table.ToString())).Should().Be(1);
    }
}
