namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1553: a catalog batch upsert invalidates once per chunk (every changed table's epoch, one broadcast) instead of one cluster-wide
/// full invalidation per changed table.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogBatchInvalidationTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task ChunkOfChangedTables_OneInvalidatorCall_WithEveryTable()
    {
        const int tableCount = 120;
        var harness = new CatalogBatchScaleTests.StubDbHarness();
        var dialect = new CatalogBatchScaleTests.StubGovernanceDialect(DatabaseDialect.PostgreSql, harness);
        var invalidator = new RecordingWriteInvalidator();
        var repo = new GovernanceRepository(dialect, options: Options.Create(new GatewayOptions()), writeInvalidator: invalidator);
        var batch = CatalogBatchScaleTests.BuildBatch(tableCount, columnsPerTable: 2);

        var results = await repo.UpsertTableMetadataBatchAsync(batch, CancellationToken.None);

        results.Count.ShouldBe(tableCount);
        invalidator.TableCalls.Count.ShouldBe(1, "one invalidation (and one broadcast) per chunk, not per table");
        invalidator.TableCalls[0].Tenant.ShouldBeNull("catalog rows are not tenant-owned: the broadcast stays a full invalidation");
        invalidator.TableCalls[0].Tables.ShouldBe(batch.Select(t => t.Identifier), ignoreOrder: true);
    }

    private sealed class RecordingWriteInvalidator : IGovernanceWriteInvalidator
    {
        public List<(TenantId? Tenant, IReadOnlyList<TableIdentifier> Tables)> TableCalls { get; } = [];

        public Task InvalidateTablesAsync(
            TenantId? tenant,
            IEnumerable<TableIdentifier> tables,
            CatalogVersion? catalogVersion = null,
            Action<string>? metadataInvalidator = null,
            CancellationToken ct = default)
        {
            TableCalls.Add((tenant, tables.ToArray()));
            return Task.CompletedTask;
        }

        public Task InvalidateWideAsync(
            TenantId? tenant,
            CatalogVersion? catalogVersion = null,
            long governanceEpoch = 0,
            Guid? tableId = null,
            DateTimeOffset? occurredAtUtc = null,
            bool invalidateAccessProfiles = false,
            CancellationToken ct = default) => Task.CompletedTask;

        public Task PublishCatalogChangedAsync(CatalogVersion version, CancellationToken ct = default) => Task.CompletedTask;
    }
}
