namespace Autheris.Tests.Unit.Products;

using Autheris.Application.Products;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

public sealed class ProductConnectorTests
{
    private static readonly TableIdentifier ProductObject = ProductSource.ObjectOf("sales", "orders_view");

    private static TableMetadata Meta(TableIdentifier id) => new() { Identifier = id, Table = new Table { SourceName = id.Domain, TableName = id.TableName, IsActive = true } };

    [Fact]
    [Trait("Category", "Security")]
    public void TryCreate_ProductTable_ReturnsConnector()
    {
        var connector = ProductConnector.TryCreate(Meta(ProductObject), new NoRouter(), new NoStore(), null);

        connector.ShouldNotBeNull().ConnectorId.ShouldBe(ProductSource.Name);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryCreate_NonProductTable_ReturnsNull() =>
        ProductConnector.TryCreate(Meta(new TableIdentifier("crm", "public", "orders")), new NoRouter(), new NoStore(), null).ShouldBeNull();

    [Fact]
    [Trait("Category", "Security")]
    public void TryCreate_NullRouterOrCache_ReturnsNull()
    {
        ProductConnector.TryCreate(Meta(ProductObject), null, new NoStore(), null).ShouldBeNull();
        ProductConnector.TryCreate(Meta(ProductObject), new NoRouter(), null, null).ShouldBeNull();
    }

    private sealed class NoRouter : IProductResultRouter
    {
        public Task<TableCacheRoutingDecision> RouteAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default) => throw new NotSupportedException();

        public Task EnsureUnchangedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class NoStore : ITableCacheStore
    {
        public TableCacheStorageTier StorageTier => TableCacheStorageTier.DuckDbDisk;

        public Task InitializeTableAsync(Autheris.Domain.Options.TableCache.TableCacheTargetOptions options, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<string> StageShadowGenerationAsync(TableIdentifier table, long epoch, IReadOnlyList<string> columns, IAsyncEnumerable<IReadOnlyList<object?>> rows, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableCacheEntryMetadata> SwapActiveGenerationAsync(TableIdentifier table, long epoch, string shadowIdentifier, long rowCount, long sizeInBytes, DateTimeOffset? expiresAt, bool replaceWithEmpty = false, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task DropGenerationAsync(TableIdentifier table, long epoch, CancellationToken ct = default) => throw new NotSupportedException();

        public Task ApplyMutationsAsync(TableIdentifier table, IReadOnlyList<TableCacheMutation> mutations, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<DbConnection> LeaseReaderConnectionAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();

        public void ReturnReaderConnection(TableIdentifier table, DbConnection connection)
        {
        }

        public Task EvictAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
