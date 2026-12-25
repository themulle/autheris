namespace Autheris.Tests.Unit.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class CatalogSearchEmbeddingRetryTests
{
    [Fact]
    public async Task EmbeddingMissingDuringTheBuild_IsRetriedWhenDue()
    {
        var generator = new FlakyEmbeddingGenerator();
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        var engine = new CatalogSearchEngine(
            generator,
            Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.LocalOnnx, EmbeddingDimensions = 4 }),
            NullLogger<CatalogSearchEngine>.Instance,
            time);
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", DisplayName = "orders", IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        await engine.RebuildIndexAsync([table]);

        engine.CurrentSnapshotForTesting!.VectorIndex.TryGetVector(table.Identifier, out _).ShouldBeFalse();

        await engine.RetryMissingVectorsAsync();
        engine.CurrentSnapshotForTesting!.VectorIndex.TryGetVector(table.Identifier, out _).ShouldBeFalse(); // not due yet

        time.Advance(CatalogSearchEngine.EmbeddingRetryDelay);
        await engine.RetryMissingVectorsAsync();

        engine.CurrentSnapshotForTesting!.VectorIndex.TryGetVector(table.Identifier, out var vector).ShouldBeTrue();
        vector.IsEmpty.ShouldBeFalse();
    }

    [Fact]
    public async Task RetryThatTimesOutInTheEmbeddingEndpoint_DoesNotEndTheCallingLoop()
    {
        var generator = new FlakyEmbeddingGenerator { TimeoutAfterFirstCall = true };
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        var engine = new CatalogSearchEngine(
            generator,
            Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.LocalOnnx, EmbeddingDimensions = 4 }),
            NullLogger<CatalogSearchEngine>.Instance,
            time);
        await engine.RebuildIndexAsync([new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", DisplayName = "orders", IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        }]);
        time.Advance(CatalogSearchEngine.EmbeddingRetryDelay);

        // Awaited directly: a cancelled task would not count as a failure for Should.NotThrowAsync.
        await engine.RetryMissingVectorsAsync();

        generator.Calls.ShouldBe(2);
    }

    private sealed class FlakyEmbeddingGenerator : ILocalEmbeddingGenerator
    {
        private int _calls;

        public bool TimeoutAfterFirstCall { get; init; }

        public int Calls => _calls;

        public int EmbeddingDimensions => 4;

        public string ModelIdentifier => "flaky";

        public ReadOnlyMemory<float> GenerateNormalizedEmbedding(string text) => new[] { 1f, 0f, 0f, 0f };

        public Task<IReadOnlyList<ReadOnlyMemory<float>>> GenerateNormalizedEmbeddingsAsync(IReadOnlyList<string> texts, CancellationToken ct = default)
        {
            var failed = Interlocked.Increment(ref _calls) == 1;
            if (!failed && TimeoutAfterFirstCall)
            {
                throw new TaskCanceledException("The request timed out.");
            }

            IReadOnlyList<ReadOnlyMemory<float>> list = texts
                .Select(_ => failed ? ReadOnlyMemory<float>.Empty : new[] { 1f, 0f, 0f, 0f })
                .ToArray();
            return Task.FromResult(list);
        }
    }
}
