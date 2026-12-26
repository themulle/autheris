namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class DbtManifestStreamingMemoryTests
{
    [Fact]
    public async Task ParseManifest_ChunkedStreamWithBomAndMetadataAfterNodes_ParsesAllFieldsAccurately()
    {
        const string json = """
        {
          // Leading comment and trailing commas should still be accepted
          "macros": { "macro.demo.huge": { "macro_sql": "SELECT 1" } },
          "docs": { "doc.demo.readme": { "block_contents": "ignored documentation" } },
          "nodes": {
            "test.demo.rel_orders_customer": {
              "raw_code": "select * from orders",
              "compiled_code": "select * from analytics.public.orders",
              "attached_node": "model.demo.orders",
              "package_name": "demo",
              "depends_on": { "nodes": ["model.demo.orders", "source.demo.crm.customers"] },
              "test_metadata": {
                "name": "relationships",
                "kwargs": {
                  "column_name": "customer_id",
                  "to": "source('crm', 'customers')",
                  "field": "id"
                }
              }
            },
            "test.demo.rel_combo": {
              "attached_node": "model.demo.orders",
              "package_name": "demo",
              "depends_on": { "nodes": ["model.demo.orders", "source.demo.crm.customers"] },
              "test_metadata": {
                "name": "relationships_combination",
                "namespace": "demo",
                "kwargs": {
                  "to": "source('crm', 'customers')",
                  "columns": ["customer_id", "tenant_key"],
                  "fields": ["id", "tenant_key"],
                  "relation_name": "fk_orders_customers_combo"
                }
              }
            },
            "test.demo.unique_order_id": {
              "attached_node": "model.demo.orders",
              "depends_on": { "nodes": ["model.demo.orders"] },
              "test_metadata": {
                "name": "unique",
                "kwargs": { "column_name": "order_id" }
              }
            },
            "test.demo.not_null_order_id": {
              "attached_node": "model.demo.orders",
              "depends_on": { "nodes": ["model.demo.orders"] },
              "test_metadata": {
                "name": "not_null",
                "kwargs": { "column_name": "order_id", "huge_unused": "abc" }
              }
            },
            "model.demo.orders": {
              "name": "orders",
              "alias": "fct_orders",
              "package_name": "demo",
              "database": "analytics",
              "schema": "public",
              "description": "Order facts \"quoted\" line\n2",
              "raw_code": "SELECT * FROM raw_orders",
              "compiled_code": "SELECT * FROM analytics.raw.orders",
              "config": { "materialized": "table", "post-hook": ["ANALYZE"] },
              "contract": { "enforced": true },
              "tags": ["finance", "core"],
              "meta": { "owner": "data-eng", "pii": false },
              "depends_on": { "nodes": ["source.demo.crm.customers"] },
              "columns": {
                "order_id": { "data_type": "bigint", "description": "PK", "tags": ["id"], "meta": { "pii": false } },
                "customer_id": { "data_type": "bigint", "description": "FK", "tags": [], "meta": {} },
                "tenant_key": { "data_type": "varchar", "description": "Tenant", "tags": [], "meta": {} }
              }
            }
          },
          "sources": {
            "source.demo.crm.customers": {
              "name": "customers",
              "identifier": "tbl_customers",
              "package_name": "demo",
              "database": "analytics",
              "schema": "crm",
              "description": "CRM customers",
              "source_name": "crm",
              "source_description": "Customer relationship system",
              "source_meta": { "domain": "sales", "tier": "1" },
              "tags": ["raw"],
              "meta": { "classification": "internal" },
              "columns": {
                "id": { "data_type": "bigint", "description": "Customer ID", "tags": [], "meta": {} },
                "tenant_key": { "data_type": "varchar", "description": "Tenant", "tags": [], "meta": {} }
              }
            }
          },
          "parent_map": { "model.demo.orders": ["source.demo.crm.customers"] },
          "metadata": { "project_name": "demo", "dbt_version": "1.9.0" },
        }
        """;

        var utf8 = Encoding.UTF8.GetBytes(json);
        var withBom = new byte[utf8.Length + 3];
        withBom[0] = 0xEF;
        withBom[1] = 0xBB;
        withBom[2] = 0xBF;
        Buffer.BlockCopy(utf8, 0, withBom, 3, utf8.Length);

        // Read in tiny 7-byte chunks to exercise buffer refills across every token boundary (including BOM and escapes).
        await using var stream = new ChunkedReadStream(withBom, maxChunkSize: 7);
        var result = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        result.Models.Count.ShouldBe(2);

        var orders = result.Models.Single(m => m.UniqueId == "model.demo.orders");
        orders.Name.ShouldBe("orders");
        orders.PhysicalName.ShouldBe("fct_orders");
        orders.Description.ShouldBe("Order facts \"quoted\" line\n2");
        orders.ContractEnforced.ShouldBeTrue();
        orders.Meta["owner"].ShouldBe("data-eng");
        orders.Meta["pii"].ShouldBe("false");
        orders.DeclaredKeys.ShouldNotBeNull();
        orders.DeclaredKeys!.UniqueConstraints.ShouldContain(c => c.Count == 1 && c[0] == "order_id");

        var customers = result.Models.Single(m => m.UniqueId == "source.demo.crm.customers");
        customers.PhysicalName.ShouldBe("tbl_customers");
        customers.SourceName.ShouldBe("crm");
        customers.SourceDescription.ShouldBe("Customer relationship system");
        customers.SourceMeta.ShouldNotBeNull();
        customers.SourceMeta!["domain"].ShouldBe("sales");
        customers.SourceMeta["tier"].ShouldBe("1");

        result.Relationships.Count.ShouldBe(2);
        result.Relationships.ShouldContain(r => r.Name == "customers" && r.ChildColumns.SequenceEqual(new[] { "customer_id" }));
        result.Relationships.ShouldContain(r => r.Name == "fk_orders_customers_combo" && r.ChildColumns.SequenceEqual(new[] { "customer_id", "tenant_key" }));
        result.TestToModels.Count.ShouldBe(4);
    }

    [Fact]
    public async Task ParseManifest_OversizedSingleStringFieldExceedingBuffer_SkipsAndShrinksCleanly()
    {
        var hugeSql = new string('X', 250_000); // > 64 KB default streaming buffer
        var json = $$"""
        {
          "nodes": {
            "model.demo.first": {
              "name": "first",
              "database": "db",
              "schema": "dbo",
              "raw_code": "{{hugeSql}}",
              "compiled_code": "{{hugeSql}}",
              "columns": { "id": { "data_type": "int" } }
            },
            "model.demo.second": {
              "name": "second",
              "database": "db",
              "schema": "dbo",
              "columns": { "id": { "data_type": "int" } }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        result.Models.Count.ShouldBe(2);
        result.Models.ShouldContain(m => m.Name == "first");
        result.Models.ShouldContain(m => m.Name == "second");
    }

    [Fact]
    public async Task ParseManifest_Large78MbStream_StaysWellBelowJsonDocumentMemory()
    {
        // Generate an ~78 MB manifest on the fly (matching issue #1359: 2,784 sources, 12,600 tests, huge unused sections)
        // without allocating a 78 MB byte[] in memory.
        const int sourceCount = 2_784;
        const int testCount = 12_600;
        const int parentMapPaddingBytes = 40 * 1024 * 1024; // 40 MB of unused parent_map/macros/raw_code payload

        await using var stream = new SyntheticLargeManifestStream(sourceCount, testCount, parentMapPaddingBytes);

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var memBefore = GC.GetTotalMemory(forceFullCollection: true);

        var result = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        var totalBytesStreamed = stream.TotalBytesProduced;
        var memAfterParse = GC.GetTotalMemory(forceFullCollection: true);
        var retainedDelta = memAfterParse - memBefore;

        totalBytesStreamed.ShouldBeGreaterThan(75L * 1024 * 1024);
        result.Models.Count.ShouldBe(sourceCount);
        result.TestToModels.Count.ShouldBe(testCount);

        // A JsonDocument for a 78 MB manifest holds ~78 MB raw buffer + ~150-250 MB DbRow metadata (~250+ MB).
        // Streaming only retains the parsed models and test map, well below the raw manifest size.
        retainedDelta.ShouldBeLessThan(totalBytesStreamed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{\"nodes\": {")]
    [InlineData("{\"nodes\": {}} trailing")]
    public async Task ParseManifest_MalformedOrNonObjectJson_ThrowsJsonException(string payload)
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(payload));
        await Should.ThrowAsync<JsonException>(() => DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream));
    }

#pragma warning disable CA2201 // Intentionally simulating runtime OutOfMemoryException in unit tests
    private static OutOfMemoryException CreateSimulatedOom(string message) => new(message);
#pragma warning restore CA2201

    [Fact]
    public async Task IngestManifestStream_OutOfMemoryException_IsNotSwallowedAsParseFailure()
    {
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            new InMemoryTableMetadataRepository(),
            new NoOpLineageGraphStore(),
            NullLogger<DbtMetadataIngestionService>.Instance);

        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-ADMIN"), IsSync: false),
            IsGatewayAdministrator: true);

        await using var throwingStream = new ThrowingReadStream(CreateSimulatedOom("Simulated OOM during manifest read."));
        await Should.ThrowAsync<OutOfMemoryException>(() => service.IngestManifestStreamAsync(throwingStream, caller, dryRun: true));
    }

    [Fact]
    public async Task HandleSyncAsync_OutOfMemoryException_Returns503InsufficientMemoryNotParseFailure()
    {
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, "dbt-admin"),
            new Claim(ClaimTypes.Role, "DbtAdmin"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-dbt")
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")),
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Request.QueryString = new QueryString("?dryRun=true");
        ctx.Features.Set(new AuditContext());

        var service = new OomThrowingIngestionService();
        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), service);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        body.ShouldContain("INSUFFICIENT_MEMORY");
        body.ShouldNotContain("Manifest parse failure");
    }

    [Fact]
    public async Task IngestManifestStream_DryRun_DoesNotMutateOrRetainTestTargetMap()
    {
        var testTargetMap = new RecordingTestTargetMap();
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            new InMemoryTableMetadataRepository(),
            new NoOpLineageGraphStore(),
            NullLogger<DbtMetadataIngestionService>.Instance,
            testTargetMap: testTargetMap);

        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-ADMIN"), IsSync: false),
            IsGatewayAdministrator: true);

        const string manifest = """
        {
          "nodes": {
            "model.demo.orders": { "name": "orders", "database": "default", "schema": "public", "columns": {} },
            "test.demo.t1": { "attached_node": "model.demo.orders", "depends_on": { "nodes": ["model.demo.orders"] } }
          }
        }
        """;

        await using (var dryStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var dryResult = await service.IngestManifestStreamAsync(dryStream, caller, dryRun: true);
            dryResult.Success.ShouldBeTrue();
            testTargetMap.ReplaceCalls.ShouldBe(0);
        }

        await using (var liveStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var liveResult = await service.IngestManifestStreamAsync(liveStream, caller, dryRun: false);
            liveResult.Success.ShouldBeTrue();
            testTargetMap.ReplaceCalls.ShouldBe(1);
        }
    }

    private sealed class ChunkedReadStream(byte[] data, int maxChunkSize) : Stream
    {
        private int _pos;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= data.Length) return 0;
            var toCopy = Math.Min(Math.Min(count, maxChunkSize), data.Length - _pos);
            Buffer.BlockCopy(data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_pos >= data.Length) return ValueTask.FromResult(0);
            var toCopy = Math.Min(Math.Min(buffer.Length, maxChunkSize), data.Length - _pos);
            data.AsSpan(_pos, toCopy).CopyTo(buffer.Span);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }
    }

    private sealed class ThrowingReadStream(Exception exception) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw exception;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => throw exception;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Streams a synthetic ~78 MB dbt manifest on the fly without allocating the whole manifest in memory.
    /// </summary>
    private sealed class SyntheticLargeManifestStream : Stream
    {
        private readonly IEnumerator<byte[]> _chunks;
        private byte[]? _current;
        private int _currentOffset;

        public long TotalBytesProduced { get; private set; }

        public SyntheticLargeManifestStream(int sourceCount, int testCount, int unusedPaddingBytes)
        {
            _chunks = GenerateChunks(sourceCount, testCount, unusedPaddingBytes).GetEnumerator();
        }

        private static IEnumerable<byte[]> GenerateChunks(int sourceCount, int testCount, int unusedPaddingBytes)
        {
            yield return Encoding.UTF8.GetBytes("{\"metadata\":{\"project_name\":\"large_catalog\"},\"nodes\":{");

            var compiledSqlFiller = new string('A', 2048);
            for (var i = 0; i < testCount; i++)
            {
                var srcIdx = i % sourceCount;
                var comma = i > 0 ? "," : "";
                var entry = $$$$"""{{{{comma}}}}"test.large_catalog.not_null_src_{{{{i}}}}":{"attached_node":"source.large_catalog.erp.tbl_{{{{srcIdx}}}}","depends_on":{"nodes":["source.large_catalog.erp.tbl_{{{{srcIdx}}}}"]},"raw_code":"{{{{compiledSqlFiller}}}}","compiled_code":"{{{{compiledSqlFiller}}}}","test_metadata":{"name":"not_null","kwargs":{"column_name":"id"}}}""";
                yield return Encoding.UTF8.GetBytes(entry);
            }

            yield return Encoding.UTF8.GetBytes("},\"sources\":{");

            for (var i = 0; i < sourceCount; i++)
            {
                var comma = i > 0 ? "," : "";
                var entry = $$$$"""{{{{comma}}}}"source.large_catalog.erp.tbl_{{{{i}}}}":{"name":"tbl_{{{{i}}}}","identifier":"tbl_{{{{i}}}}","database":"erp_db","schema":"dbo","source_name":"erp","source_description":"ERP source","description":"Table {{{{i}}}}","columns":{"id":{"data_type":"int","description":"PK"},"name":{"data_type":"varchar","description":"Name"}}}""";
                yield return Encoding.UTF8.GetBytes(entry);
            }

            yield return Encoding.UTF8.GetBytes("},\"parent_map\":{");

            var padValue = new string('P', 4096);
            var padEntryCount = Math.Max(1, unusedPaddingBytes / 4120);
            for (var i = 0; i < padEntryCount; i++)
            {
                var comma = i > 0 ? "," : "";
                yield return Encoding.UTF8.GetBytes($"{comma}\"k_{i}\":\"{padValue}\"");
            }

            yield return Encoding.UTF8.GetBytes("}}");
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => TotalBytesProduced; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadCore(buffer.AsSpan(offset, count));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(ReadCore(buffer.Span));

        private int ReadCore(Span<byte> destination)
        {
            while (_current is null || _currentOffset >= _current.Length)
            {
                if (!_chunks.MoveNext())
                {
                    return 0;
                }

                _current = _chunks.Current;
                _currentOffset = 0;
            }

            var toCopy = Math.Min(destination.Length, _current.Length - _currentOffset);
            _current.AsSpan(_currentOffset, toCopy).CopyTo(destination);
            _currentOffset += toCopy;
            TotalBytesProduced += toCopy;
            return toCopy;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _chunks.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class NoOpLineageGraphStore : ILineageGraphStore
    {
        public LineageNode? GetNode(string nodeId) => null;
        public bool ContainsNode(string nodeId) => false;
        public void UpdateGraph(IEnumerable<LineageNode> nodes) { }
        public IReadOnlyCollection<LineageNode> GetAllNodes() => Array.Empty<LineageNode>();
        public int Count => 0;
    }

    private sealed class RecordingTestTargetMap : IDbtTestTargetMap
    {
        public System.Threading.Tasks.Task SaveAsync(System.Threading.CancellationToken ct = default) => System.Threading.Tasks.Task.CompletedTask;

        public System.Threading.Tasks.Task RefreshAsync(System.Threading.CancellationToken ct = default) => System.Threading.Tasks.Task.CompletedTask;

        public int ReplaceCalls { get; private set; }

        public void Replace(IReadOnlyDictionary<string, TableIdentifier> modelToTable, IReadOnlyDictionary<string, IReadOnlyList<string>> testToModels)
        {
            ReplaceCalls++;
        }

        public bool TryResolveTest(string testUniqueId, out IReadOnlyList<TableIdentifier> tables)
        {
            tables = Array.Empty<TableIdentifier>();
            return false;
        }

        public bool TryResolveModel(string modelUniqueId, out TableIdentifier table)
        {
            table = default;
            return false;
        }

        public IReadOnlyDictionary<string, TableIdentifier> GetKnownModels() =>
            new Dictionary<string, TableIdentifier>();
    }

    private sealed class OomThrowingIngestionService : IDbtMetadataIngestionService
    {
        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, bool dryRun = false, CancellationToken ct = default) =>
            throw CreateSimulatedOom("Simulated OOM.");

        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default) =>
            throw CreateSimulatedOom("Simulated OOM.");

        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DbtMetadataProposal>>(Array.Empty<DbtMetadataProposal>());

        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
