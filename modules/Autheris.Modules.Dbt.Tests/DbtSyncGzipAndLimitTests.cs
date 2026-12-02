namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Configuration;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.Abstractions;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtSyncGzipAndLimitTests
{
    private const long MiB = 1024L * 1024L;

    [Fact]
    public async Task Sync_GzipContentEncoding_DecompressesStreamingAndSucceeds()
    {
        const string manifestJson = """{"metadata":{"dbt_schema_version":"v12"},"nodes":{},"sources":{}}""";
        var compressed = CompressGzip(manifestJson);
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(compressed, contentEncoding: "gzip");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        fakeService.LastManifestBody.ShouldBe(manifestJson);
    }

    [Theory]
    [InlineData("GZIP", true)]
    [InlineData("identity", false)]
    [InlineData("IDENTITY", false)]
    public async Task Sync_GzipCaseInsensitiveAndIdentity_Succeed(string encoding, bool gzipCompress)
    {
        const string manifestJson = """{"metadata":{"dbt_schema_version":"v12"},"nodes":{},"sources":{}}""";
        var body = gzipCompress ? CompressGzip(manifestJson) : Encoding.UTF8.GetBytes(manifestJson);
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(body, contentEncoding: encoding);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        fakeService.LastManifestBody.ShouldBe(manifestJson);
    }

    [Theory]
    [InlineData("br")]
    [InlineData("deflate")]
    [InlineData("zstd")]
    [InlineData("gzip, gzip")]
    [InlineData("gzip, br")]
    public async Task Sync_UnsupportedContentEncoding_Returns415AndDoesNotCallService(string encoding)
    {
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(Encoding.UTF8.GetBytes("{}"), contentEncoding: encoding);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status415UnsupportedMediaType);
        fakeService.ManifestCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Sync_CorruptGzipPayload_Returns400Never500()
    {
        var corruptBytes = Encoding.UTF8.GetBytes("not-valid-gzip-bytes-at-all");
        var fakeService = new RealParsingIngestionService();
        var ctx = CreateAdminContext(corruptBytes, contentEncoding: "gzip");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Sync_TruncatedGzipPayload_Returns400Never500()
    {
        var compressed = CompressGzip("""{"metadata":{"dbt_schema_version":"v12"},"nodes":{},"sources":{}}""");
        var truncated = compressed[..Math.Max(4, compressed.Length / 2)];
        var fakeService = new RealParsingIngestionService();
        var ctx = CreateAdminContext(truncated, contentEncoding: "gzip");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Sync_GzipBombExceedingDecompressedLimit_Returns413()
    {
        // 32 KiB uncompressed repeats compress down to ~150 bytes; limit is 1024 bytes.
        var largePlain = "{\"padding\":\"" + new string('a', 32 * 1024) + "\"}";
        var tinyCompressed = CompressGzip(largePlain);
        tinyCompressed.Length.ShouldBeLessThan(1024);

        var fakeService = new RealParsingIngestionService();
        var ctx = CreateAdminContext(tinyCompressed, contentEncoding: "gzip", maxManifestBytes: 1024);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Sync_RawStreamExceedingLimitWithoutContentLength_Returns413()
    {
        var body = Encoding.UTF8.GetBytes("{\"padding\":\"" + new string('a', 4096) + "\"}");
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(body, contentEncoding: null, maxManifestBytes: 512);
        ctx.Request.ContentLength = null;

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
    }

    [Fact]
    public async Task Sync_DryRun_ReportsManifestBytesWireBytesAndMaxManifestBytes()
    {
        const string manifestJson = """{"metadata":{"dbt_schema_version":"v12"},"nodes":{},"sources":{}}""";
        var compressed = CompressGzip(manifestJson);
        const long configuredLimit = 250L * MiB;
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(compressed, contentEncoding: "gzip", maxManifestBytes: configuredLimit);
        ctx.Request.QueryString = new QueryString("?dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("manifestBytes").GetInt64().ShouldBe(Encoding.UTF8.GetByteCount(manifestJson));
        doc.RootElement.GetProperty("wireBytes").GetInt64().ShouldBe(compressed.Length);
        doc.RootElement.GetProperty("maxManifestBytes").GetInt64().ShouldBe(configuredLimit);
    }

    [Fact]
    public async Task Governance_GzipContentEncoding_DecompressesAndSucceeds()
    {
        const string governanceJson = """{"tables":{}}""";
        var compressed = CompressGzip(governanceJson);
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(compressed, contentEncoding: "gzip");

        var result = await DbtEndpoints.HandleGovernanceAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        fakeService.LastGovernanceBody.ShouldBe(governanceJson);
    }

    [Fact]
    public async Task Governance_UnsupportedContentEncoding_Returns415()
    {
        var fakeService = new RecordingIngestionService();
        var ctx = CreateAdminContext(Encoding.UTF8.GetBytes("{}"), contentEncoding: "deflate");

        var result = await DbtEndpoints.HandleGovernanceAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status415UnsupportedMediaType);
        fakeService.GovernanceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Governance_CorruptGzipPayload_Returns400Never500()
    {
        var corruptBytes = Encoding.UTF8.GetBytes("not-gzip");
        var fakeService = new RealParsingIngestionService();
        var ctx = CreateAdminContext(corruptBytes, contentEncoding: "gzip");

        var result = await DbtEndpoints.HandleGovernanceAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Governance_GzipBombExceedingDecompressedLimit_Returns413()
    {
        var largePlain = "{\"padding\":\"" + new string('b', 32 * 1024) + "\"}";
        var tinyCompressed = CompressGzip(largePlain);
        tinyCompressed.Length.ShouldBeLessThan(1024);

        var fakeService = new RealParsingIngestionService();
        var ctx = CreateAdminContext(tinyCompressed, contentEncoding: "gzip", maxManifestBytes: 1024);

        var result = await DbtEndpoints.HandleGovernanceAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
    }

    [Fact]
    public void DbtModule_ConfigurableMaxManifestBytesAbove100MiB_AppliedToEndpointsAndPassesRegistrarVerification()
    {
        const long configuredLimit = 256L * MiB;
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxManifestBytes"] = configuredLimit.ToString()
            })
            .Build();

        var services = new ServiceCollection();
        var module = new DbtModule();
        module.ConfigureServices(services, config, new FakeModuleHostContext());

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IOptions<DbtModuleOptions>>().Value.MaxManifestBytes.ShouldBe(configuredLimit);

        using var app = new FakeEndpointRouteBuilder();
        module.MapEndpoints(new ModuleEndpointRegistrar(app, "dbt"));
        Should.NotThrow(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(app, "dbt"));

        var limits = app.DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .ToDictionary(
                e => e.RoutePattern.RawText!,
                e => e.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault()?.MaxRequestBodySize,
                StringComparer.Ordinal);

        limits["/modules/dbt/sync"].ShouldBe(configuredLimit);
        limits["/modules/dbt/governance"].ShouldBe(configuredLimit);
        limits["/modules/dbt/validate-contract"].ShouldBe(configuredLimit);
    }

    [Fact]
    public async Task Sync_StreamExceeding100MiBWithRaisedConfigLimit_SucceedsStreaming()
    {
        const long configuredLimit = 200L * MiB;
        const long targetPayloadBytes = 105L * MiB;
        using var streamingManifest = new RepeatingWhitespaceJsonStream(targetPayloadBytes);

        var fakeService = new CountingStreamIngestionService();
        var ctx = CreateAdminContext(Array.Empty<byte>(), contentEncoding: null, maxManifestBytes: configuredLimit);
        ctx.Request.Body = streamingManifest;
        ctx.Request.ContentLength = targetPayloadBytes;
        ctx.Request.QueryString = new QueryString("?dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        fakeService.ObservedBytes.ShouldBe(targetPayloadBytes);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("manifestBytes").GetInt64().ShouldBe(targetPayloadBytes);
        doc.RootElement.GetProperty("maxManifestBytes").GetInt64().ShouldBe(configuredLimit);
    }

    [Fact]
    public async Task Sync_GzipExceeding100MiBDecompressedWithRaisedConfigLimit_SucceedsStreaming()
    {
        const long configuredLimit = 200L * MiB;
        const long targetPayloadBytes = 105L * MiB;
        using var compressedStream = new MemoryStream();
        using (var source = new RepeatingWhitespaceJsonStream(targetPayloadBytes))
        using (var gzip = new GZipStream(compressedStream, CompressionLevel.Fastest, leaveOpen: true))
        {
            await source.CopyToAsync(gzip);
        }

        compressedStream.Position = 0;
        compressedStream.Length.ShouldBeLessThan(2L * MiB);

        var fakeService = new CountingStreamIngestionService();
        var ctx = CreateAdminContext(Array.Empty<byte>(), contentEncoding: "gzip", maxManifestBytes: configuredLimit);
        ctx.Request.Body = compressedStream;
        ctx.Request.ContentLength = compressedStream.Length;
        ctx.Request.QueryString = new QueryString("?dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), fakeService);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        fakeService.ObservedBytes.ShouldBe(targetPayloadBytes);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("manifestBytes").GetInt64().ShouldBe(targetPayloadBytes);
        doc.RootElement.GetProperty("wireBytes").GetInt64().ShouldBe(compressedStream.Length);
        doc.RootElement.GetProperty("maxManifestBytes").GetInt64().ShouldBe(configuredLimit);
    }

    [Fact]
    public async Task Sync_GzipExactDecompressedBoundary_AcceptsLimitAndRejectsLimitPlusOne()
    {
        var payload = "{\"padding\":\"" + new string('x', 2048) + "\"}";
        var payloadBytes = Encoding.UTF8.GetByteCount(payload);
        var compressed = CompressGzip(payload);
        compressed.Length.ShouldBeLessThan(payloadBytes);

        var okService = new RecordingIngestionService();
        var okCtx = CreateAdminContext(compressed, contentEncoding: "gzip", maxManifestBytes: payloadBytes);
        var okResult = await DbtEndpoints.HandleSyncAsync(okCtx, new ModuleRequestContext(), okService);
        await okResult.ExecuteAsync(okCtx);
        okCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);

        var tooBigService = new CountingStreamIngestionService();
        var tooBigCtx = CreateAdminContext(compressed, contentEncoding: "gzip", maxManifestBytes: payloadBytes - 1);
        var tooBigResult = await DbtEndpoints.HandleSyncAsync(tooBigCtx, new ModuleRequestContext(), tooBigService);
        await tooBigResult.ExecuteAsync(tooBigCtx);
        tooBigCtx.Response.StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("-104857600")]
    [InlineData("not-a-number")]
    [InlineData("")]
    [InlineData("1073741825")]
    [Trait("Category", "Security")]
    public void DbtModule_InvalidMaxManifestBytes_FailsClosedOnStartup(string rawValue)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxManifestBytes"] = rawValue
            })
            .Build();

        var services = new ServiceCollection();
        var module = new DbtModule();

        Should.Throw<InvalidOperationException>(() =>
            module.ConfigureServices(services, config, new FakeModuleHostContext()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UnknownGatewayKeyGuard_AcceptsMaxManifestBytesWhenDbtLoaded_RejectsWhenAbsent()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Dbt:MaxManifestBytes"] = (200L * MiB).ToString()
            })
            .Build();

        Should.NotThrow(() => UnknownGatewayKeyGuard.Validate(
            config,
            loadedModuleIds: ["dbt"],
            claimedModuleSections: ["Gateway:Dbt"]));

        var ex = Should.Throw<InvalidOperationException>(() => UnknownGatewayKeyGuard.Validate(
            config,
            loadedModuleIds: Array.Empty<string>(),
            claimedModuleSections: Array.Empty<string>()));
        ex.Message.ShouldContain("dbt");
    }

    private static byte[] CompressGzip(string utf8Text)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
        {
            var bytes = Encoding.UTF8.GetBytes(utf8Text);
            gzip.Write(bytes, 0, bytes.Length);
        }

        return output.ToArray();
    }

    private static DefaultHttpContext CreateAdminContext(
        byte[] bodyBytes,
        string? contentEncoding,
        long? maxManifestBytes = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        if (maxManifestBytes is { } limit)
        {
            services.AddSingleton(Options.Create(new DbtModuleOptions { MaxManifestBytes = limit }));
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-dbt-admin"),
            new(ClaimTypes.Role, "DbtAdmin"),
            new(ClaimTypes.Role, "ClusterAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-dbt"),
            new("tenant_id", TestTenants.Default.Value)
        };

        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")),
            RequestServices = services.BuildServiceProvider()
        };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(bodyBytes);
        ctx.Request.ContentLength = bodyBytes.Length;
        if (contentEncoding is not null)
        {
            ctx.Request.Headers.ContentEncoding = contentEncoding;
        }

        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    private sealed class FakeModuleHostContext : IModuleHostContext
    {
        public TimeProvider Time => TimeProvider.System;
        public string HostVersion => "test";
    }

    private sealed class RecordingIngestionService : IDbtMetadataIngestionService
    {
        public int ManifestCalls { get; private set; }
        public int GovernanceCalls { get; private set; }
        public string? LastManifestBody { get; private set; }
        public string? LastGovernanceBody { get; private set; }

        public async Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            ManifestCalls++;
            using var reader = new StreamReader(manifestStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            LastManifestBody = await reader.ReadToEndAsync(ct);
            return new DbtSyncResult(true, 1, 0, 0, []);
        }

        public async Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default)
        {
            GovernanceCalls++;
            using var reader = new StreamReader(governanceStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            LastGovernanceBody = await reader.ReadToEndAsync(ct);
            return new DbtGovernanceSyncResult(true, 0, 0, 0, 0, 0, []);
        }

        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CountingStreamIngestionService : IDbtMetadataIngestionService
    {
        public long ObservedBytes { get; private set; }

        public async Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            var buffer = new byte[64 * 1024];
            long total = 0;
            while (true)
            {
                var read = await manifestStream.ReadAsync(buffer, ct);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            ObservedBytes = total;
            return new DbtSyncResult(true, 0, 0, 0, []);
        }

        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class RealParsingIngestionService : IDbtMetadataIngestionService
    {
        public async Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            try
            {
                await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(manifestStream, ct);
                return new DbtSyncResult(true, 0, 0, 0, []);
            }
            catch (Microsoft.AspNetCore.Http.BadHttpRequestException)
            {
                throw;
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception)
            {
                return new DbtSyncResult(false, 0, 0, 0, [], "Manifest parse failure.");
            }
        }

        public async Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default)
        {
            using var doc = await JsonDocument.ParseAsync(governanceStream, cancellationToken: ct);
            return new DbtGovernanceSyncResult(true, 0, 0, 0, 0, 0, []);
        }

        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    /// <summary>
    /// Constant-memory synthetic JSON stream (<c>{"k":"   ...   "}</c>) for testing payloads larger than 100 MiB without RAM spikes.
    /// </summary>
    private sealed class RepeatingWhitespaceJsonStream(long totalLength) : Stream
    {
        private readonly long _totalLength = totalLength;
        private long _position;
        private static readonly byte[] Prefix = Encoding.UTF8.GetBytes("{\"k\":\"");
        private static readonly byte[] Suffix = Encoding.UTF8.GetBytes("\"}");

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _totalLength;
        public override long Position { get => _position; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_position >= _totalLength || buffer.IsEmpty)
            {
                return 0;
            }

            var written = 0;
            while (written < buffer.Length && _position < _totalLength)
            {
                if (_position < Prefix.Length)
                {
                    buffer[written++] = Prefix[_position++];
                }
                else if (_position >= _totalLength - Suffix.Length)
                {
                    var suffixIdx = _position - (_totalLength - Suffix.Length);
                    buffer[written++] = Suffix[suffixIdx];
                    _position++;
                }
                else
                {
                    var middleRemaining = (_totalLength - Suffix.Length) - _position;
                    var chunk = (int)Math.Min(buffer.Length - written, middleRemaining);
                    buffer.Slice(written, chunk).Fill((byte)' ');
                    written += chunk;
                    _position += chunk;
                }
            }

            return written;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            new(Read(buffer.Span));

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class FakeEndpointRouteBuilder : IEndpointRouteBuilder, IDisposable
    {
        private readonly ServiceProvider _provider;

        public FakeEndpointRouteBuilder()
        {
            var services = new ServiceCollection();
            services.AddRouting();
            services.AddLogging();
            services.AddAuthorization();
            services.AddSingleton<IModuleRequestContext, ModuleRequestContext>();
            _provider = services.BuildServiceProvider();
        }

        public IServiceProvider ServiceProvider => _provider;
        public ICollection<EndpointDataSource> DataSources { get; } = new List<EndpointDataSource>();
        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(_provider);
        public void Dispose() => _provider.Dispose();
    }
}
