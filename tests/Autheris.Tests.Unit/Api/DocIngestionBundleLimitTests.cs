namespace Autheris.Tests.Unit.Api;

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
using Autheris.Api.Endpoints;
using Autheris.Application.Docs.Interfaces;
using Autheris.Application.Docs.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Docs;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DocIngestionBundleLimitTests
{
    private const string BundleRoute = "/api/v1/docs/apps/{appId}/bundle";

    [Fact]
    public void BundleRoute_DeclaresRequestSizeLimitMatchingDefaultMaxBundleBytes()
    {
        var (sp, routes, _) = BuildHarness();
        using var _ = sp;

        var endpoint = FindBundleEndpoint(routes);
        var limit = endpoint.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault();

        limit.ShouldNotBeNull();
        var maxRequestBodySize = limit.MaxRequestBodySize.ShouldNotBeNull();
        maxRequestBodySize.ShouldBe(DocsOptions.DefaultMaxBundleBytes);
        maxRequestBodySize.ShouldBeGreaterThan(2L * 1024 * 1024);
    }

    [Fact]
    public void BundleRoute_DeclaresRequestSizeLimitMatchingConfiguredMaxBundleBytes()
    {
        const long configuredLimit = 12L * 1024 * 1024;
        var (sp, routes, _) = BuildHarness(new DocsOptions { MaxBundleBytes = configuredLimit });
        using var _ = sp;

        var endpoint = FindBundleEndpoint(routes);
        var limit = endpoint.Metadata.GetOrderedMetadata<IRequestSizeLimitMetadata>().LastOrDefault();

        limit.ShouldNotBeNull();
        limit.MaxRequestBodySize.ShouldBe(configuredLimit);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(DocsOptions.MaxAllowedBundleBytes + 1)]
    public void BundleRoute_RejectsOutOfRangeConfiguredMaxBundleBytesAtMapping(long invalidLimit)
    {
        var services = new ServiceCollection();
        services.AddRouting();
        services.AddAuthorization();
        services.AddLogging();
        services.AddSingleton(Options.Create(new DocsOptions { MaxBundleBytes = invalidLimit }));
        using var sp = services.BuildServiceProvider();
        var routes = new TestRoutes(new PermissiveProvider(sp));

        Should.Throw<ArgumentOutOfRangeException>(() => routes.MapDocIngestionEndpoints());
    }

    [Fact]
    public async Task BundleHandler_AcceptsZipAboveGlobal2MbLimit_WhenWithinMaxBundleBytes()
    {
        var (sp, routes, store) = BuildHarness(new DocsOptions
        {
            MaxBundleBytes = 10 * 1024 * 1024,
            MaxDocumentBytes = 4 * 1024 * 1024,
            MaxBundleUncompressedBytes = 20 * 1024 * 1024,
            Quota = new DocsQuotaOptions { MaxDocumentsPerTenant = 100, MaxBytesPerTenant = 20 * 1024 * 1024 }
        });
        await using var _ = sp;

        // Build a stored (uncompressed) zip larger than the 2 MB global Kestrel default.
        var zipBytes = CreateZipBytes("runbook/large-guide.md", "# Guide\n\n" + new string('a', (3 * 1024 * 1024)));
        zipBytes.Length.ShouldBeGreaterThan(2 * 1024 * 1024);

        var (status, body) = await InvokeBundleAsync(sp, routes, new MemoryStream(zipBytes), zipBytes.Length);

        status.ShouldBe(StatusCodes.Status200OK, $"Unexpected response: {body}");
        (await store.ReadDocumentAsync(DocAccessScope.ForTenant("tenant-a"), "payments", DocCategory.Runbook, "large-guide")).ShouldNotBeNull();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BundleHandler_RawUploadExceedingMaxBundleBytes_ReturnsDocTooLarge(bool declareContentLength)
    {
        const long maxBundleBytes = 3 * 1024 * 1024;
        var (sp, routes, _) = BuildHarness(new DocsOptions { MaxBundleBytes = maxBundleBytes });
        await using var _ = sp;

        var oversized = new byte[maxBundleBytes + 1024];
        var (status, body) = await InvokeBundleAsync(
            sp,
            routes,
            new MemoryStream(oversized),
            declareContentLength ? oversized.Length : null);

        status.ShouldBe(StatusCodes.Status413PayloadTooLarge);
        AssertDocTooLargeProblem(body);
    }

    [Fact]
    public async Task BundleHandler_WhenBodyStreamThrows413BadHttpRequestException_ReturnsDocTooLarge()
    {
        var (sp, routes, _) = BuildHarness(new DocsOptions { MaxBundleBytes = 3 * 1024 * 1024 });
        await using var _ = sp;

        var (status, body) = await InvokeBundleAsync(
            sp,
            routes,
            new Throwing413Stream(),
            contentLength: null);

        status.ShouldBe(StatusCodes.Status413PayloadTooLarge);
        AssertDocTooLargeProblem(body);
    }

    [Fact]
    public async Task BundleHandler_MultipartFileExceedingMaxBundleBytes_ReturnsDocTooLarge()
    {
        const long maxBundleBytes = 3 * 1024 * 1024;
        var (sp, routes, _) = BuildHarness(new DocsOptions { MaxBundleBytes = maxBundleBytes });
        await using var _ = sp;

        var endpoint = FindBundleEndpoint(routes);
        var ctx = new DefaultHttpContext
        {
            RequestServices = sp,
            User = GovernanceAdminPrincipal(),
            TraceIdentifier = "fixed-trace"
        };
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.Path = "/api/v1/docs/apps/payments/bundle";
        ctx.Request.RouteValues["appId"] = "payments";
        ctx.Request.ContentType = "multipart/form-data; boundary=---test";
        ctx.Features.Set<IFormFeature>(new FakeFormFeature(new FormFileCollection
        {
            new FormFile(new MemoryStream(new byte[16]), 0, maxBundleBytes + 1, "bundle", "docs.zip")
        }));
        ctx.Response.Body = new MemoryStream();

        await endpoint.RequestDelegate!(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        AssertDocTooLargeProblem(body);
    }

    private static void AssertDocTooLargeProblem(string body)
    {
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("DOC_TOO_LARGE");
        doc.RootElement.TryGetProperty("error", out _).ShouldBeFalse();
    }

    private static RouteEndpoint FindBundleEndpoint(TestRoutes routes) =>
        routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()
            .Single(e => string.Equals(e.RoutePattern.RawText, BundleRoute, StringComparison.Ordinal) &&
                         (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(HttpMethods.Post, StringComparer.OrdinalIgnoreCase) ?? false));

    private static async Task<(int Status, string Body)> InvokeBundleAsync(
        ServiceProvider sp,
        TestRoutes routes,
        Stream bodyStream,
        long? contentLength)
    {
        var endpoint = FindBundleEndpoint(routes);
        var ctx = new DefaultHttpContext
        {
            RequestServices = sp,
            User = GovernanceAdminPrincipal(),
            TraceIdentifier = "fixed-trace"
        };
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.Path = "/api/v1/docs/apps/payments/bundle";
        ctx.Request.RouteValues["appId"] = "payments";
        ctx.Request.ContentType = "application/zip";
        ctx.Request.Body = bodyStream;
        ctx.Request.ContentLength = contentLength;
        ctx.Response.Body = new MemoryStream();

        await endpoint.RequestDelegate!(ctx);

        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        return (ctx.Response.StatusCode, body);
    }

    private static ClaimsPrincipal GovernanceAdminPrincipal() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"),
            new Claim("tenant_id", "tenant-a"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin")
        ], "Bearer"));

    private static byte[] CreateZipBytes(string entryPath, string content)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry(entryPath, CompressionLevel.NoCompression);
            using var entryStream = entry.Open();
            var bytes = Encoding.UTF8.GetBytes(content);
            entryStream.Write(bytes, 0, bytes.Length);
        }

        return ms.ToArray();
    }

    private static (ServiceProvider Provider, TestRoutes Routes, GovernanceDocStore Store) BuildHarness(DocsOptions? options = null)
    {
        var opts = Options.Create(options ?? new DocsOptions());
        var repo = new InMemoryDocumentRepository();
        var search = new InMemoryDocSearchService();
        var ingestor = new MarkdownDocIngestor();
        var store = new GovernanceDocStore(repo, search, ingestor, NullLogger<GovernanceDocStore>.Instance, opts);

        var services = new ServiceCollection();
        services.AddRouting();
        services.AddAuthorization();
        services.AddLogging();
        services.AddSingleton(opts);
        services.AddSingleton<IDocumentRepository>(repo);
        services.AddSingleton<IDocSearchService>(search);
        services.AddSingleton<IDocIngestor>(ingestor);
        services.AddSingleton<IUniversalDocStore>(store);

        var sp = services.BuildServiceProvider();
        var routes = new TestRoutes(new PermissiveProvider(sp));
        routes.MapDocIngestionEndpoints();
        return (sp, routes, store);
    }

    private sealed class Throwing413Stream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) =>
            throw new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge));
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class FakeFormFeature(IFormFileCollection files) : IFormFeature
    {
        public bool HasFormContentType => true;
        public IFormCollection? Form { get; set; } = new FormCollection(new Dictionary<string, StringValues>(), files);
        public IFormCollection ReadForm() => Form!;
        public Task<IFormCollection> ReadFormAsync(CancellationToken cancellationToken) => Task.FromResult(Form!);
    }

    private sealed class PermissiveProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) => serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);
        public bool IsService(Type serviceType) => serviceType.IsInterface || inner.GetService(serviceType) != null;
        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class TestRoutes(IServiceProvider sp) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = sp;
        public ICollection<EndpointDataSource> DataSources { get; } = [];
        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
