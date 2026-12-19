namespace Autheris.Tests.Unit.Security;

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class BoundedHttpContentReaderTests
{
    [Fact]
    public async Task ReadBoundedStreamAsync_WithinLimit_ReturnsStreamPositionedAtZero()
    {
        var payload = Encoding.UTF8.GetBytes("{\"ok\":true}");
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(payload)
        };

        await using var stream = await BoundedHttpContentReader.ReadBoundedStreamAsync(
            response, "TestClient", maxBytes: payload.Length, CancellationToken.None);

        stream.Position.ShouldBe(0);
        Encoding.UTF8.GetString(stream.ToArray()).ShouldBe("{\"ok\":true}");
    }

    [Fact]
    public async Task ReadBoundedStreamAsync_DeclaredContentLengthExceedingCap_ThrowsInvalidOperationException()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[2048])
        };

        var ex = await Should.ThrowAsync<InvalidOperationException>(() =>
            BoundedHttpContentReader.ReadBoundedStreamAsync(response, "TestClient", maxBytes: 1024, CancellationToken.None));

        ex.Message.ShouldContain("TestClient");
        ex.Message.ShouldContain("1024");
    }

    [Fact]
    public async Task ReadBoundedStreamAsync_ChunkedBodyExceedingCap_ThrowsInvalidOperationException()
    {
        using var body = new MemoryStream(new byte[1025]);
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedStreamContent(body)
        };
        response.Content.Headers.ContentLength.ShouldBeNull();

        var ex = await Should.ThrowAsync<InvalidOperationException>(() =>
            BoundedHttpContentReader.ReadBoundedStreamAsync(response, "TestClient", maxBytes: 1024, CancellationToken.None));

        ex.Message.ShouldContain("TestClient");
        ex.Message.ShouldContain("1024");
    }

    [Fact]
    public async Task ReadBoundedStreamAsync_NullResponse_ThrowsArgumentNullException()
    {
        await Should.ThrowAsync<ArgumentNullException>(() =>
            BoundedHttpContentReader.ReadBoundedStreamAsync(null!, "TestClient", maxBytes: 1024, CancellationToken.None));
    }

    [Fact]
    public async Task ReadBoundedStreamAsync_CanceledToken_ThrowsOperationCanceledException()
    {
        using var body = new MemoryStream(new byte[64]);
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ChunkedStreamContent(body)
        };
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Should.ThrowAsync<OperationCanceledException>(() =>
            BoundedHttpContentReader.ReadBoundedStreamAsync(response, "TestClient", maxBytes: 1024, cts.Token));
    }

    private sealed class ChunkedStreamContent(Stream stream) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context)
            => stream.CopyToAsync(target);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);
    }
}
