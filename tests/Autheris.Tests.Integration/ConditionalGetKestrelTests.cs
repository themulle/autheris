using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Caching;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>Conditional requests over a real Kestrel socket; the decoding of a request header does not take place in a test server.</summary>
public sealed class ConditionalGetKestrelTests
{
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("{\"a\":1}");

    /// <summary>The last row shows that the request is refused before the pipeline without the encoding, so the others prove its effect.</summary>
    [Theory]
    [InlineData("If-None-Match: \u00cb", true, "HTTP/1.1 200")]
    [InlineData("If-None-Match: \"\u00e9\", *", true, "HTTP/1.1 304")]
    [InlineData("If-Match: \"\u00e9\"", true, "HTTP/1.1 200")]
    [InlineData("X-Other: \u00cb", true, "HTTP/1.1 400")]
    [InlineData("If-None-Match: \u00cb", false, "HTTP/1.1 400")]
    public async Task Entity_tag_with_bytes_above_ascii_reaches_the_endpoint(string header, bool withEncoding, string expectedStart)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            if (withEncoding)
            {
                options.RequestHeaderEncodingSelector = ConditionalGet.RequestHeaderEncoding;
            }
        });
        await using var app = builder.Build();
        app.MapGet("/", (HttpContext context) => ConditionalGet.Respond(context, Body, "application/json"));
        await app.StartAsync();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, new Uri(app.Urls.Single()).Port);
        await using var stream = client.GetStream();
        await stream.WriteAsync(Encoding.Latin1.GetBytes($"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{header}\r\n\r\n"));
        var answer = await new StreamReader(stream, Encoding.Latin1).ReadToEndAsync();

        answer.ShouldStartWith(expectedStart);
    }
}
